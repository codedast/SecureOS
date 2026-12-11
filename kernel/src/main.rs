#![no_std]
#![no_main]
#![feature(abi_x86_interrupt)]

extern crate alloc;

mod cap;
mod console;
mod elf;
mod elf_parse;
mod fb;
mod font;
mod gdt;
mod heap;
mod interrupts;
mod ipc;
mod linux;
mod memory;
mod pci;
mod pic;
mod process;
mod scheduler;
mod secboot;
mod secevents;
mod serial;
mod shm;
mod syscall;
mod trap;

use alloc::vec::Vec;
use bootloader_api::{config::{BootloaderConfig, Mapping}, entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::instructions::interrupts as cpu_interrupts;

pub static BOOTLOADER_CONFIG: BootloaderConfig = {
    let mut config = BootloaderConfig::new_default();
    config.mappings.physical_memory = Some(Mapping::Dynamic);
    // Keep every bootloader-chosen mapping (kernel image, stack, boot info,
    // framebuffer, physical-memory window) in the upper half, so the lower
    // half is free for user programs (Linux binaries load at 0x400000).
    config.mappings.dynamic_range_start = Some(0xffff_8000_0000_0000);
    config
};

entry_point!(kernel_main, config = &BOOTLOADER_CONFIG);

macro_rules! program {
    ($name:literal) => {
        (
            $name,
            &include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../target/user/x86_64-unknown-none/release/", $name))[..],
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../target/user/x86_64-unknown-none/release/", $name, ".sig")),
        )
    };
}

fn kernel_main(boot_info: &'static mut BootInfo) -> ! {
    cpu_interrupts::disable();
    serial::init();
    console::init(boot_info.framebuffer.take());
    println!("[ OK ] Console initialized");
    gdt::init();
    println!("[ OK ] GDT + TSS loaded");
    interrupts::init();
    println!("[ OK ] IDT loaded");
    let Some(offset) = boot_info.physical_memory_offset.into_option() else { halt_forever() };
    let boot_info_ref: &'static BootInfo = boot_info;
    memory::init(offset, &boot_info_ref.memory_regions);
    pic::init();
    println!("[ OK ] PIC + PIT initialized");
    // SAFETY: EFER.NXE is enabled before creating user mappings with NX.
    unsafe {
        x86_64::registers::model_specific::Efer::update(|f| {
            f.insert(x86_64::registers::model_specific::EferFlags::NO_EXECUTE_ENABLE)
        });
    }
    if !heap::init() { fail("kernel heap") }
    println!("[ OK ] NX enabled, kernel heap initialized");
    linux::init_syscall_msrs();
    scheduler::init();

    use cap::{Capability, Object, Rights};
    let compositor_ep = ipc::create_endpoint();
    let shell_in_ep = ipc::create_endpoint();
    let fs_ep = ipc::create_endpoint();
    let shell_reply_ep = ipc::create_endpoint();
    let app_reply_ep = ipc::create_endpoint();
    let disk_ep = ipc::create_endpoint();
    let disk_reply_ep = ipc::create_endpoint();
    let editor_in_ep = ipc::create_endpoint();
    let editor_reply_ep = ipc::create_endpoint();
    let linuxd_in_ep = ipc::create_endpoint();
    let lterm_in_ep = ipc::create_endpoint();
    let files_in_ep = ipc::create_endpoint();
    let files_reply_ep = ipc::create_endpoint();
    let settings_in_ep = ipc::create_endpoint();
    let settings_reply_ep = ipc::create_endpoint();
    let linux_fs_reply_ep = ipc::create_endpoint();
    let login_reply_ep = ipc::create_endpoint();
    let guardian_ep = ipc::create_endpoint();
    let net_ep = ipc::create_endpoint();
    let shell_net_reply_ep = ipc::create_endpoint();
    let assistant_in_ep = ipc::create_endpoint();
    let login_in_ep = ipc::create_endpoint();
    let broker_ep = ipc::create_endpoint();
    let assistant_net_reply_ep = ipc::create_endpoint();
    let send = |ep, badge| Capability { object: Object::Endpoint(ep), rights: Rights::SEND, badge };
    let recv = |ep| Capability { object: Object::Endpoint(ep), rights: Rights::RECV, badge: 0 };
    let io = |base, len| Capability { object: Object::IoPort { base, len }, rights: Rights::IN | Rights::OUT, badge: 0 };
    let irq = |line| Capability { object: Object::Irq(line), rights: Rights::RECV, badge: 0 };
    let map = |object| Capability { object, rights: Rights::MAP, badge: 0 };
    let log = send(compositor_ep, 0);

    println!("[ .. ] handing the screen to the user-mode compositor");
    let Some((fb_phys, fb_info)) = console::release_screen() else { fail("screen handover") };
    crate::fb::set(fb_phys, fb_info);

    let compositor_caps = [
        map(Object::Framebuffer), recv(compositor_ep), send(shell_in_ep, 0),
        io(0x70, 2), map(Object::Memory { max_pages: 9000 }),
        send(editor_in_ep, 0), send(lterm_in_ep, 21),
        send(files_in_ep, 0), // h7: events to the Files app (client badge 22)
        send(settings_in_ep, 0), // h8: events to the Settings app (client badge 23)
        // h9: key events to the login program while the disk is locked. The
        // compositor has NO file-server capability and never holds the passphrase.
        send(login_in_ep, 0),
        // h10: the user's decisions in permission dialogs, to the tool broker.
        send(broker_ep, 1),
        send(assistant_in_ep, 0), // h11: events to the AI assistant (client badge 25)
    ];
    // Security guardian: READ-ONLY kernel security events, reports from the
    // file server (badge 1), and alerts to the compositor (badge 24, the only
    // badge whose alerts the compositor shows). It cannot kill or change anything.
    let guardian_caps = [
        Capability { object: Object::SecurityEvents, rights: Rights::RECV, badge: 0 },
        recv(guardian_ep),
        send(compositor_ep, 24),
        // Its own log badge: only lines from badge 26 may carry "[guardian]".
        send(compositor_ep, 26),
    ];
    let input_caps = [io(0x60, 1), io(0x64, 1), irq(1), irq(12), send(compositor_ep, 1)];
    let disk_caps = [io(0x1f0, 8), io(0x3f6, 1), recv(disk_ep), send(disk_reply_ep, 0), log];
    let fs_caps = [
        recv(fs_ep), send(shell_reply_ep, 0), send(app_reply_ep, 0), log,
        // h4: disk requests; GRANT lets the fs hand its transfer buffer to the driver.
        Capability { object: Object::Endpoint(disk_ep), rights: Rights::SEND | Rights::GRANT, badge: 0 },
        recv(disk_reply_ep), send(editor_reply_ep, 0),
        send(linux_fs_reply_ep, 4),
        map(Object::Memory { max_pages: 64 }), // h8: transfer buffer shared with the disk driver
        send(files_reply_ep, 0),               // h9: replies to the Files app (badge 5)
        send(settings_reply_ep, 0),            // h10: replies to Settings (badge 6)
        send(login_reply_ep, 0),               // h11: replies to the login screen (badge 7)
        send(guardian_ep, 1),                  // h12: tamper/denial reports to the guardian
    ];
    // h4/h5: TCP sockets via the network driver (badge 1; its firewall only
    // lets the Terminal reach the host, 10.0.2.2).
    let shell_caps = [
        recv(shell_in_ep), send(compositor_ep, 10), send(fs_ep, 1), recv(shell_reply_ep),
        send(net_ep, 1), recv(shell_net_reply_ep),
    ];
    let app_caps = [send(fs_ep, 2), recv(app_reply_ep), log];
    let log_caps = [log];
    // Files: window channel with GRANT (shared buffer), file server badge 5 (sees /home/user only).
    let files_caps = [
        Capability { object: Object::Endpoint(compositor_ep), rights: Rights::SEND | Rights::GRANT, badge: 22 },
        recv(files_in_ep),
        map(Object::Memory { max_pages: 4096 }),
        send(fs_ep, 5),
        recv(files_reply_ep),
    ];
    // Settings: window (badge 23; the compositor also accepts desktop settings
    // only from this badge), its config folder via the fs (badge 6 -> /config),
    // and a READ-ONLY system information capability.
    let settings_caps = [
        Capability { object: Object::Endpoint(compositor_ep), rights: Rights::SEND | Rights::GRANT, badge: 23 },
        recv(settings_in_ep),
        map(Object::Memory { max_pages: 4096 }),
        send(fs_ep, 6),
        recv(settings_reply_ep),
        Capability { object: Object::SystemInfo, rights: Rights::RECV, badge: 0 },
    ];
    // AI assistant: an ordinary, capability-limited app. A window (badge 25),
    // the network ONLY as badge 2 (the net firewall allows just Ollama on the
    // host), and nothing else: no files, no system information, no keys.
    let assistant_caps = [
        Capability { object: Object::Endpoint(compositor_ep), rights: Rights::SEND | Rights::GRANT, badge: 25 },
        recv(assistant_in_ep),
        map(Object::Memory { max_pages: 4096 }),
        send(net_ep, 2),
        recv(assistant_net_reply_ep),
        send(broker_ep, 25), // h5: tool REQUESTS to the broker
    ];
    // Login: owns the passphrase and the ONLY disk-unlock capability (fs badge 7,
    // which can do nothing else). It gets key events and reports status only.
    let login_caps = [recv(login_in_ep), send(fs_ep, 7), recv(login_reply_ep), send(compositor_ep, 27)];
    // Tool broker: the assistant's requests go here, never to the compositor.
    // It can only ask the compositor (badge 28) and write audit lines (badge 29).
    let broker_caps = [recv(broker_ep), send(compositor_ep, 28), send(compositor_ep, 29), send(assistant_in_ep, 0)];
    let editor_caps = [
        Capability { object: Object::Endpoint(compositor_ep), rights: Rights::SEND | Rights::GRANT, badge: 20 },
        recv(editor_in_ep),
        map(Object::Memory { max_pages: 2048 }),
        send(fs_ep, 3),
        recv(editor_reply_ep),
    ];

    let vmmdev = pci::find(0x80ee, 0xcafe);
    let vboxmouse_caps = vmmdev.map(|dev| [
        io(dev.io_base, 4), map(Object::Dma { max_pages: 1 }), send(compositor_ep, 1),
    ]);

    let mut verified = 0usize;
    let mut refused = 0usize;
    for ((name, elf, sig), caps, required) in [
        (program!("compositor"), &compositor_caps[..], true),
        (program!("guardian"), &guardian_caps[..], true),
        (program!("login"), &login_caps[..], true),
        (program!("broker"), &broker_caps[..], true),
        (program!("input"), &input_caps[..], true),
        (program!("disk"), &disk_caps[..], true),
        (program!("fs"), &fs_caps[..], true),
        (program!("shell"), &shell_caps[..], true),
        (program!("texteditor"), &editor_caps[..], false),
        (program!("files"), &files_caps[..], false),
        (program!("settings"), &settings_caps[..], false),
        (program!("assistant"), &assistant_caps[..], false),
        (program!("app"), &app_caps[..], false),
    ] {
        let signature: &[u8; 64] = sig.try_into().unwrap_or_else(|_| fail("invalid embedded signature"));
        if !secboot::verify(name, elf, signature) {
            refused += 1;
            if required { fail(name); }
            println!("[FAIL] {} refused", name);
            continue;
        }
        match scheduler::spawn(elf, caps, process::Personality::Native, None) { Some(pid) => scheduler::set_name(pid, name), None => fail(name) }
        verified += 1;
        println!("[ OK ] spawned {}", name);

        if name == "input" {
            if let Some(caps) = &vboxmouse_caps {
                let (name, elf, sig) = program!("vboxmouse");
                let signature: &[u8; 64] = sig.try_into().unwrap_or_else(|_| fail("invalid embedded signature"));
                if !secboot::verify(name, elf, signature) { fail(name); }
                match scheduler::spawn(elf, caps, process::Personality::Native, None) { Some(pid) => scheduler::set_name(pid, name), None => fail(name) }
                verified += 1;
                println!("[ OK ] spawned {}", name);
            }
        }
    }

    // A real Linux binary: Alpine's busybox-static 1.37.0-r15 (Alpine signature
    // and hashes verified with tools/apk/verify_apk.py, then signed with our key).
    let linux_name = "busybox";
    let linuxapp: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../third_party/bin/busybox"));
    let linux_sig = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../third_party/bin/busybox.sig"));
    let linux_signature: &[u8; 64] = linux_sig.try_into().unwrap_or_else(|_| fail("invalid embedded signature"));
    if !secboot::verify(linux_name, linuxapp, linux_signature) { fail(linux_name); }
    let linuxapp_pid = scheduler::spawn_linux(linuxapp, &[], Some(linuxd_in_ep), &[b"vi", b"hello.txt"])
        .unwrap_or_else(|| fail(linux_name));
    scheduler::set_name(linuxapp_pid, "busybox vi");
    verified += 1;
    println!("[ OK ] spawned {}", linux_name);

    let linuxd_caps = [
        recv(linuxd_in_ep),
        Capability { object: Object::Process(linuxapp_pid), rights: Rights::CONTROL, badge: 0 },
        Capability { object: Object::Endpoint(compositor_ep), rights: Rights::SEND | Rights::GRANT, badge: 21 },
        recv(lterm_in_ep),
        send(fs_ep, 4),
        recv(linux_fs_reply_ep),
        map(Object::Memory { max_pages: 2048 }),
    ];
    let (linuxd_name, linuxd, linuxd_sig) = program!("linuxd");
    let linuxd_signature: &[u8; 64] = linuxd_sig.try_into().unwrap_or_else(|_| fail("invalid embedded signature"));
    if !secboot::verify(linuxd_name, linuxd, linuxd_signature) { fail(linuxd_name); }
    match scheduler::spawn(linuxd, &linuxd_caps, process::Personality::Native, None) { Some(pid) => scheduler::set_name(pid, linuxd_name), None => fail(linuxd_name) }
    verified += 1;
    println!("[ OK ] spawned {}", linuxd_name);

    let (hello_name, hello, hello_sig) = program!("hello");
    let hello_signature: &[u8; 64] = hello_sig.try_into().unwrap_or_else(|_| fail("invalid embedded signature"));
    let mut tampered = Vec::from(&hello[..]);
    if !tampered.is_empty() { let mid = tampered.len() / 2; tampered[mid] ^= 1; }
    // If signature checking accepts a corrupted image, nothing can be trusted: stop.
    if !secboot::self_test(&tampered, hello_signature) { fail("secure boot self-test"); }
    drop(tampered);
    if !secboot::verify(hello_name, hello, hello_signature) {
        refused += 1;
        println!("[FAIL] hello refused");
    } else {
        match scheduler::spawn(hello, &log_caps, process::Personality::Native, None) { Some(pid) => scheduler::set_name(pid, hello_name), None => fail(hello_name) }
        verified += 1;
        println!("[ OK ] spawned {}", hello_name);
    }

    let (sysfuzz_name, sysfuzz, sysfuzz_sig) = program!("sysfuzz");
    let sysfuzz_signature: &[u8; 64] = sysfuzz_sig.try_into().unwrap_or_else(|_| fail("invalid embedded signature"));
    if !secboot::verify(sysfuzz_name, sysfuzz, sysfuzz_signature) { fail(sysfuzz_name); }
    match scheduler::spawn_quiet(sysfuzz, &log_caps) { Some(pid) => scheduler::set_name(pid, sysfuzz_name), None => fail(sysfuzz_name) }
    verified += 1;
    println!("[ OK ] spawned {}", sysfuzz_name);

    if let Some(base) = pci::find_e1000() {
        // h3: socket requests from apps; h4: replies to the Terminal (badge 1).
        let net_caps = [io(base, 8), map(Object::Dma { max_pages: 64 }), log, recv(net_ep), send(shell_net_reply_ep, 0), send(assistant_net_reply_ep, 0)];
        let (name, elf, sig) = program!("net");
        let signature: &[u8; 64] = sig.try_into().unwrap_or_else(|_| fail("invalid embedded signature"));
        if !secboot::verify(name, elf, signature) { fail(name); }
        match scheduler::spawn(elf, &net_caps, process::Personality::Native, None) { Some(pid) => scheduler::set_name(pid, name), None => fail(name) }
        verified += 1;
        println!("[ OK ] spawned {}", name);
    }

    println!("[ OK ] user-space drivers started");
    println!("[SECBOOT] chain: kernel -> {} programs verified, {} refused", verified, refused);
    cpu_interrupts::enable();
    loop { x86_64::instructions::hlt(); }
}

fn fail(what: &str) -> ! { println!("[FAIL] {}", what); halt_forever() }
fn halt_forever() -> ! { cpu_interrupts::disable(); loop { x86_64::instructions::hlt(); } }

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    cpu_interrupts::disable();
    serial_println!("SecureOS panic: {}", info);
    halt_forever()
}
