#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const STDIN: usize = 0;
const STDOUT: usize = 1;

const O_RDONLY: usize = 0;
const O_WRONLY: usize = 1;
const O_CREAT: usize = 0o100;
const O_TRUNC: usize = 0o1000;

const TIOCGWINSZ: usize = 0x5413;
const TCGETS: usize = 0x5401;
const TCSETS: usize = 0x5402;
const ICANON: usize = 0x2;
const ECHO: usize = 0x8;

global_asm!(
    r#"
    .global _start
    .type _start,@function
_start:
    xor rbp, rbp
    and rsp, -16
    call rust_entry
    mov rdi, 0
    mov rax, 231
    syscall
    ud2
"#
);

#[repr(C)]
struct UtsName {
    sysname: [u8; 65],
    nodename: [u8; 65],
    release: [u8; 65],
    version: [u8; 65],
    machine: [u8; 65],
    domainname: [u8; 65],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WinSize {
    rows: u16,
    cols: u16,
    xpixel: u16,
    ypixel: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    iflag: u32,
    oflag: u32,
    cflag: u32,
    lflag: u32,
    line: u8,
    cc: [u8; 32],
    ispeed: u32,
    ospeed: u32,
}

#[inline(always)]
unsafe fn syscall6(
    number: usize,
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
    arg5: usize,
    arg6: usize,
) -> isize {
    let result: isize;
    // SAFETY: This issues the requested Linux x86_64 syscall using the ABI registers.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number as isize => result,
            in("rdi") arg1,
            in("rsi") arg2,
            in("rdx") arg3,
            in("r10") arg4,
            in("r8") arg5,
            in("r9") arg6,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    result
}

#[inline(always)]
unsafe fn syscall3(number: usize, arg1: usize, arg2: usize, arg3: usize) -> isize {
    // SAFETY: Unused syscall arguments are passed as zero.
    unsafe { syscall6(number, arg1, arg2, arg3, 0, 0, 0) }
}

fn write_all(bytes: &[u8]) {
    let mut written = 0;
    while written < bytes.len() {
        // SAFETY: The slice pointer and remaining length are valid for this write syscall.
        let result = unsafe {
            syscall3(
                1,
                STDOUT,
                bytes[written..].as_ptr() as usize,
                bytes.len() - written,
            )
        };
        if result <= 0 {
            return;
        }
        written += result as usize;
    }
}

fn write_str(text: &str) {
    write_all(text.as_bytes());
}

fn write_u64(mut value: u64) {
    let mut digits = [0u8; 20];
    let mut cursor = digits.len();
    if value == 0 {
        write_all(b"0");
        return;
    }
    while value != 0 {
        cursor -= 1;
        digits[cursor] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    write_all(&digits[cursor..]);
}

fn write_hex_byte(value: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    write_all(&[HEX[(value >> 4) as usize], HEX[(value & 0x0f) as usize]]);
}

fn write_c_string(bytes: &[u8]) {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    write_all(&bytes[..len]);
}

fn read_byte() -> Option<u8> {
    let mut byte = 0u8;
    // SAFETY: `byte` is writable for one byte and remains live during the syscall.
    let result = unsafe { syscall3(0, STDIN, &mut byte as *mut u8 as usize, 1) };
    if result == 1 {
        Some(byte)
    } else {
        None
    }
}

fn print_uname() {
    let mut info = UtsName {
        sysname: [0; 65],
        nodename: [0; 65],
        release: [0; 65],
        version: [0; 65],
        machine: [0; 65],
        domainname: [0; 65],
    };
    // SAFETY: `info` is a writable UtsName buffer as required by uname.
    let result = unsafe { syscall3(63, &mut info as *mut UtsName as usize, 0, 0) };
    write_str("uname: ");
    if result == 0 {
        write_c_string(&info.sysname);
        write_all(b" ");
        write_c_string(&info.release);
        write_all(b" ");
        write_c_string(&info.machine);
    } else {
        write_str("failed");
    }
    write_all(b"\r\n");
}

fn run_file_test() {
    let path = b"notes-linux.txt\0";
    let content = b"written by a Linux program\n";

    // SAFETY: `path` is NUL-terminated and valid for the open syscall.
    let fd = unsafe {
        syscall3(
            2,
            path.as_ptr() as usize,
            O_CREAT | O_TRUNC | O_WRONLY,
            0o644,
        )
    };
    if fd < 0 {
        write_str("file test: open for write failed\r\n");
        return;
    }

    // SAFETY: `content` is readable for its stated length and fd was returned by open.
    let written = unsafe {
        syscall3(
            1,
            fd as usize,
            content.as_ptr() as usize,
            content.len(),
        )
    };
    // SAFETY: fd is the descriptor returned by open above.
    unsafe {
        syscall3(3, fd as usize, 0, 0);
    }
    if written != content.len() as isize {
        write_str("file test: write failed\r\n");
        return;
    }

    // SAFETY: `path` remains a valid NUL-terminated pathname.
    let fd = unsafe { syscall3(2, path.as_ptr() as usize, O_RDONLY, 0) };
    if fd < 0 {
        write_str("file test: open for read failed\r\n");
        return;
    }

    let mut stat = [0u8; 144];
    // SAFETY: stat is a writable buffer larger than the Linux x86_64 struct stat.
    let stat_result = unsafe { syscall3(5, fd as usize, stat.as_mut_ptr() as usize, 0) };
    if stat_result == 0 {
        let mut size_bytes = [0u8; 8];
        size_bytes.copy_from_slice(&stat[48..56]);
        write_str("file size: ");
        write_u64(u64::from_ne_bytes(size_bytes));
        write_all(b"\r\n");
    } else {
        write_str("file size: fstat failed\r\n");
    }

    let mut buffer = [0u8; 128];
    // SAFETY: buffer is writable for its full length and fd is open for reading.
    let count = unsafe {
        syscall3(
            0,
            fd as usize,
            buffer.as_mut_ptr() as usize,
            buffer.len(),
        )
    };
    if count >= 0 {
        write_str("\x1b[36m");
        write_all(&buffer[..count as usize]);
        write_str("\x1b[0m");
        if count == 0 || buffer[count as usize - 1] != b'\n' {
            write_all(b"\r\n");
        }
    } else {
        write_str("file read failed\r\n");
    }
    // SAFETY: fd is the descriptor returned by the second open above.
    unsafe {
        syscall3(3, fd as usize, 0, 0);
    }
}

fn print_cwd_and_access() {
    let mut cwd = [0u8; 256];
    // SAFETY: cwd is writable for its full length as required by getcwd.
    let result = unsafe { syscall3(79, cwd.as_mut_ptr() as usize, cwd.len(), 0) };
    write_str("cwd: ");
    if result >= 0 {
        write_c_string(&cwd);
    } else {
        write_str("failed");
    }
    write_all(b"\r\n");

    let path = b"/etc/passwd\0";
    // SAFETY: path is a valid NUL-terminated pathname.
    let result = unsafe { syscall3(21, path.as_ptr() as usize, 0, 0) };
    write_str("access /etc/passwd errno: ");
    if result < 0 {
        write_u64((-result) as u64);
    } else {
        write_all(b"0");
    }
    write_all(b"\r\n");
}

fn raw_key_test() {
    let mut saved = Termios {
        iflag: 0,
        oflag: 0,
        cflag: 0,
        lflag: 0,
        line: 0,
        cc: [0; 32],
        ispeed: 0,
        ospeed: 0,
    };
    // SAFETY: saved is a writable Termios structure for TCGETS.
    let result = unsafe { syscall3(16, STDIN, TCGETS, &mut saved as *mut Termios as usize) };
    if result < 0 {
        write_str("raw mode unavailable\r\n");
        return;
    }

    let mut raw = saved;
    raw.lflag &= !((ICANON | ECHO) as u32);
    // SAFETY: raw is initialized and valid for TCSETS on the tty descriptor.
    let result = unsafe { syscall3(16, STDIN, TCSETS, &raw as *const Termios as usize) };
    if result < 0 {
        write_str("raw mode unavailable\r\n");
        return;
    }

    write_str("Press keys (q to quit):\r\n");
    loop {
        let Some(byte) = read_byte() else {
            break;
        };
        write_str("key: 0x");
        write_hex_byte(byte);
        if (0x20..=0x7e).contains(&byte) {
            write_str(" ");
            write_all(&[byte]);
        }
        write_all(b"\r\n");
        if byte == b'q' {
            break;
        }
    }

    // SAFETY: saved contains the original terminal settings obtained by TCGETS.
    unsafe {
        syscall3(16, STDIN, TCSETS, &saved as *const Termios as usize);
    }
}

fn canonical_test() {
    write_str("Type a line and press Enter: ");
    let mut buffer = [0u8; 128];
    // SAFETY: buffer is writable for its full length during the read syscall.
    let count = unsafe {
        syscall3(
            0,
            STDIN,
            buffer.as_mut_ptr() as usize,
            buffer.len(),
        )
    };
    write_str("you typed: ");
    if count > 0 {
        write_all(&buffer[..count as usize]);
        if buffer[count as usize - 1] != b'\n' {
            write_all(b"\r\n");
        }
    } else {
        write_all(b"\r\n");
    }
}

#[no_mangle]
extern "C" fn rust_entry() -> ! {
    write_str("\x1b[2J\x1b[H\x1b[1;32mSecureOS Linux compatibility test\x1b[0m\r\n");
    print_uname();

    // SAFETY: getpid takes no arguments.
    let pid = unsafe { syscall3(39, 0, 0, 0) };
    write_str("pid: ");
    if pid >= 0 {
        write_u64(pid as u64);
    } else {
        write_str("failed");
    }
    write_all(b"\r\n");

    let mut size = WinSize {
        rows: 0,
        cols: 0,
        xpixel: 0,
        ypixel: 0,
    };
    // SAFETY: size is writable for the TIOCGWINSZ ioctl.
    let result = unsafe { syscall3(16, STDOUT, TIOCGWINSZ, &mut size as *mut WinSize as usize) };
    if result == 0 {
        write_str("terminal: ");
        write_u64(size.cols as u64);
        write_all(b"x");
        write_u64(size.rows as u64);
        write_all(b"\r\n");
    } else {
        write_str("terminal: unknown\r\n");
    }

    run_file_test();
    print_cwd_and_access();
    raw_key_test();
    canonical_test();

    write_str("\x1b[1;33mAll tests done.\x1b[0m\r\n");
    // SAFETY: exit_group terminates the process with status zero.
    unsafe {
        syscall3(231, 0, 0, 0);
    }
    loop {
        // SAFETY: This is an unreachable fallback after exit_group.
        unsafe { asm!("ud2", options(noreturn)) }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    // SAFETY: exit_group terminates the process with the required panic status.
    unsafe {
        syscall3(231, 101, 0, 0);
    }
    loop {
        // SAFETY: This is an unreachable fallback after exit_group.
        unsafe { asm!("ud2", options(noreturn)) }
    }
}
