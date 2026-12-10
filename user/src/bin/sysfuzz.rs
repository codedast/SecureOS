#![no_std]
#![no_main]


use core::arch::asm;

const H0: u64 = 0;
const USER_BASE: u64 = 0x4000_0000_0000;
const USER_END: u64 = 0x4000_2000_0000;

#[repr(align(16))]
struct StackBuffer([u8; 128]);

static mut STACK_BUFFER: StackBuffer = StackBuffer([0; 128]);

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn syscall(number: u64, args: [u64; 4]) {
    // SAFETY: The fuzz process intentionally exercises the documented syscall
    // register ABI; all supplied pointers are arbitrary values by test design.
    unsafe {
        asm!(
            "int 0x80",
            in("rax") number,
            in("rdi") args[0],
            in("rsi") args[1],
            in("rdx") args[2],
            inout("r10") args[3] => _,
            lateout("rax") _,
            lateout("rdx") _,
            options(nostack)
        );
    }
}

fn report(text: &[u8]) {
    // h0 is a DISPLAY endpoint (SEND), so report with send(), no capability grant.
    syscall(4, [H0, text.as_ptr() as u64, text.len() as u64, u64::MAX]);
}

fn main() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut i = 0u64;
    while i < 300_000 {
        let roll = rng.next();
        let mut number = if roll % 32 == 0 {
            rng.next()
        } else {
            rng.next() % 21
        };
        if number == 2 { number = 3; }

        // SAFETY: only the address is taken; no reference to the static is created.
        let stack_address = unsafe { core::ptr::addr_of_mut!(STACK_BUFFER.0) } as u64;
        let choices = [
            rng.next() % 21,
            rng.next(),
            0xffff_8000_0000_0000 | (rng.next() & 0x0000_7fff_ffff_ffff),
            0x80_0000_0000,
            USER_BASE - 1,
            USER_END - 8,
            USER_END - 16,
            stack_address,
            0,
            u64::MAX,
        ];
        let args = [
            choices[(rng.next() as usize) % choices.len()],
            choices[(rng.next() as usize) % choices.len()],
            choices[(rng.next() as usize) % choices.len()],
            choices[(rng.next() as usize) % choices.len()],
        ];

        // Never drop the sole display/send capability in slot zero.
        if number == 6 && args[0] == H0 {
            number = 20;
        }
        syscall(number, args);
        i += 1;

        if i % 50_000 == 0 {
            report(b"[sysfuzz] 50000 calls, kernel alive\n");
        }
    }

    report(b"[sysfuzz] done: 300000 random syscalls survived\n");
}

user::entry!(main);
