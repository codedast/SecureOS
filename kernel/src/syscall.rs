use crate::{
    cap::{self, CapError, Object, ObjectKind, Rights},
    process::{Personality, State, USER_BASE, USER_END},
    scheduler, trap::TrapFrame,
};

fn fail(frame: &mut TrapFrame, pid: usize, name: &str, error: CapError) {
    if !matches!(error, CapError::Empty) && !scheduler::current_is_quiet() {
        crate::println!("[CAP] pid {}: {} denied: {}", pid, name, error.reason());
        // frame.rax still holds the syscall number here.
        crate::secevents::record(crate::secevents::CAP_DENIED, frame.rax as u8, pid);
    }
    frame.rax = error.code();
}

pub fn handle(frame: &mut TrapFrame) -> bool {
    let pid = scheduler::current_pid();
    match frame.rax {
        0 => {
            let cap = scheduler::with_current(|p| cap::check(&p.caps, cap::handle(frame.rdi), ObjectKind::Console, Rights::WRITE));
            match cap {
                Some(Ok(_)) => {}
                Some(Err(e)) => { fail(frame, pid, "write", e); return false; }
                None => { fail(frame, pid, "write", CapError::BadHandle); return false; }
            }
            let len = frame.rdx as usize;
            if len > 256 || !validate(frame.rsi, len, false) {
                fail(frame, pid, "write", if len > 256 { CapError::TooBig } else { CapError::Fault });
                return false;
            }
            let mut data = [0u8; 256];
            // SAFETY: The bounded source range was validated in the current process.
            unsafe { core::ptr::copy_nonoverlapping(frame.rsi as *const u8, data.as_mut_ptr(), len) };
            if let Ok(text) = core::str::from_utf8(&data[..len]) {
                crate::serial::_print(core::format_args!("[pid {}] {}", pid, text));
            }
            frame.rax = len as u64;
            false
        }
        1 => { frame.rax = 0; true }
        2 => { scheduler::kill_current(); true }
        3 => { frame.rax = pid as u64; false }
        4 => send(frame, pid),
        5 => recv(frame, pid),
        6 => {
            let result = scheduler::with_current_mut(|p| p.caps.remove(cap::handle(frame.rdi)));
            match result {
                Some(Ok(_)) => frame.rax = 0,
                Some(Err(e)) => fail(frame, pid, "cap_drop", e),
                None => fail(frame, pid, "cap_drop", CapError::BadHandle),
            }
            false
        }
        7 => {
            let result = scheduler::with_current_mut(|p| {
                let source = p.caps.get(cap::handle(frame.rdi))?;
                let rights = Rights::from_bits(frame.rsi).ok_or(CapError::Denied)?;
                if !rights.is_subset_of(source.rights) { return Err(CapError::Denied); }
                p.caps.insert(cap::Capability { object: source.object, rights, badge: source.badge }).ok_or(CapError::Full)
            });
            match result {
                Some(Ok(v)) => frame.rax = v as u64,
                Some(Err(e)) => fail(frame, pid, "cap_derive", e),
                None => fail(frame, pid, "cap_derive", CapError::BadHandle),
            }
            false
        }
        8 => port_in(frame, pid),
        9 => port_out(frame, pid),
        10 => irq_wait(frame, pid),
        11 => fb_info(frame, pid),
        12 => fb_map(frame, pid),
        13 => port_in16(frame, pid),
        14 => port_out16(frame, pid),
        15 => port_in32(frame, pid),
        16 => port_out32(frame, pid),
        17 => dma_map(frame, pid),
        18 => cap_info(frame, pid),
        19 => mem_map(frame, pid),
        20 => shm_create(frame, pid),
        21 => shm_map(frame, pid),
        22 => peek(frame, pid),
        23 => poke(frame, pid),
        24 => resume(frame, pid),
        25 => kill_process(frame, pid),
        26 => sysinfo(frame, pid),
        27 => secevents(frame, pid),
        _ => { frame.rax = (-38i64) as u64; false }
    }
}

fn controlled_target(caller: usize, handle: u32) -> Result<usize, CapError> {
    let cap = scheduler::with_current(|p| cap::check(&p.caps, handle, ObjectKind::Process, Rights::CONTROL))
        .ok_or(CapError::BadHandle)??;
    let Object::Process(target) = cap.object else { return Err(CapError::Denied) };
    let valid = scheduler::with_pid(target, |p| {
        p.state != State::Dead && p.personality == Personality::Linux && p.supervisor.is_some()
    }).unwrap_or(false);
    if !valid || target == caller { return Err(CapError::Denied); }
    Ok(target)
}

fn peek(frame: &mut TrapFrame, pid: usize) -> bool {
    let len = frame.r10 as usize; // 4th argument register of our ABI
    if len > 4096 { fail(frame, pid, "peek", CapError::TooBig); return false; }
    if !validate(frame.rdx, len, true) { fail(frame, pid, "peek", CapError::Fault); return false; }
    let target = match controlled_target(pid, cap::handle(frame.rdi)) {
        Ok(v) => v, Err(e) => { fail(frame, pid, "peek", e); return false; }
    };
    let mut bounce = [0u8; 4096];
    let read = scheduler::with_pid(target, |p| p.read_user(frame.rsi, &mut bounce[..len])).unwrap_or(false);
    if !read { fail(frame, pid, "peek", CapError::Fault); return false; }
    let copied = scheduler::with_current_mut(|p| p.copy_user_bytes_writable(frame.rdx, &bounce[..len])).unwrap_or(false);
    frame.rax = if copied { len as u64 } else { CapError::Fault.code() };
    false
}

fn poke(frame: &mut TrapFrame, pid: usize) -> bool {
    let len = frame.r10 as usize; // 4th argument register of our ABI
    if len > 4096 { fail(frame, pid, "poke", CapError::TooBig); return false; }
    if !validate(frame.rdx, len, false) { fail(frame, pid, "poke", CapError::Fault); return false; }
    let target = match controlled_target(pid, cap::handle(frame.rdi)) {
        Ok(v) => v, Err(e) => { fail(frame, pid, "poke", e); return false; }
    };
    let mut bounce = [0u8; 4096];
    let read = scheduler::with_current(|p| p.read_user(frame.rdx, &mut bounce[..len])).unwrap_or(false);
    if !read { fail(frame, pid, "poke", CapError::Fault); return false; }
    let written = scheduler::with_pid_mut(target, |p| p.copy_user_bytes_writable(frame.rsi, &bounce[..len])).unwrap_or(false);
    frame.rax = if written { len as u64 } else { CapError::Fault.code() };
    false
}

fn resume(frame: &mut TrapFrame, pid: usize) -> bool {
    let target = match controlled_target(pid, cap::handle(frame.rdi)) {
        Ok(v) => v, Err(e) => { fail(frame, pid, "resume", e); return false; }
    };
    let resumed = scheduler::with_pid_mut(target, |p| {
        if p.state != State::Blocked { return false; }
        // SAFETY: `rsp` points to this live process's saved TrapFrame on its owned kernel stack.
        unsafe { (*(p.rsp as *mut TrapFrame)).rax = frame.rsi; }
        p.state = State::Ready;
        true
    }).unwrap_or(false);
    frame.rax = if resumed { 0 } else { (-1i64) as u64 };
    false
}

fn kill_process(frame: &mut TrapFrame, pid: usize) -> bool {
    let target = match controlled_target(pid, cap::handle(frame.rdi)) {
        Ok(v) => v, Err(e) => { fail(frame, pid, "kill", e); return false; }
    };
    let killed = scheduler::with_pid_mut(target, |p| {
        if p.state == State::Dead { false } else { p.state = State::Dead; true }
    }).unwrap_or(false);
    if killed { crate::println!("[linux] pid {} killed by supervisor", target); frame.rax = 0; }
    else { frame.rax = (-1i64) as u64; }
    false
}

fn send(frame: &mut TrapFrame, pid: usize) -> bool {
    let len = frame.rdx as usize;
    if len > crate::ipc::MAX_MESSAGE || !validate(frame.rsi, len, false) {
        fail(frame, pid, "send", if len > crate::ipc::MAX_MESSAGE { CapError::TooBig } else { CapError::Fault });
        return false;
    }
    let checked = scheduler::with_current(|p| {
        let endpoint = cap::check(&p.caps, cap::handle(frame.rdi), ObjectKind::Endpoint, Rights::SEND)?;
        let grant = if frame.r10 == u64::MAX { None } else {
            if !endpoint.rights.contains(Rights::GRANT) { return Err(CapError::Denied); }
            Some(p.caps.get(cap::handle(frame.r10))?)
        };
        Ok((endpoint, grant))
    });
    let (endpoint, grant) = match checked {
        Some(Ok(v)) => v,
        Some(Err(e)) => { fail(frame, pid, "send", e); return false; }
        None => { fail(frame, pid, "send", CapError::BadHandle); return false; }
    };
    let Object::Endpoint(id) = endpoint.object else { fail(frame, pid, "send", CapError::Denied); return false };
    let mut data = [0u8; crate::ipc::MAX_MESSAGE];
    // SAFETY: The bounded source range passed user-page validation.
    unsafe { core::ptr::copy_nonoverlapping(frame.rsi as *const u8, data.as_mut_ptr(), len) };
    match crate::ipc::send(id, &data[..len], grant, endpoint.badge) {
        Ok(()) => frame.rax = 0,
        Err(e) => fail(frame, pid, "send", e),
    }
    false
}

fn recv(frame: &mut TrapFrame, pid: usize) -> bool {
    let cap = scheduler::with_current(|p| cap::check(&p.caps, cap::handle(frame.rdi), ObjectKind::Endpoint, Rights::RECV));
    let cap = match cap {
        Some(Ok(v)) => v,
        Some(Err(e)) => { fail(frame, pid, "recv", e); return false; }
        None => { fail(frame, pid, "recv", CapError::BadHandle); return false; }
    };
    let Object::Endpoint(id) = cap.object else { fail(frame, pid, "recv", CapError::Denied); return false };
    let len = core::cmp::min(frame.rdx as usize, crate::ipc::MAX_MESSAGE);
    if !validate(frame.rsi, len, true) { fail(frame, pid, "recv", CapError::Fault); return false; }
    let mut message = match crate::ipc::recv(id) {
        Ok(v) => v, Err(e) => { fail(frame, pid, "recv", e); return false; }
    };
    let received = match message.cap.take() {
        Some(c) => match scheduler::with_current_mut(|p| p.caps.insert(c)) {
            Some(Some(v)) => v as u64, _ => { fail(frame, pid, "recv", CapError::Full); return false; }
        },
        None => u64::MAX,
    };
    let count = core::cmp::min(len, message.len);
    // SAFETY: The destination range was validated writable.
    unsafe { core::ptr::copy_nonoverlapping(message.data.as_ptr(), frame.rsi as *mut u8, count) };
    frame.rax = count as u64;
    frame.rdx = received;
    frame.r10 = message.badge;
    false
}

fn port_range(base: u16, len: u16, port: u16, width: u32) -> bool {
    let start = port as u32;
    let end = start.checked_add(width).unwrap_or(u32::MAX);
    let cap_start = base as u32;
    let cap_end = cap_start.checked_add(len as u32).unwrap_or(u32::MAX);
    start >= cap_start && end <= cap_end
}

fn port_cap(frame: &mut TrapFrame, pid: usize, rights: Rights, name: &str) -> Option<(u16, u16, u16)> {
    let cap = scheduler::with_current(|p| cap::check(&p.caps, cap::handle(frame.rdi), ObjectKind::IoPort, rights));
    let cap = match cap {
        Some(Ok(v)) => v, Some(Err(e)) => { fail(frame, pid, name, e); return None; }
        None => { fail(frame, pid, name, CapError::BadHandle); return None; }
    };
    let Object::IoPort { base, len } = cap.object else { fail(frame, pid, name, CapError::Denied); return None; };
    let Ok(port) = u16::try_from(frame.rsi) else { fail(frame, pid, "port", CapError::Denied); return None; };
    Some((base, len, port))
}

fn port_in(frame: &mut TrapFrame, pid: usize) -> bool {
    let Some((base, len, port)) = port_cap(frame, pid, Rights::IN, "port_in") else { return false };
    if !port_range(base, len, port, 1) { frame.rax = CapError::Denied.code(); return false; }
    let value: u8;
    // SAFETY: The capability and range check authorize this port read.
    unsafe { core::arch::asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags)) }
    frame.rax = value as u64; false
}

fn port_out(frame: &mut TrapFrame, pid: usize) -> bool {
    let Some((base, len, port)) = port_cap(frame, pid, Rights::OUT, "port_out") else { return false };
    if !port_range(base, len, port, 1) { frame.rax = CapError::Denied.code(); return false; }
    // SAFETY: The capability and range check authorize this port write.
    unsafe { core::arch::asm!("out dx, al", in("dx") port, in("al") frame.rdx as u8, options(nomem, nostack, preserves_flags)) }
    frame.rax = 0; false
}

fn port_in16(frame: &mut TrapFrame, pid: usize) -> bool {
    let Some((base, len, port)) = port_cap(frame, pid, Rights::IN, "port_in16") else { return false };
    if !port_range(base, len, port, 2) { frame.rax = CapError::Denied.code(); return false; }
    let value: u16;
    // SAFETY: Both port bytes are covered by the checked IoPort capability.
    unsafe { core::arch::asm!("in ax, dx", in("dx") port, out("ax") value, options(nomem, nostack, preserves_flags)) }
    frame.rax = value as u64; false
}

fn port_out16(frame: &mut TrapFrame, pid: usize) -> bool {
    let Some((base, len, port)) = port_cap(frame, pid, Rights::OUT, "port_out16") else { return false };
    if !port_range(base, len, port, 2) { frame.rax = CapError::Denied.code(); return false; }
    // SAFETY: Both port bytes are covered by the checked IoPort capability.
    unsafe { core::arch::asm!("out dx, ax", in("dx") port, in("ax") frame.rdx as u16, options(nomem, nostack, preserves_flags)) }
    frame.rax = 0; false
}

fn port_in32(frame: &mut TrapFrame, pid: usize) -> bool {
    let Some((base, len, port)) = port_cap(frame, pid, Rights::IN, "port_in32") else { return false };
    if !port_range(base, len, port, 4) { frame.rax = CapError::Denied.code(); return false; }
    let value: u32;
    // SAFETY: All four port bytes are covered by the checked IoPort capability.
    unsafe { core::arch::asm!("in eax, dx", in("dx") port, out("eax") value, options(nomem, nostack, preserves_flags)) }
    frame.rax = value as u64; false
}

fn port_out32(frame: &mut TrapFrame, pid: usize) -> bool {
    let Some((base, len, port)) = port_cap(frame, pid, Rights::OUT, "port_out32") else { return false };
    if !port_range(base, len, port, 4) { frame.rax = CapError::Denied.code(); return false; }
    // SAFETY: All four port bytes are covered by the checked IoPort capability.
    unsafe { core::arch::asm!("out dx, eax", in("dx") port, in("eax") frame.rdx as u32, options(nomem, nostack, preserves_flags)) }
    frame.rax = 0; false
}

fn irq_wait(frame: &mut TrapFrame, pid: usize) -> bool {
    let found = scheduler::with_current(|p| cap::check(&p.caps, cap::handle(frame.rdi), ObjectKind::Irq, Rights::RECV));
    match found {
        Some(Ok(cap::Capability { object: Object::Irq(n), .. })) if crate::interrupts::supports_irq(n) => {
            frame.rax = if crate::interrupts::take_irq(n) { 0 } else { CapError::Empty.code() };
        }
        Some(Ok(_)) => fail(frame, pid, "irq_wait", CapError::Denied),
        Some(Err(e)) => fail(frame, pid, "irq_wait", e),
        None => fail(frame, pid, "irq_wait", CapError::BadHandle),
    }
    false
}

fn fb_info(frame: &mut TrapFrame, pid: usize) -> bool {
    let cap = scheduler::with_current(|p| cap::check(&p.caps, cap::handle(frame.rdi), ObjectKind::Framebuffer, Rights::empty()));
    if let Some(Err(e)) = cap { fail(frame,pid,"fb_info",e); return false; }
    if cap.is_none() || !validate(frame.rsi, core::mem::size_of::<crate::cap::FramebufferInfo>(), true) {
        fail(frame,pid,"fb_info",CapError::Fault); return false;
    }
    let info = match crate::fb::info() { Some(v) => v, None => { fail(frame,pid,"fb_info",CapError::Denied); return false; } };
    // SAFETY: The entire destination is validated writable; the write permits unaligned pointers.
    unsafe { (frame.rsi as *mut crate::cap::FramebufferInfo).write_unaligned(info) }
    frame.rax = 0; false
}

fn fb_map(frame: &mut TrapFrame, pid: usize) -> bool {
    let cap = scheduler::with_current(|p| cap::check(&p.caps, cap::handle(frame.rdi), ObjectKind::Framebuffer, Rights::MAP));
    match cap {
        Some(Ok(_)) => {}
        Some(Err(e)) => { fail(frame,pid,"fb_map",e); return false; }
        None => { fail(frame,pid,"fb_map",CapError::BadHandle); return false; }
    }
    match crate::fb::map(pid, frame.rsi) { Ok(v) => frame.rax = v, Err(e) => fail(frame,pid,"fb_map",e) }
    false
}

fn dma_map(frame: &mut TrapFrame, pid: usize) -> bool {
    let checked = scheduler::with_current(|p| {
        let cap = cap::check(&p.caps, cap::handle(frame.rdi), ObjectKind::Dma, Rights::MAP)?;
        let Object::Dma { max_pages } = cap.object else { return Err(CapError::Denied) };
        if p.dma_pages >= max_pages { return Err(CapError::Denied); }
        Ok(())
    });
    match checked {
        Some(Ok(())) => {}
        Some(Err(e)) => { fail(frame, pid, "dma_map", e); return false; }
        None => { fail(frame, pid, "dma_map", CapError::BadHandle); return false; }
    }
    match scheduler::with_current_mut(|p| p.map_dma_page(frame.rsi)) {
        Some(Ok(phys)) => frame.rax = phys,
        Some(Err(e)) => fail(frame, pid, "dma_map", e),
        None => fail(frame, pid, "dma_map", CapError::BadHandle),
    }
    false
}

fn validate(ptr: u64, len: usize, writable: bool) -> bool {
    let end = match ptr.checked_add(len as u64) { Some(v) => v, None => return false };
    if len != 0 && (!(USER_BASE..USER_END).contains(&ptr) || end > USER_END) { return false; }
    scheduler::with_current(|p| {
        let required = if writable { x86_64::structures::paging::PageTableFlags::WRITABLE } else { x86_64::structures::paging::PageTableFlags::empty() };
        let mut page = ptr & !0xfff;
        while page < end {
            if !p.user_page_has_flags(page, required) { return false; }
            let Some(next) = page.checked_add(4096) else { return false };
            page = next;
        }
        true
    }).unwrap_or(false)
}

/// rax = kind (1 Console, 2 Endpoint, 3 IoPort, 4 Irq, 5 Framebuffer, 6 Dma, 7 Memory, 8 SharedMem, 9 Process).
/// rdx = detail (IoPort: base | len << 16; Irq: line; Dma/Memory: max_pages; SharedMem: pages; Process: pid).
/// r10 = rights bits.
fn cap_info(frame: &mut TrapFrame, pid: usize) -> bool {
    let found = scheduler::with_current(|p| p.caps.get(cap::handle(frame.rdi)));
    let cap = match found { Some(Ok(c)) => c, Some(Err(e)) => { fail(frame, pid, "cap_info", e); return false; }, None => { fail(frame, pid, "cap_info", CapError::BadHandle); return false; } };
    let (kind, detail) = match cap.object {
        Object::Console => (1, 0),
        Object::Endpoint(_) => (2, 0),
        Object::IoPort { base, len } => (3, base as u64 | (len as u64) << 16),
        Object::Irq(line) => (4, line as u64),
        Object::Framebuffer => (5, 0),
        Object::Dma { max_pages } => (6, max_pages as u64),
        Object::Memory { max_pages } => (7, max_pages as u64),
        Object::SharedMem(id) => (8, crate::shm::pages(id).unwrap_or(0) as u64),
        Object::Process(target) => (9, target as u64),
        Object::SystemInfo => (10, 0),
                Object::SecurityEvents => (11, 0),
    };
    frame.rax = kind; frame.rdx = detail; frame.r10 = cap.rights.bits() as u64; false
}

fn mem_map(frame: &mut TrapFrame, pid: usize) -> bool {
    let mapped = scheduler::with_current_mut(|p| {
        if p.personality != Personality::Native { return Err(CapError::Denied); }
        let cap = cap::check(&p.caps, cap::handle(frame.rdi), ObjectKind::Memory, Rights::MAP)?;
        let Object::Memory { max_pages } = cap.object else { return Err(CapError::Denied) };
        p.map_anon(frame.rsi, frame.rdx, max_pages)
    });
    match mapped {
        Some(Ok(())) => frame.rax = 0,
        Some(Err(e)) => fail(frame, pid, "mem_map", e),
        None => fail(frame, pid, "mem_map", CapError::BadHandle),
    }
    false
}

fn shm_create(frame: &mut TrapFrame, pid: usize) -> bool {
    let pages = match usize::try_from(frame.rsi) {
        Ok(pages) if (1..=4096).contains(&pages) => pages,
        _ => { fail(frame, pid, "shm_create", CapError::Denied); return false; }
    };
    let result = scheduler::with_current_mut(|p| {
        if p.personality != Personality::Native { return Err(CapError::Denied); }
        let cap = cap::check(&p.caps, cap::handle(frame.rdi), ObjectKind::Memory, Rights::MAP)?;
        let Object::Memory { max_pages } = cap.object else { return Err(CapError::Denied) };
        let count = u32::try_from(pages).map_err(|_| CapError::Denied)?;
        let total = p.mem_pages.checked_add(count).ok_or(CapError::Denied)?;
        if total > max_pages { return Err(CapError::Denied); }
        let id = crate::shm::create(pages)?;
        let handle = p.caps.insert(cap::Capability { object: Object::SharedMem(id), rights: Rights::MAP, badge: 0 }).ok_or(CapError::Full)?;
        p.mem_pages = total;
        Ok(handle)
    });
    match result {
        Some(Ok(handle)) => frame.rax = handle as u64,
        Some(Err(error)) => fail(frame, pid, "shm_create", error),
        None => fail(frame, pid, "shm_create", CapError::BadHandle),
    }
    false
}

fn shm_map(frame: &mut TrapFrame, pid: usize) -> bool {
    let checked = scheduler::with_current(|p| cap::check(&p.caps, cap::handle(frame.rdi), ObjectKind::SharedMem, Rights::MAP));
    let cap = match checked {
        Some(Ok(cap)) => cap,
        Some(Err(error)) => { fail(frame, pid, "shm_map", error); return false; }
        None => { fail(frame, pid, "shm_map", CapError::BadHandle); return false; }
    };
    let Object::SharedMem(id) = cap.object else { fail(frame, pid, "shm_map", CapError::Denied); return false; };
    const WINDOW: core::ops::Range<u64> = 0x4000_1c00_0000..0x4000_1f00_0000;
    let base = frame.rsi;
    let Some(pages) = crate::shm::pages(id) else { fail(frame, pid, "shm_map", CapError::Denied); return false };
    let end = (pages as u64).checked_mul(4096).and_then(|len| base.checked_add(len));
    if base & 0xfff != 0 || !WINDOW.contains(&base) || end.map_or(true, |e| e > WINDOW.end) {
        fail(frame, pid, "shm_map", CapError::Fault); return false;
    }
    let result = scheduler::with_current_mut(|p| {
        if !(0..pages as u64).all(|i| p.user_page_is_unmapped(base + i * 4096)) { return Err(CapError::Fault); }
        crate::shm::map(pid, id, |index, phys| {
            let address = base + index as u64 * 4096;
            p.map_shared_frame(address, phys).then_some(()).ok_or(CapError::Denied)
        }).map(|count| count as u64)
    });
    match result {
        Some(Ok(pages)) => frame.rax = pages,
        Some(Err(error)) => fail(frame, pid, "shm_map", error),
        None => fail(frame, pid, "shm_map", CapError::BadHandle),
    }
    false
}

/// 26 sysinfo(cap, index, buf): with a SystemInfo capability (RECV), writes a
/// 128-byte record for process `index` (0-based) into `buf` and returns 1, or
/// returns 0 when `index` is past the last process. READ-ONLY: it describes
/// capabilities but can never create, copy or change one.
/// Record: pid u32 | state u8 (0 ready, 1 running, 2 blocked, 3 dead) |
/// personality u8 (0 native, 1 linux) | name_len u8 | name[16] | cap_count u8 |
/// 16 x { kind u8 (cap_info kinds) | rights u8 | badge u16 | detail u16 }.
fn sysinfo(frame: &mut TrapFrame, pid: usize) -> bool {
    let allowed = scheduler::with_current(|p| cap::check(&p.caps, cap::handle(frame.rdi), ObjectKind::SystemInfo, Rights::RECV));
    match allowed {
        Some(Ok(_)) => {}
        Some(Err(e)) => { fail(frame, pid, "sysinfo", e); return false; }
        None => { fail(frame, pid, "sysinfo", CapError::BadHandle); return false; }
    }
    if !validate(frame.rdx, 128, true) { fail(frame, pid, "sysinfo", CapError::Fault); return false; }
    let Ok(index) = usize::try_from(frame.rsi) else { frame.rax = 0; return false };
    if index >= scheduler::process_count() { frame.rax = 0; return false; }
    let mut rec = [0u8; 128];
    let filled = scheduler::with_pid(index + 1, |p| {
        rec[..4].copy_from_slice(&(p.pid as u32).to_le_bytes());
        rec[4] = match p.state { State::Ready => 0, State::Running => 1, State::Blocked => 2, State::Dead => 3 };
        rec[5] = u8::from(p.personality == Personality::Linux);
        rec[6] = p.name_len;
        rec[7..23].copy_from_slice(&p.name);
        let mut count = 0usize;
        for h in 0..16u32 {
            let Ok(c) = p.caps.get(h) else { continue };
            let (kind, detail): (u8, u64) = match c.object {
                Object::Console => (1, 0),
                Object::Endpoint(id) => (2, id as u64),
                Object::IoPort { base, .. } => (3, base as u64),
                Object::Irq(line) => (4, line as u64),
                Object::Framebuffer => (5, 0),
                Object::Dma { max_pages } => (6, max_pages as u64),
                Object::Memory { max_pages } => (7, max_pages as u64),
                Object::SharedMem(id) => (8, id as u64),
                Object::Process(t) => (9, t as u64),
                Object::SystemInfo => (10, 0),
                Object::SecurityEvents => (11, 0),
            };
            let at = 24 + count * 6;
            rec[at] = kind;
            rec[at + 1] = c.rights.bits();
            rec[at + 2..at + 4].copy_from_slice(&(c.badge as u16).to_le_bytes());
            rec[at + 4..at + 6].copy_from_slice(&(detail as u16).to_le_bytes());
            count += 1;
        }
        rec[23] = count as u8;
    });
    if filled.is_none() { frame.rax = 0; return false; }
    let ok = scheduler::with_current_mut(|p| p.copy_user_bytes_writable(frame.rdx, &rec)).unwrap_or(false);
    frame.rax = if ok { 1 } else { CapError::Fault.code() };
    false
}

/// 27 secevents(cap, from_seq, buf): with a SecurityEvents capability (RECV),
/// copies the oldest stored kernel security event with seq >= from_seq into the
/// 32-byte `buf` and returns 1, or returns 0 when there is none. READ-ONLY:
/// nothing in user space can add, change or delete an event.
fn secevents(frame: &mut TrapFrame, pid: usize) -> bool {
    let allowed = scheduler::with_current(|p| cap::check(&p.caps, cap::handle(frame.rdi), ObjectKind::SecurityEvents, Rights::RECV));
    match allowed {
        Some(Ok(_)) => {}
        Some(Err(e)) => { fail(frame, pid, "secevents", e); return false; }
        None => { fail(frame, pid, "secevents", CapError::BadHandle); return false; }
    }
    if !validate(frame.rdx, crate::secevents::RECORD, true) { fail(frame, pid, "secevents", CapError::Fault); return false; }
    let mut rec = [0u8; crate::secevents::RECORD];
    let Ok(from) = u32::try_from(frame.rsi) else { frame.rax = 0; return false };
    if !crate::secevents::read(from, &mut rec) { frame.rax = 0; return false; }
    let ok = scheduler::with_current_mut(|p| p.copy_user_bytes_writable(frame.rdx, &rec)).unwrap_or(false);
    frame.rax = if ok { 1 } else { CapError::Fault.code() };
    false
}
