use alloc::{boxed::Box, vec, vec::Vec};
use x86_64::{
    structures::paging::{
        mapper::TranslateResult, FrameAllocator, Mapper, OffsetPageTable, Page, PageTable,
        PageTableFlags, PhysFrame, Size4KiB, Translate,
    },
    VirtAddr,
};

use crate::{cap::{CapError, CapTable, Capability}, trap::TrapFrame};

pub const USER_BASE: u64 = 0x4000_0000_0000;
pub const USER_END: u64 = 0x4000_2000_0000;

/// Linux binaries are linked at low addresses (e.g. 0x400000). Linux-personality
/// processes may also use P4 slot 0, i.e. [LINUX_LOW_BASE, LINUX_LOW_END).
/// Page 0 stays unmapped so NULL dereferences still fault.
pub const LINUX_LOW_BASE: u64 = 0x1000;
pub const LINUX_LOW_END: u64 = 0x0000_0080_0000_0000;
const LINUX_LOW_P4_INDEX: usize = 0;

/// True when [addr, end) lies entirely inside ONE user region allowed for the
/// personality (never straddling two regions).
pub fn in_user_range(linux: bool, addr: u64, end: u64) -> bool {
    addr <= end && ((addr >= USER_BASE && end <= USER_END)
        || (linux && addr >= LINUX_LOW_BASE && end <= LINUX_LOW_END))
}
const USER_P4_INDEX: usize = 128;
const PAGE_SIZE: usize = 4096;
const STACK_PAGES: usize = 16;
const KERNEL_STACK_SIZE: usize = 16 * 1024;
const BRK_START: u64 = 0x4000_0800_0000;
const MMAP_START: u64 = 0x4000_0c00_0000;
const ANON_START: u64 = 0x4000_0800_0000;
const ANON_END: u64 = 0x4000_1000_0000;
const DMA_START: u64 = 0x4000_1800_0000;
const DMA_END: u64 = 0x4000_1c00_0000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State { Ready, Running, Blocked, Dead }

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Personality { Native, Linux }

pub struct Process {
    pub pid: usize,
    pub state: State,
    pub quiet: bool,
    pub personality: Personality,
    pub supervisor: Option<usize>,
    pub fs_base: u64,
    pub brk_start: u64,
    pub brk_cur: u64,
    pub mmap_next: u64,
    pub dma_pages: u16,
    pub mem_pages: u32,
    pub cr3: PhysFrame<Size4KiB>,
    kernel_stack: Box<[u8]>,
    pub rsp: u64,
    pub caps: CapTable,
    /// Program name for system information (set after spawn).
    pub name: [u8; 16],
    pub name_len: u8,
}

impl Process {
    pub fn new(
        pid: usize,
        elf: &[u8],
        caps: &[Capability],
        personality: Personality,
        quiet: bool,
        supervisor: Option<usize>,
        argv: &[&[u8]],
    ) -> Option<Self> {
        if elf.is_empty() || caps.len() > 16 { return None; }

        x86_64::instructions::interrupts::without_interrupts(|| {
            let offset = crate::memory::phys_offset();
            let p4_frame = {
                let kernel_mapper = crate::memory::MAPPER.lock();
                let kernel_p4 = kernel_mapper.as_ref()?.level_4_table();
                if !kernel_p4[USER_P4_INDEX].is_unused() { return None; }

                let p4_frame = crate::memory::FRAMES.lock().as_mut()?.allocate_frame()?;
                let p4_ptr = (offset + p4_frame.start_address().as_u64()).as_mut_ptr::<PageTable>();
                // SAFETY: The allocated frame is an unused page-table frame covered by the physical-memory mapping.
                unsafe {
                    p4_ptr.write(PageTable::new());
                    let p4 = &mut *p4_ptr;
                    for index in 0..512 { p4[index] = kernel_p4[index].clone(); }
                    // Linux processes get an EMPTY slot 0 for their low region. With
                    // dynamic_range_start in the upper half, the only kernel-side
                    // entry left there is the bootloader's identity-mapped
                    // trampoline, which is never used after boot.
                    if personality == Personality::Linux {
                        p4[LINUX_LOW_P4_INDEX].set_unused();
                    }
                }
                p4_frame
            };

            let mut table = CapTable::new();
            for capability in caps { table.insert(*capability)?; }

            let mut kernel_stack = vec![0u8; KERNEL_STACK_SIZE].into_boxed_slice();
            let top = (kernel_stack.as_mut_ptr() as usize + kernel_stack.len()) & !15;
            let frame_ptr = (top - core::mem::size_of::<TrapFrame>()) as *mut TrapFrame;
            let mut process = Self {
                pid, state: State::Ready, quiet, personality, supervisor, fs_base: 0,
                name: [0; 16], name_len: 0,
                brk_start: BRK_START, brk_cur: BRK_START, mmap_next: MMAP_START,
                dma_pages: 0, mem_pages: 0, cr3: p4_frame, kernel_stack,
                rsp: frame_ptr as u64, caps: table,
            };

            let (entry, phdr) = crate::elf::load(&mut process, elf)?;
            let stack_base = USER_END - (STACK_PAGES * PAGE_SIZE) as u64;
            for index in 0..STACK_PAGES {
                if !process.map_user_page(
                    stack_base + (index * PAGE_SIZE) as u64,
                    PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE |
                        PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
                ) { return None; }
            }
            let user_rsp = if personality == Personality::Linux {
                process.build_linux_stack(stack_base, argv, entry, phdr, elf)?
            } else { USER_END };

            // SAFETY: The trap frame lies within the owned aligned kernel stack.
            unsafe {
                frame_ptr.write(TrapFrame {
                    r15:0,r14:0,r13:0,r12:0,r11:0,r10:0,r9:0,r8:0,
                    rbp:0,rdi:0,rsi:0,rdx:0,rcx:0,rbx:0,rax:0,
                    vector:0,error:0,rip:entry,
                    cs:crate::gdt::user_code_selector().0 as u64,
                    rflags:0x202,rsp:user_rsp,ss:crate::gdt::user_data_selector().0 as u64,
                });
            }
            Some(process)
        })
    }

    /// Range check for this process's personality (see `in_user_range`).
    pub fn range_ok(&self, address: u64, end: u64) -> bool {
        in_user_range(self.personality == Personality::Linux, address, end)
    }

    /// Initial Linux stack: strings, AT_RANDOM bytes, then (16-byte aligned)
    /// argc, argv[], NULL, envp NULL, auxv pairs. Mirrors the SysV x86_64 ABI.
    fn build_linux_stack(&mut self, stack_base: u64, argv: &[&[u8]], entry: u64, phdr: u64, elf: &[u8]) -> Option<u64> {
        if argv.is_empty() || argv.len() > 8 { return None; }
        let mut sp = USER_END;
        let mut random = [0u8; 16];
        if !random_bytes(&mut random) { return None; }
        sp = sp.checked_sub(16)?;
        let random_addr = sp;
        if !self.copy_user_bytes(random_addr, &random) { return None; }
        let mut arg_ptrs = [0u64; 8];
        for (i, arg) in argv.iter().enumerate() {
            if arg.len() > 255 { return None; }
            sp = sp.checked_sub(arg.len() as u64 + 1)?;
            if !self.copy_user_bytes(sp, arg) || !self.copy_user_bytes(sp + arg.len() as u64, &[0]) { return None; }
            arg_ptrs[i] = sp;
        }
        let phnum = u16::from_le_bytes([*elf.get(56)?, *elf.get(57)?]) as u64;
        let mut words = [0u64; 40];
        let mut n = 0;
        let mut push = |w: u64, n: &mut usize| { words[*n] = w; *n += 1; };
        push(argv.len() as u64, &mut n);
        for p in &arg_ptrs[..argv.len()] { push(*p, &mut n); }
        push(0, &mut n);                         // argv NULL
        push(0, &mut n);                         // envp NULL
        for (k, v) in [(3u64, phdr), (4, 56), (5, phnum), (6, PAGE_SIZE as u64), (9, entry),
                       (11, 1000), (12, 1000), (13, 1000), (14, 1000), (23, 0), (25, random_addr)] {
            push(k, &mut n); push(v, &mut n);    // AT_PHDR .. AT_RANDOM
        }
        push(0, &mut n); push(0, &mut n);        // AT_NULL
        // SAFETY: `words[..n]` is initialized u64 data.
        let bytes = unsafe { core::slice::from_raw_parts(words.as_ptr() as *const u8, n * 8) };
        let rsp = sp.checked_sub(bytes.len() as u64)? & !15;
        if rsp < stack_base || !self.copy_user_bytes(rsp, bytes) { return None; }
        Some(rsp)
    }

    pub fn map_user_page(&mut self, address: u64, flags: PageTableFlags) -> bool {
        if !self.range_ok(address, address.saturating_add(0x1000)) || address & 0xfff != 0 { return false; }
        x86_64::instructions::interrupts::without_interrupts(|| {
            let offset = crate::memory::phys_offset();
            let p4 = (offset + self.cr3.start_address().as_u64()).as_mut_ptr::<PageTable>();
            let mut frames = crate::memory::FRAMES.lock();
            let frames = match frames.as_mut() { Some(v) => v, None => return false };
            let frame = match frames.allocate_frame() { Some(v) => v, None => return false };
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(address));
            // SAFETY: The process owns its private page table and the allocated frame is direct-mapped.
            let mut mapper = unsafe { OffsetPageTable::new(&mut *p4, offset) };
            if mapper.translate_page(page).is_ok() { return false; }
            // SAFETY: The page is unused and the frame is exclusively allocated.
            unsafe { mapper.map_to(page, frame, flags, frames).is_ok() }
        })
    }

    pub fn map_anon(&mut self, address: u64, pages: u64, max_pages: u32) -> Result<(), CapError> {
        if self.personality != Personality::Native { return Err(CapError::Denied); }
        let count = u32::try_from(pages).map_err(|_| CapError::Denied)?;
        let total = self.mem_pages.checked_add(count).ok_or(CapError::Denied)?;
        if total > max_pages { return Err(CapError::Denied); }
        let bytes = pages.checked_mul(PAGE_SIZE as u64).ok_or(CapError::Fault)?;
        let end = address.checked_add(bytes).ok_or(CapError::Fault)?;
        if count == 0 || address & (PAGE_SIZE as u64 - 1) != 0
            || address < ANON_START || end > ANON_END
        {
            return Err(CapError::Fault);
        }

        x86_64::instructions::interrupts::without_interrupts(|| {
            let range = (address..end).step_by(PAGE_SIZE);
            if !range.clone().all(|va| self.user_page_is_unmapped(va)) {
                return Err(CapError::Fault);
            }
            for va in range {
                let next = self.mem_pages.checked_add(1).ok_or(CapError::Denied)?;
                self.map_zeroed_page(va)?;
                self.mem_pages = next;
            }
            Ok(())
        })
    }

    pub fn map_dma_page(&mut self, address: u64) -> Result<u64, CapError> {
        if !(DMA_START..DMA_END).contains(&address) { return Err(CapError::Fault); }
        let next = self.dma_pages.checked_add(1).ok_or(CapError::Denied)?;
        let phys = self.map_zeroed_page(address)?;
        self.dma_pages = next;
        Ok(phys)
    }

    fn map_zeroed_page(&mut self, address: u64) -> Result<u64, CapError> {
        x86_64::instructions::interrupts::without_interrupts(|| {
            if !self.user_page_is_unmapped(address) { return Err(CapError::Fault); }
            let offset = crate::memory::phys_offset();
            let p4 = (offset + self.cr3.start_address().as_u64()).as_mut_ptr::<PageTable>();
            let mut frames = crate::memory::FRAMES.lock();
            let frames = frames.as_mut().ok_or(CapError::Denied)?;
            let frame = frames.allocate_frame().ok_or(CapError::Denied)?;
            let phys = frame.start_address().as_u64();
            let ptr = (offset + phys).as_mut_ptr::<u8>();
            // SAFETY: The newly allocated frame is exclusively owned and direct-mapped.
            unsafe { core::ptr::write_bytes(ptr, 0, PAGE_SIZE); }
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(address));
            // SAFETY: The process owns this page table and interrupts are disabled.
            let mut mapper = unsafe { OffsetPageTable::new(&mut *p4, offset) };
            // SAFETY: The destination is unmapped and the frame is newly and exclusively allocated.
            unsafe {
                mapper.map_to(
                    page, frame,
                    PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE
                        | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
                    frames,
                ).map_err(|_| CapError::Denied)?.flush();
            }
            Ok(phys)
        })
    }

    pub fn user_page_is_unmapped(&self, address: u64) -> bool {
        if !self.range_ok(address, address.saturating_add(0x1000)) || address & 0xfff != 0 { return false; }
        x86_64::instructions::interrupts::without_interrupts(|| {
            let offset = crate::memory::phys_offset();
            let p4 = (offset + self.cr3.start_address().as_u64()).as_mut_ptr::<PageTable>();
            // SAFETY: The process owns this page table and interrupts are disabled.
            let mapper = unsafe { OffsetPageTable::new(&mut *p4, offset) };
            matches!(mapper.translate(VirtAddr::new(address)), TranslateResult::NotMapped)
        })
    }

    pub fn map_user_physical_page(&mut self, address: u64, physical: u64, flags: PageTableFlags) -> bool {
        if !self.user_page_is_unmapped(address) || physical & 0xfff != 0
            || !self.range_ok(address, address.saturating_add(0x1000)) { return false; }
        x86_64::instructions::interrupts::without_interrupts(|| {
            let offset = crate::memory::phys_offset();
            let p4 = (offset + self.cr3.start_address().as_u64()).as_mut_ptr::<PageTable>();
            let mut frames = crate::memory::FRAMES.lock();
            let frames = match frames.as_mut() { Some(v) => v, None => return false };
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(address));
            let frame = PhysFrame::<Size4KiB>::containing_address(x86_64::PhysAddr::new(physical));
            // SAFETY: This process owns its page table; the physical frame is reserved for framebuffer mapping.
            let mut mapper = unsafe { OffsetPageTable::new(&mut *p4, offset) };
            // SAFETY: The page is unmapped and the framebuffer frame is deliberately shared device memory.
            unsafe { mapper.map_to(page, frame, flags, frames).is_ok() }
        })
    }

    fn write_user(&mut self, address: u64, len: usize, bytes: Option<&[u8]>, require_writable: bool) -> bool {
        let Some(end) = address.checked_add(len as u64) else { return false };
        if len == 0 { return true; }
        if !self.range_ok(address, end) { return false; }
        x86_64::instructions::interrupts::without_interrupts(|| {
            let offset = crate::memory::phys_offset();
            let p4 = (offset + self.cr3.start_address().as_u64()).as_mut_ptr::<PageTable>();
            // SAFETY: The process owns this page table and interrupts are disabled.
            let mapper = unsafe { OffsetPageTable::new(&mut *p4, offset) };
            let mut done = 0usize;
            while done < len {
                let va = address + done as u64;
                let chunk = core::cmp::min(len - done, (4096 - (va & 0xfff)) as usize);
                let phys = match mapper.translate(VirtAddr::new(va)) {
                    TranslateResult::Mapped { flags, .. }
                        if flags.contains(PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE)
                            && (!require_writable || flags.contains(PageTableFlags::WRITABLE)) =>
                    {
                        match mapper.translate_addr(VirtAddr::new(va)) { Some(p) => p, None => return false }
                    }
                    _ => return false,
                };
                let dst = (offset + phys.as_u64()).as_mut_ptr::<u8>();
                // SAFETY: The translated chunk stays within one checked user page via the direct map.
                unsafe {
                    match bytes {
                        Some(b) => core::ptr::copy_nonoverlapping(b[done..].as_ptr(), dst, chunk),
                        None => core::ptr::write_bytes(dst, 0, chunk),
                    }
                }
                done += chunk;
            }
            true
        })
    }

    pub fn copy_user_bytes(&mut self, address: u64, bytes: &[u8]) -> bool {
        self.write_user(address, bytes.len(), Some(bytes), false)
    }

    pub fn copy_user_bytes_writable(&mut self, address: u64, bytes: &[u8]) -> bool {
        self.write_user(address, bytes.len(), Some(bytes), true)
    }

    pub fn zero_user_bytes(&mut self, address: u64, len: usize) -> bool {
        self.write_user(address, len, None, false)
    }

    pub fn read_user(&self, address: u64, out: &mut [u8]) -> bool {
        let Some(end) = address.checked_add(out.len() as u64) else { return false };
        if out.is_empty() { return true; }
        if !self.range_ok(address, end) { return false; }
        x86_64::instructions::interrupts::without_interrupts(|| {
            let offset = crate::memory::phys_offset();
            let p4 = (offset + self.cr3.start_address().as_u64()).as_mut_ptr::<PageTable>();
            // SAFETY: The process owns this page table and interrupts are disabled.
            let mapper = unsafe { OffsetPageTable::new(&mut *p4, offset) };
            let mut done = 0usize;
            while done < out.len() {
                let va = address + done as u64;
                let chunk = core::cmp::min(out.len() - done, (4096 - (va & 0xfff)) as usize);
                let phys = match mapper.translate(VirtAddr::new(va)) {
                    TranslateResult::Mapped { flags, .. }
                        if flags.contains(PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE) =>
                    {
                        match mapper.translate_addr(VirtAddr::new(va)) { Some(p) => p, None => return false }
                    }
                    _ => return false,
                };
                let src = (offset + phys.as_u64()).as_ptr::<u8>();
                // SAFETY: The translated chunk stays within one checked user page via the direct map.
                unsafe { core::ptr::copy_nonoverlapping(src, out[done..].as_mut_ptr(), chunk); }
                done += chunk;
            }
            true
        })
    }

    pub fn user_page_has_flags(&self, address: u64, required: PageTableFlags) -> bool {
        if !self.range_ok(address, address.saturating_add(1)) { return false; }
        x86_64::instructions::interrupts::without_interrupts(|| {
            let offset = crate::memory::phys_offset();
            let p4 = (offset + self.cr3.start_address().as_u64()).as_mut_ptr::<PageTable>();
            // SAFETY: The process owns this page table and interrupts are disabled.
            let mapper = unsafe { OffsetPageTable::new(&mut *p4, offset) };
            matches!(mapper.translate(VirtAddr::new(address)),
                TranslateResult::Mapped { flags, .. } if flags.contains(PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | required))
        })
    }

    /// Maps one frame of a shared-memory region into this process (USER|W|NX).
    pub fn map_shared_frame(&mut self, address: u64, frame: PhysFrame<Size4KiB>) -> bool {
        if !(0x4000_1c00_0000..0x4000_1f00_0000).contains(&address)
            || address & 0xfff != 0 || !self.user_page_is_unmapped(address) { return false; }

        x86_64::instructions::interrupts::without_interrupts(|| {
            let offset = crate::memory::phys_offset();
            let p4 = (offset + self.cr3.start_address().as_u64()).as_mut_ptr::<PageTable>();
            let mut frames = crate::memory::FRAMES.lock();
            let Some(frames) = frames.as_mut() else { return false };
            // SAFETY: The process owns this page table and interrupts are disabled.
            let mut mapper = unsafe { OffsetPageTable::new(&mut *p4, offset) };
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(address));
            // SAFETY: The target is unmapped; the shared frame remains allocated for the kernel lifetime.
            unsafe {
                mapper.map_to(
                    page, frame,
                    PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE
                        | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
                    frames,
                ).map(|flush| flush.flush()).is_ok()
            }
        })
    }

    pub fn kernel_stack_top(&self) -> VirtAddr {
        VirtAddr::new((self.kernel_stack.as_ptr() as u64 + self.kernel_stack.len() as u64) & !15)
    }
}

fn random_bytes(out: &mut [u8]) -> bool {
    // SAFETY: CPUID checks RDRAND support before executing the instruction.
    let supported = unsafe {
        let result = core::arch::x86_64::__cpuid(1);
        result.ecx & (1 << 30) != 0
    };
    if !supported { return false; }
    for chunk in out.chunks_mut(8) {
        let mut value = 0u64;
        let mut success: u8;
        let mut tries = 0;
        loop {
            // SAFETY: RDRAND is executed only when the CPU feature was reported.
            unsafe {
                core::arch::asm!(
                    "rdrand {value}", "setc {success}",
                    value = out(reg) value, success = out(reg_byte) success,
                    options(nomem, nostack)
                );
            }
            if success != 0 { break; }
            tries += 1;
            if tries == 10 { return false; }
        }
        let bytes = value.to_ne_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    true
}

pub fn kernel_user_region_available() -> bool {
    crate::memory::MAPPER.lock().as_ref().is_some_and(
        |mapper| mapper.level_4_table()[USER_P4_INDEX].is_unused())
}
