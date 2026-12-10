use x86_64::structures::paging::PageTableFlags;

use crate::process::{Personality, Process, LINUX_LOW_BASE, LINUX_LOW_END, USER_BASE, USER_END};

const PAGE: u64 = 4096;

/// Loads the ELF and returns (entry, address of the program headers for AT_PHDR).
pub fn load(process: &mut Process, data: &[u8]) -> Option<(u64, u64)> {
    let mut segments = [crate::elf_parse::Segment {
        vaddr: 0,
        memsz: 0,
        file_offset: 0,
        filesz: 0,
        writable: false,
        executable: false,
    }; 32];

    // Native programs: high region only. Linux programs: classic low addresses
    // first (e.g. 0x400000), else the high region.
    let parsed = if process.personality == Personality::Linux {
        crate::elf_parse::parse(data, LINUX_LOW_BASE, LINUX_LOW_END, &mut segments)
            .or_else(|_| crate::elf_parse::parse(data, USER_BASE, USER_END, &mut segments))
    } else {
        crate::elf_parse::parse(data, USER_BASE, USER_END, &mut segments)
    };
    let (entry, count) = parsed.ok()?;
    // AT_PHDR: the program headers live at e_phoff inside the segment that maps file offset 0.
    let phoff = u64::from_le_bytes(data.get(32..40)?.try_into().ok()?);
    let phdr = segments.get(..count)?.iter()
        .find(|s| s.file_offset == 0 && s.filesz > phoff)
        .map_or(0, |s| s.vaddr + phoff);
    for segment in segments.get(..count)? {
        let end = segment.vaddr.checked_add(segment.memsz)?;
        let final_page = end.checked_add(PAGE - 1)? & !(PAGE - 1);
        let mut page = segment.vaddr & !(PAGE - 1);
        let mut flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
        if segment.writable {
            flags |= PageTableFlags::WRITABLE;
        }
        if !segment.executable {
            flags |= PageTableFlags::NO_EXECUTE;
        }

        while page < final_page {
            if !process.map_user_page(page, flags) {
                return None;
            }
            page = page.checked_add(PAGE)?;
        }

        let file_start = usize::try_from(segment.file_offset).ok()?;
        let file_len = usize::try_from(segment.filesz).ok()?;
        let file_end = file_start.checked_add(file_len)?;
        let bytes = data.get(file_start..file_end)?;
        if !process.copy_user_bytes(segment.vaddr, bytes) {
            return None;
        }
        if segment.memsz > segment.filesz
            && !process.zero_user_bytes(
                segment.vaddr.checked_add(segment.filesz)?,
                usize::try_from(segment.memsz - segment.filesz).ok()?,
            )
        {
            return None;
        }
    }

    Some((entry, phdr))
}
