const PT_LOAD: u32 = 1;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PAGE: u64 = 4096;

#[derive(Clone, Copy, Debug)]
pub struct Segment {
    pub vaddr: u64,
    pub memsz: u64,
    pub file_offset: u64,
    pub filesz: u64,
    pub writable: bool,
    pub executable: bool,
}

fn read16(data: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    let bytes = data.get(at..end)?;
    Some(u16::from_le_bytes([*bytes.first()?, *bytes.get(1)?]))
}

fn read32(data: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let bytes = data.get(at..end)?;
    Some(u32::from_le_bytes([
        *bytes.first()?, *bytes.get(1)?, *bytes.get(2)?, *bytes.get(3)?,
    ]))
}

fn read64(data: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    let bytes = data.get(at..end)?;
    Some(u64::from_le_bytes([
        *bytes.first()?, *bytes.get(1)?, *bytes.get(2)?, *bytes.get(3)?,
        *bytes.get(4)?, *bytes.get(5)?, *bytes.get(6)?, *bytes.get(7)?,
    ]))
}

pub fn parse(
    data: &[u8],
    user_base: u64,
    user_end: u64,
    out: &mut [Segment; 32],
) -> Result<(u64, usize), &'static str> {
    if data.len() < 64
        || data.get(0..4) != Some(b"\x7fELF")
        || data.get(4) != Some(&2)
        || data.get(5) != Some(&1)
        || read16(data, 16) != Some(ET_EXEC)
        || read16(data, 18) != Some(EM_X86_64)
    {
        return Err("invalid ELF header");
    }

    let entry = read64(data, 24).ok_or("truncated ELF header")?;
    let phoff = read64(data, 32).ok_or("truncated ELF header")?;
    let phentsize = read16(data, 54).ok_or("truncated ELF header")?;
    let phnum = read16(data, 56).ok_or("truncated ELF header")?;
    if phentsize < 56 || phnum == 0 {
        return Err("invalid program header table");
    }

    let mut count = 0usize;
    let mut entry_exec = false;

    for index in 0..usize::from(phnum) {
        let displacement = (index as u64)
            .checked_mul(u64::from(phentsize))
            .ok_or("program header overflow")?;
        let offset = phoff
            .checked_add(displacement)
            .ok_or("program header overflow")?;
        let offset = usize::try_from(offset).map_err(|_| "program header out of bounds")?;
        let header_end = offset.checked_add(56).ok_or("program header overflow")?;
        if data.get(offset..header_end).is_none() {
            return Err("program header out of bounds");
        }

        if read32(data, offset) != Some(PT_LOAD) {
            continue;
        }

        let flags = read32(data, offset.checked_add(4).ok_or("header overflow")?)
            .ok_or("truncated program header")?;
        let file_offset = read64(data, offset.checked_add(8).ok_or("header overflow")?)
            .ok_or("truncated program header")?;
        let vaddr = read64(data, offset.checked_add(16).ok_or("header overflow")?)
            .ok_or("truncated program header")?;
        let filesz = read64(data, offset.checked_add(32).ok_or("header overflow")?)
            .ok_or("truncated program header")?;
        let memsz = read64(data, offset.checked_add(40).ok_or("header overflow")?)
            .ok_or("truncated program header")?;
        let align = read64(data, offset.checked_add(48).ok_or("header overflow")?)
            .ok_or("truncated program header")?;

        if memsz < filesz
            || (align != 0 && (align & align.wrapping_sub(1)) != 0)
            || flags & PF_W != 0 && flags & PF_X != 0
        {
            return Err("invalid load segment");
        }

        let end = vaddr.checked_add(memsz).ok_or("segment address overflow")?;
        let file_end = file_offset
            .checked_add(filesz)
            .ok_or("segment file range overflow")?;
        if vaddr < user_base
            || end > user_end
            || file_end > data.len() as u64
            || count >= out.len()
        {
            return Err("load segment out of range");
        }

        let rounded_end = end
            .checked_add(PAGE - 1)
            .ok_or("segment page range overflow")?
            & !(PAGE - 1);
        let page_start = vaddr & !(PAGE - 1);
        for existing in out.get(..count).ok_or("segment count overflow")? {
            let existing_end = existing
                .vaddr
                .checked_add(existing.memsz)
                .ok_or("existing segment overflow")?;
            if vaddr < existing_end && existing.vaddr < end {
                return Err("overlapping load segments");
            }
            let existing_page_start = existing.vaddr & !(PAGE - 1);
            let existing_page_end = existing_end
                .checked_add(PAGE - 1)
                .ok_or("existing page range overflow")?
                & !(PAGE - 1);
            if page_start < existing_page_end && existing_page_start < rounded_end {
                return Err("overlapping load segment pages");
            }
        }

        let executable = flags & PF_X != 0;
        out[count] = Segment {
            vaddr,
            memsz,
            file_offset,
            filesz,
            writable: flags & PF_W != 0,
            executable,
        };
        count += 1;

        if executable && entry >= vaddr && entry < end {
            entry_exec = true;
        }
    }

    if !entry_exec {
        return Err("entry is not in an executable segment");
    }
    Ok((entry, count))
}
