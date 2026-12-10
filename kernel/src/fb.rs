use spin::Mutex;
use x86_64::{
    structures::paging::{PageTableFlags, PhysFrame, Size4KiB},
    VirtAddr,
};

use crate::{
    cap::{CapError, FramebufferInfo},
    process::{USER_BASE, USER_END},
};

struct Fb {
    phys: u64,
    info: FramebufferInfo,
    owner: Option<usize>,
}

static FRAMEBUFFER: Mutex<Option<Fb>> = Mutex::new(None);

pub fn set(phys: u64, info: FramebufferInfo) {
    *FRAMEBUFFER.lock() = Some(Fb {
        phys,
        info,
        owner: None,
    });
}

pub fn info() -> Option<FramebufferInfo> {
    FRAMEBUFFER.lock().as_ref().map(|fb| fb.info)
}

pub fn map(pid: usize, vaddr: u64) -> Result<u64, CapError> {
    let (phys, info, owner) = {
        let framebuffer = FRAMEBUFFER.lock();
        let fb = framebuffer.as_ref().ok_or(CapError::Denied)?;
        (fb.phys, fb.info, fb.owner)
    };

    if owner.is_some() {
        return Err(CapError::Denied);
    }
    if vaddr & 0xfff != 0 || vaddr < USER_BASE {
        return Err(CapError::Fault);
    }

    let byte_len = usize::try_from(info.byte_len).map_err(|_| CapError::Fault)?;
    if byte_len == 0 {
        return Err(CapError::Fault);
    }

    let len = u64::try_from(byte_len).map_err(|_| CapError::Fault)?;
    let end = vaddr.checked_add(len).ok_or(CapError::Fault)?;
    let rounded_end = end.checked_add(0xfff).ok_or(CapError::Fault)? & !0xfff;
    if rounded_end > USER_END {
        return Err(CapError::Fault);
    }

    let phys_offset = phys & 0xfff;
    let phys_start = phys.checked_sub(phys_offset).ok_or(CapError::Fault)?;
    let mapped_len = len.checked_add(phys_offset).ok_or(CapError::Fault)?;
    let page_count = mapped_len.checked_add(0xfff).ok_or(CapError::Fault)? / 0x1000;
    let virtual_end = vaddr
        .checked_add(page_count.checked_mul(0x1000).ok_or(CapError::Fault)?)
        .ok_or(CapError::Fault)?;
    if virtual_end > USER_END {
        return Err(CapError::Fault);
    }

    let result = crate::scheduler::with_current_mut(|process| {
        if process.pid != pid {
            return Err(CapError::Denied);
        }

        let mut address = vaddr;
        while address < virtual_end {
            if !process.user_page_is_unmapped(address) {
                return Err(CapError::Denied);
            }
            address = address.checked_add(0x1000).ok_or(CapError::Fault)?;
        }

        let flags = PageTableFlags::PRESENT
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::WRITABLE
            | PageTableFlags::NO_EXECUTE;
        let mut address = vaddr;
        let mut frame_phys = phys_start;
        while address < virtual_end {
            if !process.map_user_physical_page(address, frame_phys, flags) {
                return Err(CapError::Denied);
            }
            address = address.checked_add(0x1000).ok_or(CapError::Fault)?;
            frame_phys = frame_phys.checked_add(0x1000).ok_or(CapError::Fault)?;
        }
        Ok(())
    })
    .ok_or(CapError::Denied)?;

    result?;

    let mut framebuffer = FRAMEBUFFER.lock();
    let fb = framebuffer.as_mut().ok_or(CapError::Denied)?;
    if fb.owner.is_some() {
        return Err(CapError::Denied);
    }
    fb.owner = Some(pid);

    vaddr.checked_add(phys_offset).ok_or(CapError::Fault)
}
