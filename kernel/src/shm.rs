use alloc::vec::Vec;
use spin::Mutex;
use x86_64::structures::paging::{FrameAllocator, PhysFrame, Size4KiB};

use crate::cap::CapError;

pub struct Region {
    pub frames: Vec<PhysFrame<Size4KiB>>,
}

// Regions and their physical frames are intentionally never freed in v1.
static REGIONS: Mutex<Vec<Region>> = Mutex::new(Vec::new());
static MAPPED: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

pub fn create(pages: usize) -> Result<usize, CapError> {
    let mut regions = REGIONS.lock();
    let mut frames = Vec::with_capacity(pages);
    let mut allocator = crate::memory::FRAMES.lock();
    let allocator = allocator.as_mut().ok_or(CapError::Denied)?;

    for _ in 0..pages {
        let frame = allocator.allocate_frame().ok_or(CapError::Denied)?;
        let ptr = (crate::memory::phys_offset() + frame.start_address().as_u64())
            .as_mut_ptr::<u8>();
        // SAFETY: The allocator returned a newly allocated, exclusively owned frame covered by the physical-memory mapping.
        unsafe { core::ptr::write_bytes(ptr, 0, 4096) };
        frames.push(frame);
    }

    let id = regions.len();
    regions.push(Region { frames });
    Ok(id)
}

pub fn map(
    pid: usize,
    id: usize,
    mut map_frame: impl FnMut(usize, PhysFrame<Size4KiB>) -> Result<(), CapError>,
) -> Result<usize, CapError> {
    let regions = REGIONS.lock();
    let region = regions.get(id).ok_or(CapError::Denied)?;
    let mut mapped = MAPPED.lock();
    if mapped.contains(&(pid, id)) { return Err(CapError::Denied); }

    for (index, frame) in region.frames.iter().copied().enumerate() {
        map_frame(index, frame)?;
    }
    mapped.push((pid, id));
    Ok(region.frames.len())
}

/// Number of pages in a region, or None if the id is unknown.
pub fn pages(id: usize) -> Option<usize> {
    REGIONS.lock().get(id).map(|r| r.frames.len())
}
