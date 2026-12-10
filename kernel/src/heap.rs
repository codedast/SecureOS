use linked_list_allocator::LockedHeap;
use x86_64::{
    structures::paging::{FrameAllocator, Mapper, Page, PageTableFlags, Size4KiB},
    VirtAddr,
};

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();

const HEAP_START: u64 = 0x4444_4444_0000;
const HEAP_SIZE: usize = 1024 * 1024;

pub fn init() -> bool {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let mut mapper_guard = crate::memory::MAPPER.lock();
        let mut frames_guard = crate::memory::FRAMES.lock();
        let (Some(mapper), Some(frames)) = (mapper_guard.as_mut(), frames_guard.as_mut()) else {
            return false;
        };

        let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
        for address in (HEAP_START..HEAP_START + HEAP_SIZE as u64).step_by(4096) {
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(address));
            let Some(frame) = frames.allocate_frame() else {
                return false;
            };
            // SAFETY: The heap range is reserved for this initializer, and the
            // allocator supplies an unused frame for each page.
            let Ok(flush) = (unsafe { mapper.map_to(page, frame, flags, frames) }) else {
                return false;
            };
            flush.flush();
        }

        // SAFETY: The complete range is mapped writable and reserved exclusively
        // for the heap. Initialization runs once before any heap allocation.
        unsafe { ALLOCATOR.lock().init(HEAP_START as *mut u8, HEAP_SIZE) };
        true
    })
}
