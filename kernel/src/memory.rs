use bootloader_api::info::{MemoryRegionKind, MemoryRegions};
use spin::Mutex;
use x86_64::{
    structures::paging::{
        FrameAllocator, Mapper, OffsetPageTable, PageTable, PhysFrame, Size4KiB, Translate,
    },
    PhysAddr, VirtAddr,
};

pub type MapperType = OffsetPageTable<'static>;

pub static MAPPER: Mutex<Option<MapperType>> = Mutex::new(None);
pub static FRAMES: Mutex<Option<BootInfoFrameAllocator>> = Mutex::new(None);
static PHYS_OFFSET: Mutex<Option<VirtAddr>> = Mutex::new(None);

pub fn init(physical_memory_offset: u64, regions: &'static MemoryRegions) {
    let offset = VirtAddr::new(physical_memory_offset);
    // SAFETY: Bootloader provides the physical map and the active level-4 table.
    let mapper = unsafe { init_offset_page_table(offset) };
    // SAFETY: The bootloader memory map remains valid for the kernel lifetime.
    let allocator = unsafe { BootInfoFrameAllocator::new(regions) };
    *MAPPER.lock() = Some(mapper);
    *FRAMES.lock() = Some(allocator);
    *PHYS_OFFSET.lock() = Some(offset);

    crate::println!(
        "Usable memory: {} MiB",
        usable_bytes(regions) / (1024 * 1024)
    );
}

pub fn phys_offset() -> VirtAddr {
    PHYS_OFFSET.lock().unwrap_or_else(|| VirtAddr::zero())
}

pub fn allocate_frame() -> Option<PhysFrame<Size4KiB>> {
    x86_64::instructions::interrupts::without_interrupts(|| {
        FRAMES.lock().as_mut()?.allocate_frame()
    })
}

pub unsafe fn init_offset_page_table(offset: VirtAddr) -> MapperType {
    let level_4_table = unsafe { active_level_4_table(offset) };
    // SAFETY: The caller guarantees the active P4 is mapped at the physical offset.
    unsafe { OffsetPageTable::new(level_4_table, offset) }
}

unsafe fn active_level_4_table(offset: VirtAddr) -> &'static mut PageTable {
    use x86_64::registers::control::Cr3;
    let (frame, _) = Cr3::read();
    let pointer = (offset + frame.start_address().as_u64()).as_mut_ptr();
    // SAFETY: CR3 identifies the active table and the direct physical map covers it.
    unsafe { &mut *pointer }
}

pub fn translate_addr(address: VirtAddr, mapper: &MapperType) -> Option<PhysAddr> {
    mapper.translate_addr(address)
}

pub struct BootInfoFrameAllocator {
    regions: &'static MemoryRegions,
    region_index: usize,
    frame_index: usize,
}

impl BootInfoFrameAllocator {
    /// # Safety
    /// `regions` must accurately exclude memory already owned by the kernel.
    pub unsafe fn new(regions: &'static MemoryRegions) -> Self {
        Self { regions, region_index: 0, frame_index: 0 }
    }

    fn allocate_frame_inner(&mut self) -> Option<PhysFrame<Size4KiB>> {
        loop {
            let region = self.regions.iter().nth(self.region_index)?;
            if region.kind != MemoryRegionKind::Usable {
                self.region_index += 1;
                self.frame_index = 0;
                continue;
            }
            let start = region.start.checked_add((self.frame_index as u64).checked_mul(4096)?)?;
            if start.checked_add(4096)? > region.end {
                self.region_index += 1;
                self.frame_index = 0;
                continue;
            }
            self.frame_index += 1;
            if start != 0 {
                return Some(PhysFrame::containing_address(PhysAddr::new(start)));
            }
        }
    }
}

unsafe impl FrameAllocator<Size4KiB> for BootInfoFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame<Size4KiB>> {
        self.allocate_frame_inner()
    }
}

fn usable_bytes(regions: &MemoryRegions) -> u64 {
    regions.iter()
        .filter(|region| region.kind == MemoryRegionKind::Usable)
        .map(|region| region.end.saturating_sub(region.start))
        .fold(0, u64::saturating_add)
}
