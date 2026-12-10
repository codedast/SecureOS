use spin::Lazy;
use x86_64::{
    structures::{
        gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector},
        tss::TaskStateSegment,
    },
    VirtAddr,
};

const DOUBLE_FAULT_IST_INDEX: u16 = 0;

#[repr(align(16))]
struct DoubleFaultStack([u8; 20 * 1024]);

static mut DF_STACK: DoubleFaultStack = DoubleFaultStack([0; 20 * 1024]);
static mut TSS: TaskStateSegment = TaskStateSegment::new();

static GDT: Lazy<(GlobalDescriptorTable, Selectors)> = Lazy::new(|| {
    let mut gdt = GlobalDescriptorTable::new();
    let kernel_code = gdt.append(Descriptor::kernel_code_segment());
    let kernel_data = gdt.append(Descriptor::kernel_data_segment());
    let user_data = gdt.append(Descriptor::user_data_segment());
    let user_code = gdt.append(Descriptor::user_code_segment());

    // SAFETY: These static objects have kernel lifetime; initialization occurs
    // once, before the GDT or TSS is loaded, with interrupts disabled.
    unsafe {
        let stack = core::ptr::addr_of!(DF_STACK.0) as *const u8 as u64;
        TSS.interrupt_stack_table[DOUBLE_FAULT_IST_INDEX as usize] =
            VirtAddr::new(stack + core::mem::size_of::<DoubleFaultStack>() as u64);
        let tss = &*core::ptr::addr_of!(TSS);
        let tss_selector = gdt.append(Descriptor::tss_segment(tss));
        (
            gdt,
            Selectors {
                kernel_code,
                kernel_data,
                user_data,
                user_code,
                tss: tss_selector,
            },
        )
    }
});

struct Selectors {
    kernel_code: SegmentSelector,
    kernel_data: SegmentSelector,
    user_data: SegmentSelector,
    user_code: SegmentSelector,
    tss: SegmentSelector,
}

pub fn init() {
    use x86_64::instructions::{
        segmentation::{CS, DS, ES, SS, Segment},
        tables::load_tss,
    };

    GDT.0.load();
    // SAFETY: Selectors reference valid descriptors in the freshly loaded GDT.
    unsafe {
        CS::set_reg(GDT.1.kernel_code);
        SS::set_reg(GDT.1.kernel_data);
        DS::set_reg(GDT.1.kernel_data);
        ES::set_reg(GDT.1.kernel_data);
        load_tss(GDT.1.tss);
    }
}

pub fn user_code_selector() -> SegmentSelector {
    GDT.1.user_code
}

pub fn user_data_selector() -> SegmentSelector {
    GDT.1.user_data
}

pub fn set_kernel_stack(top: VirtAddr) {
    // SAFETY: Only called with interrupts disabled on this single-CPU kernel;
    // the TSS is initialized before scheduling and no other writer exists.
    unsafe {
        (*core::ptr::addr_of_mut!(TSS)).privilege_stack_table[0] = top;
    }
}

pub const fn double_fault_ist_index() -> u16 {
    DOUBLE_FAULT_IST_INDEX
}
