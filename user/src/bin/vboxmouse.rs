#![no_std]
#![no_main]

use core::ptr::{read_volatile, write_volatile};

const DMA_VADDR: u64 = 0x4000_1800_0000;
const REQUEST_VERSION: u32 = 0x0001_0001;
const INTERFACE_VERSION: u32 = 0x0001_0004;
const REPORT_GUEST_INFO: u32 = 50;
const SET_MOUSE_STATUS: u32 = 2;
const GET_MOUSE_STATUS: u32 = 1;
const GUEST_CAN_ABSOLUTE: u32 = 0x1;
const NEW_PROTOCOL: u32 = 0x10;
const HOST_WANTS_ABSOLUTE: u32 = 0x2;

#[repr(C)]
struct Header {
    size: u32,
    version: u32,
    request_type: u32,
    rc: i32,
    reserved1: u32,
    reserved2: u32,
}

#[repr(C)]
struct GuestInfo {
    header: Header,
    interface_version: u32,
    os_type: u32,
}

#[repr(C)]
struct MouseStatus {
    header: Header,
    mouse_features: u32,
    pointer_x: i32,
    pointer_y: i32,
}

fn header(size: u32, request_type: u32) -> Header {
    Header {
        size,
        version: REQUEST_VERSION,
        request_type,
        rc: -1,
        reserved1: 0,
        reserved2: 0,
    }
}

fn main() -> ! {
    let (kind, detail) = match user::cap_info(0) {
        Ok(info) => info,
        Err(_) => user::exit(1),
    };
    if kind != 3 {
        user::exit(1);
    }
    let io_base = (detail & 0xffff) as u16;

    let physical = match user::dma_map(1, DMA_VADDR) {
        Ok(address) => address,
        Err(_) => user::exit(1),
    };
    if physical >= 0x1_0000_0000 {
        user::exit(1);
    }

    let page = DMA_VADDR as *mut u8;
    let info = GuestInfo {
        header: header(core::mem::size_of::<GuestInfo>() as u32, REPORT_GUEST_INFO),
        interface_version: INTERFACE_VERSION,
        os_type: 0,
    };
    // SAFETY: DMA_VADDR is the writable virtual mapping returned by the DMA capability.
    unsafe {
        write_volatile(page.cast::<GuestInfo>(), info);
    }
    if user::port_out32(0, io_base as u64, physical).is_err() {
        user::exit(1);
    }
    // SAFETY: The device synchronously completes the request before the volatile read.
    if unsafe { read_volatile(page.cast::<GuestInfo>()) }.header.rc != 0 {
        user::exit(1);
    }

    let status_ptr = page.cast::<MouseStatus>();
    let mut status = MouseStatus {
        header: header(core::mem::size_of::<MouseStatus>() as u32, SET_MOUSE_STATUS),
        mouse_features: GUEST_CAN_ABSOLUTE | NEW_PROTOCOL,
        pointer_x: 0,
        pointer_y: 0,
    };
    // SAFETY: DMA_VADDR is the writable virtual mapping returned by the DMA capability.
    unsafe { write_volatile(status_ptr, status); }
    if user::port_out32(0, io_base as u64, physical).is_err() {
        user::exit(1);
    }
    // SAFETY: The device synchronously completes the request before the volatile read.
    status = unsafe { read_volatile(status_ptr) };
    if status.header.rc != 0 {
        user::exit(1);
    }

    let mut previous = None;
    let mut iterations = 0u32;
    loop {
        status = MouseStatus {
            header: header(core::mem::size_of::<MouseStatus>() as u32, GET_MOUSE_STATUS),
            mouse_features: 0,
            pointer_x: 0,
            pointer_y: 0,
        };
        // SAFETY: DMA_VADDR is the writable virtual mapping returned by the DMA capability.
        unsafe { write_volatile(status_ptr, status); }
        if user::port_out32(0, io_base as u64, physical).is_ok() {
            // SAFETY: The device synchronously completes the request before the volatile read.
            status = unsafe { read_volatile(status_ptr) };
            if status.header.rc == 0
                && status.mouse_features & HOST_WANTS_ABSOLUTE != 0
                && (0..=0xffff).contains(&status.pointer_x)
                && (0..=0xffff).contains(&status.pointer_y)
            {
                let position = (status.pointer_x as u16, status.pointer_y as u16);
                if previous != Some(position) {
                    let [xl, xh] = position.0.to_le_bytes();
                    let [yl, yh] = position.1.to_le_bytes();
                    let _ = user::send_bytes(2, &[b'A', xl, xh, yl, yh]);
                    previous = Some(position);
                }
            }
        }

        iterations = iterations.wrapping_add(1);
        if iterations >= 2000 {
            iterations = 0;
            status = MouseStatus {
                header: header(core::mem::size_of::<MouseStatus>() as u32, SET_MOUSE_STATUS),
                mouse_features: GUEST_CAN_ABSOLUTE | NEW_PROTOCOL,
                pointer_x: 0,
                pointer_y: 0,
            };
            // SAFETY: DMA_VADDR is the writable virtual mapping returned by the DMA capability.
            unsafe { write_volatile(status_ptr, status); }
            let _ = user::port_out32(0, io_base as u64, physical);
        }
        let _ = user::yield_now();
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    main()
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    user::exit(1)
}
