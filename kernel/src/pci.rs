use core::arch::asm;

const CONFIG_ADDRESS: u16 = 0xcf8;
const CONFIG_DATA: u16 = 0xcfc;
const E1000_VENDOR: u16 = 0x8086;
const E1000_DEVICE: u16 = 0x100e;
const VMMDEV_VENDOR: u16 = 0x80ee;
const VMMDEV_DEVICE: u16 = 0xcafe;

#[derive(Clone, Copy)]
pub struct PciDevice {
    pub bus: u8,
    pub dev: u8,
    pub io_base: u16,
}

fn read32(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    let address = 0x8000_0000
        | ((bus as u32) << 16)
        | ((device as u32) << 11)
        | ((function as u32) << 8)
        | ((offset as u32) & 0xfc);
    // SAFETY: Access is restricted to the PCI configuration address/data ports.
    unsafe {
        asm!("out dx, eax", in("dx") CONFIG_ADDRESS, in("eax") address,
            options(nomem, nostack, preserves_flags));
        let value: u32;
        asm!("in eax, dx", in("dx") CONFIG_DATA, out("eax") value,
            options(nomem, nostack, preserves_flags));
        value
    }
}

fn write32(bus: u8, device: u8, function: u8, offset: u8, value: u32) {
    let address = 0x8000_0000
        | ((bus as u32) << 16)
        | ((device as u32) << 11)
        | ((function as u32) << 8)
        | ((offset as u32) & 0xfc);
    // SAFETY: Access is restricted to the PCI configuration address/data ports.
    unsafe {
        asm!("out dx, eax", in("dx") CONFIG_ADDRESS, in("eax") address,
            options(nomem, nostack, preserves_flags));
        asm!("out dx, eax", in("dx") CONFIG_DATA, in("eax") value,
            options(nomem, nostack, preserves_flags));
    }
}

pub fn find(vendor: u16, device_id: u16) -> Option<PciDevice> {
    for bus in 0..=255u8 {
        for dev in 0..32u8 {
            if read32(bus, dev, 0, 0) != ((device_id as u32) << 16 | vendor as u32) {
                continue;
            }

            let mut io_base = None;
            for bar in 0..6u8 {
                let value = read32(bus, dev, 0, 0x10 + bar * 4);
                if value & 1 != 0 {
                    let base = (value & !3) as u16;
                    if base != 0 {
                        io_base = Some(base);
                        break;
                    }
                }
            }

            let Some(io_base) = io_base else { continue };
            let command_status = read32(bus, dev, 0, 4);
            write32(bus, dev, 0, 4, (command_status & 0xffff) | 0x5);

            if vendor == VMMDEV_VENDOR && device_id == VMMDEV_DEVICE {
                crate::println!("[pci] vmmdev at {:02x}:{:02x}.0 io={:#06x}", bus, dev, io_base);
            }
            return Some(PciDevice { bus, dev, io_base });
        }
    }
    None
}

pub fn find_e1000() -> Option<u16> {
    let found = find(E1000_VENDOR, E1000_DEVICE);
    if let Some(device) = found {
        crate::println!("[pci] e1000 at {:02x}:{:02x}.0 io={:#06x}",
            device.bus, device.dev, device.io_base);
        Some(device.io_base)
    } else {
        crate::println!("[pci] no e1000");
        None
    }
}
