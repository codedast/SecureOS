use std::{env, error::Error, path::PathBuf};

/// builder <kernel-elf> <out-image> [bios|uefi]  (default: uefi)
/// UEFI is the default: the firmware hands over the monitor's native resolution
/// through GOP, so the desktop adapts to whatever screen it runs on.
fn main() -> Result<(), Box<dyn Error>> {
    const USAGE: &str = "usage: builder <kernel-elf> <out-image> [bios|uefi]";

    let mut args = env::args_os().skip(1);
    let kernel = PathBuf::from(args.next().ok_or(USAGE)?);
    let out = PathBuf::from(args.next().ok_or(USAGE)?);
    let mode = args.next().map(|m| m.to_string_lossy().into_owned()).unwrap_or_else(|| "uefi".into());
    if args.next().is_some() {
        return Err(USAGE.into());
    }

    match mode.as_str() {
        "uefi" => bootloader::UefiBoot::new(&kernel).create_disk_image(&out)?,
        "bios" => bootloader::BiosBoot::new(&kernel).create_disk_image(&out)?,
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
