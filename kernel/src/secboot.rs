static PUBLIC_KEY: &[u8; 32] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../keys/public.key"));

pub fn verify(name: &str, image: &[u8], sig: &[u8; 64]) -> bool {
    let valid = ed25519_compact::PublicKey::from_slice(PUBLIC_KEY)
        .and_then(|public_key| {
            ed25519_compact::Signature::from_slice(sig)
                .and_then(|signature| public_key.verify(image, &signature))
        })
        .is_ok();

    if valid {
        crate::println!("[SECBOOT] {}: signature OK", name);
    } else {
        crate::println!("[SECBOOT] {}: INVALID SIGNATURE - refused", name);
        crate::secevents::record_named(crate::secevents::SIGNATURE_REFUSED, 0, name);
    }

    valid
}
