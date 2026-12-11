static PUBLIC_KEY: &[u8; 32] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../keys/public.key"));

fn signature_valid(image: &[u8], sig: &[u8; 64]) -> bool {
    ed25519_compact::PublicKey::from_slice(PUBLIC_KEY)
        .and_then(|public_key| {
            ed25519_compact::Signature::from_slice(sig)
                .and_then(|signature| public_key.verify(image, &signature))
        })
        .is_ok()
}

/// Boot self-test: a deliberately corrupted image MUST be refused. This is an
/// expected result, so it is only logged, never reported as a security event
/// (a fake alert at every boot would teach users to ignore real ones).
/// Returns false if the corrupted image was ACCEPTED, i.e. verification is broken.
pub fn self_test(image: &[u8], sig: &[u8; 64]) -> bool {
    if signature_valid(image, sig) {
        crate::println!("[SECBOOT] self-test FAILED: a tampered image was accepted");
        false
    } else {
        crate::println!("[SECBOOT] self-test OK: a tampered image is refused");
        true
    }
}

pub fn verify(name: &str, image: &[u8], sig: &[u8; 64]) -> bool {
    let valid = signature_valid(image, sig);
    if valid {
        crate::println!("[SECBOOT] {}: signature OK", name);
    } else {
        crate::println!("[SECBOOT] {}: INVALID SIGNATURE - refused", name);
        crate::secevents::record_named(crate::secevents::SIGNATURE_REFUSED, 0, name);
    }

    valid
}
