use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    ChaCha20Poly1305, Nonce, Tag, XChaCha20Poly1305, XNonce,
};
use core::sync::atomic::{compiler_fence, Ordering};
use sha2::Sha256;

pub fn zeroize(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: `byte` is an exclusive reference to a writable byte.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn derive_key(pass: &[u8], salt: &[u8; 16], key: &mut [u8; 32]) {
    pbkdf2::pbkdf2_hmac::<Sha256>(pass, salt, 100_000, key);
}

pub fn keycheck_make(key: &[u8; 32]) -> Option<([u8; 16], [u8; 16])> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut data = [0; 16];
    let result = cipher.encrypt_in_place_detached(
        Nonce::from_slice(&[0; 12]),
        b"SOSFS1-keycheck",
        &mut data,
    );
    match result {
        Ok(tag) => Some((data, tag.into())),
        Err(_) => {
            zeroize(&mut data);
            None
        }
    }
}

pub fn keycheck_ok(key: &[u8; 32], ct: &[u8; 16], tag: &[u8; 16]) -> bool {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut data = *ct;
    let authenticated = cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&[0; 12]),
            b"SOSFS1-keycheck",
            &mut data,
            Tag::from_slice(tag),
        )
        .is_ok();
    let all_zero = data.iter().fold(0u8, |acc, &byte| acc | byte) == 0;
    zeroize(&mut data);
    authenticated && all_zero
}

pub fn random_nonce() -> Option<[u8; 24]> {
    let mut nonce = [0; 24];
    for chunk in nonce.chunks_exact_mut(8) {
        chunk.copy_from_slice(&user::rdrand64()?.to_le_bytes());
    }
    Some(nonce)
}

fn aad(magic: &[u8; 6], index: u32) -> [u8; 10] {
    let mut bytes = [0; 10];
    bytes[..6].copy_from_slice(magic);
    bytes[6..].copy_from_slice(&index.to_le_bytes());
    bytes
}

pub fn seal_block(
    key: &[u8; 32],
    block: u32,
    nonce: &[u8; 24],
    data: &mut [u8; 4096],
) -> Option<[u8; 16]> {
    XChaCha20Poly1305::new(key.into())
        .encrypt_in_place_detached(XNonce::from_slice(nonce), &aad(b"SOSFS3", block), data)
        .ok()
        .map(Into::into)
}

fn open(
    key: &[u8; 32],
    aad: &[u8],
    nonce: &[u8; 24],
    tag: &[u8; 16],
    data: &mut [u8],
) -> bool {
    let ok = XChaCha20Poly1305::new(key.into())
        .decrypt_in_place_detached(XNonce::from_slice(nonce), aad, data, Tag::from_slice(tag))
        .is_ok();
    if !ok {
        zeroize(data);
    }
    ok
}

pub fn open_block(
    key: &[u8; 32],
    block: u32,
    nonce: &[u8; 24],
    tag: &[u8; 16],
    data: &mut [u8; 4096],
) -> bool {
    open(key, &aad(b"SOSFS3", block), nonce, tag, data)
}

pub fn open_v2_record(
    key: &[u8; 32],
    slot: usize,
    nonce: &[u8; 24],
    tag: &[u8; 16],
    data: &mut [u8; 4029],
) -> bool {
    match u32::try_from(slot) {
        Ok(slot) => open(key, &aad(b"SOSFS2", slot), nonce, tag, data),
        Err(_) => {
            zeroize(data);
            false
        }
    }
}
