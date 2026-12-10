use super::crypto::{open_block, random_nonce, seal_block, zeroize};
use core::sync::atomic::{compiler_fence, AtomicBool, Ordering};

pub const BLOCK_SIZE: usize = 4096;
const SECTOR_SIZE: usize = 512;
const TRANSFER: usize = 0x4000_1C00_0000;
const MAX_SECTORS: usize = 64;
const DISK_SEND: u64 = 4;
const DISK_RECV: u64 = 5;
const POLLS: usize = 2_000_000;
const MAX_BLOCKS: u32 = 1 << 20;
const ENTRIES: u32 = 102;
const ENTRY_SIZE: usize = 40;
const CACHE_SLOTS: usize = 8;
const EMPTY: u32 = u32::MAX;
const MAGIC: &[u8; 8] = b"SOSFS3\0\0";

static DISK_CLAIMED: AtomicBool = AtomicBool::new(false);
static mut DATA_CACHE: [[u8; BLOCK_SIZE]; CACHE_SLOTS] = [[0; BLOCK_SIZE]; CACHE_SLOTS];

pub struct Disk {
    failed: bool,
    sectors: Option<u32>,
}

impl Disk {
    pub fn init() -> Option<Self> {
        // This mailbox pair and fixed mapping have exactly one owner. Do not
        // rebind after a timeout: a late reply has no transaction identifier.
        if DISK_CLAIMED.swap(true, Ordering::AcqRel) {
            return None;
        }
        let handle = user::shm_create(8, 8).ok()?;
        user::shm_map(handle, TRANSFER as u64).ok()?;
        user::send_with_grant(DISK_SEND, b"B", handle).ok()?;
        let mut disk = Self {
            failed: false,
            sectors: None,
        };
        if disk.reply(&mut [0; 8], 1) {
            Some(disk)
        } else {
            None
        }
    }

    fn reply(&mut self, buf: &mut [u8], ok_len: usize) -> bool {
        for _ in 0..POLLS {
            match user::recv(DISK_RECV, buf) {
                Ok(msg) if msg.cap.is_none() => {
                    if msg.len == ok_len && msg.len <= buf.len() && buf.first() == Some(&b'O') {
                        return true;
                    }
                    if msg.len == 1 && buf.first() == Some(&b'E') {
                        return false;
                    }
                    break;
                }
                Err(-11) => { let _ = user::yield_now(); }
                _ => break,
            }
        }
        self.failed = true;
        false
    }

    fn request(&mut self, req: &[u8], reply: &mut [u8], ok_len: usize) -> bool {
        if self.failed {
            return false;
        }
        compiler_fence(Ordering::SeqCst);
        let _ = user::send_bytes(DISK_SEND, req);
        let ok = self.reply(reply, ok_len);
        compiler_fence(Ordering::SeqCst);
        ok
    }

    pub fn sectors(&mut self) -> Option<u32> {
        if self.failed {
            return None;
        }
        if let Some(sectors) = self.sectors {
            return Some(sectors);
        }
        let mut reply = [0; 8];
        if !self.request(b"I", &mut reply, 5) {
            return None;
        }
        let sectors = u32::from_le_bytes(reply[1..5].try_into().ok()?);
        self.sectors = Some(sectors);
        Some(sectors)
    }

    fn valid_range(&self, lba: u32, count: usize) -> bool {
        !self.failed
            && (1..=MAX_SECTORS).contains(&count)
            && match lba.checked_add(count as u32) {
                Some(end) => self.sectors.map_or(true, |sectors| end <= sectors),
                None => false,
            }
    }

    fn transfer_request(op: u8, lba: u32, count: usize) -> [u8; 7] {
        let mut req = [op; 7];
        req[1..5].copy_from_slice(&lba.to_le_bytes());
        req[5..7].copy_from_slice(&(count as u16).to_le_bytes());
        req
    }

    /// On failure, `out` is unchanged.
    pub fn read_sectors(&mut self, lba: u32, count: usize, out: &mut [u8]) -> bool {
        if !self.valid_range(lba, count) || out.len() != count * SECTOR_SIZE {
            return false;
        }
        let req = Self::transfer_request(b'R', lba, count);
        if !self.request(&req, &mut [0; 8], 1) {
            return false;
        }
        let base = TRANSFER as *const u8;
        for (i, byte) in out.iter_mut().enumerate() {
            // SAFETY: `init` mapped 32 KiB at TRANSFER, and the length check
            // bounds i to that mapping. The disk has finished using it.
            *byte = unsafe { core::ptr::read_volatile(base.wrapping_add(i)) };
        }
        true
    }

    pub fn write_sectors(&mut self, lba: u32, data: &[u8]) -> bool {
        let count = data.len() / SECTOR_SIZE;
        if data.len() % SECTOR_SIZE != 0 || !self.valid_range(lba, count) {
            return false;
        }
        let base = TRANSFER as *mut u8;
        for (i, &byte) in data.iter().enumerate() {
            // SAFETY: The mapping is writable and data is at most 32 KiB.
            // No disk request is in flight; only this Disk can submit one.
            unsafe { core::ptr::write_volatile(base.wrapping_add(i), byte) };
        }
        let req = Self::transfer_request(b'W', lba, count);
        self.request(&req, &mut [0; 8], 1)
    }

    pub fn flush(&mut self) -> bool {
        self.request(b"F", &mut [0; 8], 1)
    }

    /// On failure, `out` is unchanged.
    pub fn legacy_read(&mut self, lba: u32, out: &mut [u8; 512]) -> bool {
        if !self.valid_range(lba, 1) {
            return false;
        }
        let mut req = [b'R'; 5];
        req[1..].copy_from_slice(&lba.to_le_bytes());
        let mut reply = [0; 513];
        if !self.request(&req, &mut reply, 513) {
            return false;
        }
        out.copy_from_slice(&reply[1..]);
        true
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub salt: [u8; 16],
    pub keycheck_ct: [u8; 16],
    pub keycheck_tag: [u8; 16],
    pub total_blocks: u32,
    pub table_start: u32,
    pub table_blocks: u32,
    pub bitmap_start: u32,
    pub bitmap_blocks: u32,
    pub inode_start: u32,
    pub inode_blocks: u32,
    pub data_start: u32,
}

impl Header {
    fn sized(
        total_blocks: u32,
        salt: [u8; 16],
        keycheck_ct: [u8; 16],
        keycheck_tag: [u8; 16],
    ) -> Option<Self> {
        if !(2..=MAX_BLOCKS).contains(&total_blocks) {
            return None;
        }
        // Smallest t with 102*t >= total_blocks - (1+t). The literal
        // fixed-point iteration oscillates when total_blocks-1 = 103*k+1;
        // in that case this leaves one extra table block rather than
        // undersizing the table.
        let table_blocks = (total_blocks - 1 + ENTRIES) / (ENTRIES + 1);
        let bitmap_start = 1 + table_blocks;
        let bitmap_blocks = (total_blocks + 32767) / 32768;
        let inode_start = bitmap_start + bitmap_blocks;
        let inode_blocks = 32;
        let data_start = inode_start + inode_blocks;
        if data_start >= total_blocks {
            return None;
        }
        Some(Self {
            salt,
            keycheck_ct,
            keycheck_tag,
            total_blocks,
            table_start: 1,
            table_blocks,
            bitmap_start,
            bitmap_blocks,
            inode_start,
            inode_blocks,
            data_start,
        })
    }

    pub fn for_sectors(
        sectors: u32,
        salt: [u8; 16],
        keycheck_ct: [u8; 16],
        keycheck_tag: [u8; 16],
    ) -> Option<Self> {
        Self::sized((sectors / 8).min(MAX_BLOCKS), salt, keycheck_ct, keycheck_tag)
    }

    pub fn parse(raw: &[u8; 512]) -> Option<Self> {
        if raw.get(..8)? != MAGIC.as_slice() {
            return None;
        }
        let total = u32::from_le_bytes(raw.get(56..60)?.try_into().ok()?);
        let hdr = Self::sized(
            total,
            raw.get(8..24)?.try_into().ok()?,
            raw.get(24..40)?.try_into().ok()?,
            raw.get(40..56)?.try_into().ok()?,
        )?;
        let encoded = hdr.encode();
        if raw.get(56..88)? != encoded.get(56..88)? {
            return None;
        }
        Some(hdr)
    }

    pub fn encode(&self) -> [u8; 512] {
        let mut raw = [0; 512];
        raw[..8].copy_from_slice(MAGIC);
        raw[8..24].copy_from_slice(&self.salt);
        raw[24..40].copy_from_slice(&self.keycheck_ct);
        raw[40..56].copy_from_slice(&self.keycheck_tag);
        let fields = [
            self.total_blocks,
            self.table_start,
            self.table_blocks,
            self.bitmap_start,
            self.bitmap_blocks,
            self.inode_start,
            self.inode_blocks,
            self.data_start,
        ];
        for (dst, field) in raw[56..88].chunks_exact_mut(4).zip(fields.iter()) {
            dst.copy_from_slice(&field.to_le_bytes());
        }
        raw
    }
}

pub struct Store {
    // Raw access is for header discovery and migration. Do not use it to
    // modify a mounted volume behind the block caches.
    pub disk: Disk,
    pub hdr: Header,
    pub tampered: bool,
    mounted_header: Header,
    key: [u8; 32],
    keyed: bool,
    failed: bool,
    table_block: u32,
    table: [u8; BLOCK_SIZE],
    cached: [u32; CACHE_SLOTS],
}

impl Store {
    /// The caller must authenticate the key and wipe its own key buffer.
    /// An invalid layout or device size leaves the store unusable.
    pub fn new(mut disk: Disk, hdr: Header, mut key: [u8; 32]) -> Self {
        let valid = Header::parse(&hdr.encode()) == Some(hdr)
            && disk.sectors().map_or(false, |n| hdr.total_blocks <= n / 8);
        let mut store = Self {
            disk,
            hdr,
            tampered: false,
            mounted_header: hdr,
            key,
            keyed: valid,
            failed: !valid,
            table_block: EMPTY,
            table: [0; BLOCK_SIZE],
            cached: [EMPTY; CACHE_SLOTS],
        };
        zeroize(&mut key);
        if !valid {
            zeroize(&mut store.key);
        }
        store
    }

    fn ready(&self) -> bool {
        !self.failed && !self.disk.failed && self.hdr == self.mounted_header
    }

    fn cache(&mut self) -> &mut [[u8; BLOCK_SIZE]; CACHE_SLOTS] {
        // SAFETY: This Store owns the only Disk, and this private accessor is
        // the only access to DATA_CACHE. The result is tied to an exclusive
        // borrow of the Store. No other thread or interrupt accesses it.
        unsafe { &mut *core::ptr::addr_of_mut!(DATA_CACHE) }
    }

    fn entry(&self, b: u32) -> Option<(u32, usize)> {
        if !self.ready() || !self.keyed || b >= self.hdr.total_blocks {
            return None;
        }
        let i = b.checked_sub(self.hdr.bitmap_start)?;
        let table_block = self.hdr.table_start.checked_add(i / ENTRIES)?;
        if table_block >= self.hdr.bitmap_start {
            return None;
        }
        Some((table_block, (i % ENTRIES) as usize * ENTRY_SIZE))
    }

    fn load_table(&mut self, block: u32) -> bool {
        if self.table_block != block {
            self.table_block = EMPTY;
            if !self.disk.read_sectors(block * 8, 8, &mut self.table) {
                return false;
            }
            self.table_block = block;
        }
        true
    }

    pub fn read_block(&mut self, b: u32, out: &mut [u8; BLOCK_SIZE]) -> bool {
        out.fill(0);
        let Some((table_block, offset)) = self.entry(b) else {
            return false;
        };
        let slot = b as usize % CACHE_SLOTS;
        if self.cached.get(slot) == Some(&b) {
            if let Some(data) = self.cache().get(slot) {
                out.copy_from_slice(data);
                return true;
            }
            return false;
        }
        if !self.load_table(table_block) {
            return false;
        }
        let Some(entry) = self.table.get(offset..offset + ENTRY_SIZE) else {
            return false;
        };
        // Strict rule: every block that is ever read was written first (new
        // blocks are written as soon as they are allocated, metadata at
        // format time). An all-zero entry therefore means someone wiped it:
        // report tampering instead of silently returning zeros.
        // (Rolling back a ciphertext together with its entry is still not
        // detectable without a trusted monotonic counter, e.g. a TPM.)
        if entry.iter().all(|&byte| byte == 0) {
            self.tampered = true;
            return false;
        }
        {
            let mut nonce = [0; 24];
            let mut tag = [0; 16];
            nonce.copy_from_slice(&entry[..24]);
            tag.copy_from_slice(&entry[24..]);
            if !self.disk.read_sectors(b * 8, 8, out) {
                return false;
            }
            if !open_block(&self.key, b, &nonce, &tag, out) {
                self.tampered = true;
                return false;
            }
        }
        if let Some(data) = self.cache().get_mut(slot) {
            data.copy_from_slice(out);
        }
        if let Some(cached) = self.cached.get_mut(slot) {
            *cached = b;
        }
        true
    }

    pub fn write_block(&mut self, b: u32, data: &[u8; BLOCK_SIZE]) -> bool {
        let Some((table_block, offset)) = self.entry(b) else {
            return false;
        };
        if !self.load_table(table_block) {
            return false;
        }
        let Some(nonce) = random_nonce() else {
            return false;
        };
        let mut ciphertext = *data;
        let tag = seal_block(&self.key, b, &nonce, &mut ciphertext);
        let result = match tag {
            Some(tag) if nonce.iter().chain(tag.iter()).any(|&byte| byte != 0) => {
                self.commit_block(b, table_block, offset, &nonce, &tag, &ciphertext)
            }
            _ => false,
        };
        zeroize(&mut ciphertext);
        if result {
            let slot = b as usize % CACHE_SLOTS;
            if let Some(cached) = self.cache().get_mut(slot) {
                cached.copy_from_slice(data);
            }
            if let Some(index) = self.cached.get_mut(slot) {
                *index = b;
            }
        }
        result
    }

    fn commit_block(
        &mut self,
        b: u32,
        table_block: u32,
        offset: usize,
        nonce: &[u8; 24],
        tag: &[u8; 16],
        ciphertext: &[u8; BLOCK_SIZE],
    ) -> bool {
        let Some(entry) = self.table.get_mut(offset..offset + ENTRY_SIZE) else {
            return false;
        };
        if self.disk.write_sectors(b * 8, ciphertext) {
            entry[..24].copy_from_slice(nonce);
            entry[24..].copy_from_slice(tag);
            if self.disk.write_sectors(table_block * 8, &self.table) {
                return true;
            }
        }
        // A failed write may have partially reached the disk. The format has
        // no journal with which to restore the old ciphertext/table pair.
        self.failed = true;
        self.wipe_key();
        false
    }

    pub fn read_plain(&mut self, b: u32, out: &mut [u8; BLOCK_SIZE]) -> bool {
        out.fill(0);
        self.ready() && b < self.hdr.bitmap_start && self.disk.read_sectors(b * 8, 8, out)
    }

    pub fn write_plain(&mut self, b: u32, data: &[u8; BLOCK_SIZE]) -> bool {
        if !self.ready() || b >= self.hdr.bitmap_start {
            return false;
        }
        if b >= self.hdr.table_start {
            self.table_block = EMPTY;
            self.cached.fill(EMPTY);
        }
        if self.disk.write_sectors(b * 8, data) {
            return true;
        }
        self.failed = true;
        self.wipe_key();
        false
    }

    pub fn flush(&mut self) -> bool {
        if !self.ready() {
            return false;
        }
        if self.disk.flush() {
            return true;
        }
        self.failed = true;
        self.wipe_key();
        false
    }

    pub fn wipe_key(&mut self) {
        self.keyed = false;
        zeroize(&mut self.key);
        self.table_block = EMPTY;
        self.cached.fill(EMPTY);
        for block in self.cache().iter_mut() {
            zeroize(block);
        }
    }
}

impl Store {
    /// Gives the disk back (e.g. after a failed unlock) with the key wiped.
    pub fn into_disk(mut self) -> Disk {
        self.wipe_key();
        let this = core::mem::ManuallyDrop::new(self);
        // SAFETY: `this` is never dropped, so `disk` is moved out exactly once;
        // the remaining fields are plain data with no destructors.
        unsafe { core::ptr::read(&this.disk) }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        self.wipe_key();
    }
}
