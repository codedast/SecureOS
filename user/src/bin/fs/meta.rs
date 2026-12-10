use super::{
    crypto::zeroize,
    store::{Header, Store, BLOCK_SIZE},
};
use core::sync::atomic::{AtomicBool, Ordering};

pub const INODE_SIZE: usize = 128;
pub const MAX_INODES: usize = 1024;
pub const MAX_FILE_SIZE: u64 = 64 * 1024 * 1024;
const MAX_BITMAP_BLOCKS: usize = 32;
const INODE_BLOCKS: usize = MAX_INODES * INODE_SIZE / BLOCK_SIZE;
const BITS_PER_BLOCK: usize = BLOCK_SIZE * 8;

#[derive(Clone, Copy)]
pub struct Inode {
    pub kind: u8,
    pub flags: u8,
    pub size: u64,
    pub mtime: u64,
    pub direct: [u32; 12],
    pub indirect: u32,
    pub dindirect: u32,
}

impl Inode {
    pub const fn empty(kind: u8) -> Self {
        Self {
            kind,
            flags: 0,
            size: 0,
            mtime: 0,
            direct: [0; 12],
            indirect: 0,
            dindirect: 0,
        }
    }

    pub fn encode(&self) -> [u8; INODE_SIZE] {
        let mut raw = [0; INODE_SIZE];
        raw[0] = self.kind;
        raw[1] = self.flags;
        raw[4..12].copy_from_slice(&self.size.to_le_bytes());
        raw[12..20].copy_from_slice(&self.mtime.to_le_bytes());
        for (dst, ptr) in raw[20..68].chunks_exact_mut(4).zip(self.direct.iter()) {
            dst.copy_from_slice(&ptr.to_le_bytes());
        }
        raw[68..72].copy_from_slice(&self.indirect.to_le_bytes());
        raw[72..76].copy_from_slice(&self.dindirect.to_le_bytes());
        raw
    }

    pub fn decode(raw: &[u8; INODE_SIZE]) -> Option<Self> {
        let kind = raw[0];
        if kind > 2 {
            return None;
        }
        let mut direct = [0; 12];
        for (ptr, src) in direct.iter_mut().zip(raw[20..68].chunks_exact(4)) {
            *ptr = u32::from_le_bytes(src.try_into().ok()?);
        }
        Some(Self {
            kind,
            flags: raw[1],
            size: u64::from_le_bytes(raw[4..12].try_into().ok()?),
            mtime: u64::from_le_bytes(raw[12..20].try_into().ok()?),
            direct,
            indirect: u32::from_le_bytes(raw[68..72].try_into().ok()?),
            dindirect: u32::from_le_bytes(raw[72..76].try_into().ok()?),
        })
    }
}

pub struct Meta {
    bitmap: [u8; MAX_BITMAP_BLOCKS * BLOCK_SIZE],
    inodes: [u8; INODE_BLOCKS * BLOCK_SIZE],
    bitmap_dirty: u32,
    inode_dirty: u32,
    header: Option<Header>,
}

static BORROWED: AtomicBool = AtomicBool::new(false);
static mut META: Meta = Meta {
    bitmap: [0; MAX_BITMAP_BLOCKS * BLOCK_SIZE],
    inodes: [0; INODE_BLOCKS * BLOCK_SIZE],
    bitmap_dirty: 0,
    inode_dirty: 0,
    header: None,
};

struct BorrowGuard;

impl Drop for BorrowGuard {
    fn drop(&mut self) {
        BORROWED.store(false, Ordering::Release);
    }
}

impl Meta {
    fn access<R>(f: impl FnOnce(&mut Self) -> R) -> Option<R> {
        BORROWED
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        let _guard = BorrowGuard;
        // SAFETY: The single-threaded process accesses META only here. The
        // guard rejects reentrant access, and the closure cannot return a
        // reference derived from its temporary exclusive borrow.
        Some(f(unsafe { &mut *core::ptr::addr_of_mut!(META) }))
    }

    /// Access the mounted metadata. Nested calls, including load and format,
    /// cannot acquire it.
    pub fn with<R>(f: impl FnOnce(&mut Self) -> R) -> Option<R> {
        Self::access(|meta| {
            meta.header?;
            Some(f(meta))
        })
        .flatten()
    }

    /// Method forms of `load` / `format` for the server, which owns the
    /// singleton through `meta()` for the whole life of the process.
    pub fn load_from(&mut self, store: &mut Store) -> bool {
        self.wipe();
        let ok = self.load_inner(store);
        if !ok { self.wipe(); }
        ok
    }

    pub fn format_on(&mut self, store: &mut Store) -> bool {
        self.wipe();
        let ok = self.format_inner(store);
        if !ok { self.wipe(); }
        ok
    }

    /// Discard cached metadata (including any unsynced changes).
    pub fn wipe(&mut self) {
        zeroize(&mut self.bitmap);
        zeroize(&mut self.inodes);
        self.bitmap_dirty = 0;
        self.inode_dirty = 0;
        self.header = None;
    }

    pub fn load(store: &mut Store) -> bool {
        Self::access(|meta| {
            meta.wipe();
            if meta.load_inner(store) {
                true
            } else {
                meta.wipe();
                false
            }
        })
        .unwrap_or(false)
    }

    fn block_mut(bytes: &mut [u8], index: usize) -> Option<&mut [u8; BLOCK_SIZE]> {
        let start = index.checked_mul(BLOCK_SIZE)?;
        bytes
            .get_mut(start..start.checked_add(BLOCK_SIZE)?)?
            .try_into()
            .ok()
    }

    fn load_inner(&mut self, store: &mut Store) -> bool {
        let hdr = store.hdr;
        if Header::parse(&hdr.encode()) != Some(hdr) {
            return false;
        }
        for i in 0..hdr.bitmap_blocks {
            let Some(out) = Self::block_mut(&mut self.bitmap, i as usize) else {
                return false;
            };
            if !store.read_block(hdr.bitmap_start + i, out) {
                return false;
            }
        }
        for i in 0..hdr.inode_blocks {
            let Some(out) = Self::block_mut(&mut self.inodes, i as usize) else {
                return false;
            };
            if !store.read_block(hdr.inode_start + i, out) {
                return false;
            }
        }

        if !(0..hdr.data_start).all(|b| self.bit(b) == Some(true))
            || self.raw_inode(0).map(|n| n.kind) != Some(0)
            || self.raw_inode(1).map(|n| n.kind) != Some(2)
        {
            return false;
        }
        self.header = Some(hdr);
        (1..MAX_INODES as u32).all(|i| self.inode(i).is_some())
    }

    /// Destructively initialize the crypto table and all metadata blocks.
    /// The caller publishes the new header and builds the initial tree.
    pub fn format(store: &mut Store) -> bool {
        Self::access(|meta| {
            meta.wipe();
            if meta.format_inner(store) {
                true
            } else {
                meta.wipe();
                false
            }
        })
        .unwrap_or(false)
    }

    fn format_inner(&mut self, store: &mut Store) -> bool {
        let hdr = store.hdr;
        if Header::parse(&hdr.encode()) != Some(hdr) {
            return false;
        }
        let blank = [0; BLOCK_SIZE];
        for block in hdr.table_start..hdr.bitmap_start {
            if !store.write_plain(block, &blank) {
                return false;
            }
        }
        for b in 0..hdr.data_start {
            self.set_bit(b, true);
        }
        self.header = Some(hdr);
        self.set_inode(1, &Inode::empty(2));
        self.bitmap_dirty = u32::MAX >> (32 - hdr.bitmap_blocks);
        self.inode_dirty = u32::MAX;
        self.sync(store) && store.flush()
    }

    fn bit(&self, b: u32) -> Option<bool> {
        let b = b as usize;
        self.bitmap.get(b / 8).map(|byte| byte & (1 << (b % 8)) != 0)
    }

    fn set_bit(&mut self, b: u32, used: bool) {
        let b = b as usize;
        let Some(byte) = self.bitmap.get_mut(b / 8) else {
            return;
        };
        let mask = 1u8 << (b % 8);
        let new = if used { *byte | mask } else { *byte & !mask };
        if new != *byte {
            *byte = new;
            self.bitmap_dirty |= 1 << (b / BITS_PER_BLOCK);
        }
    }

    /// Reserve the first free data block. Initialize it with a full block
    /// write before linking it; a reused block can still hold old ciphertext.
    pub fn alloc_block(&mut self) -> Option<u32> {
        let hdr = self.header?;
        for b in hdr.data_start..hdr.total_blocks {
            if self.bit(b) == Some(false) {
                self.set_bit(b, true);
                return Some(b);
            }
        }
        None
    }

    pub fn free_block(&mut self, b: u32) {
        if let Some(hdr) = self.header {
            if (hdr.data_start..hdr.total_blocks).contains(&b) {
                self.set_bit(b, false);
            }
        }
    }

    /// Also use this check for nonzero pointers decoded from indirect blocks.
    pub fn is_data_block(&self, b: u32) -> bool {
        self.header.map_or(false, |hdr| {
            (hdr.data_start..hdr.total_blocks).contains(&b) && self.bit(b) == Some(true)
        })
    }

    fn raw_inode(&self, i: u32) -> Option<Inode> {
        let start = (i as usize).checked_mul(INODE_SIZE)?;
        let raw = self.inodes.get(start..start.checked_add(INODE_SIZE)?)?;
        Inode::decode(raw.try_into().ok()?)
    }

    fn valid_inode(&self, i: u32, n: &Inode) -> bool {
        if n.kind > 2 || (i == 1 && n.kind != 2) {
            return false;
        }
        if n.kind == 0 {
            return true;
        }
        n.size <= MAX_FILE_SIZE
            && n.direct
                .iter()
                .copied()
                .chain([n.indirect, n.dindirect])
                .all(|b| b == 0 || self.is_data_block(b))
    }

    /// Reserve an inode as an empty file; replace it with a directory inode
    /// before linking it if the requested kind is a directory.
    pub fn alloc_inode(&mut self) -> Option<u32> {
        self.header?;
        for i in 2..MAX_INODES as u32 {
            if self.raw_inode(i)?.kind == 0 {
                self.set_inode(i, &Inode::empty(1));
                return Some(i);
            }
        }
        None
    }

    pub fn inode(&self, i: u32) -> Option<Inode> {
        self.header?;
        if i == 0 || i >= MAX_INODES as u32 {
            return None;
        }
        let n = self.raw_inode(i)?;
        if self.valid_inode(i, &n) {
            Some(n)
        } else {
            None
        }
    }

    pub fn set_inode(&mut self, i: u32, n: &Inode) {
        if self.header.is_none() || i == 0 || i >= MAX_INODES as u32 || !self.valid_inode(i, n) {
            return;
        }
        let start = i as usize * INODE_SIZE;
        if let Some(dst) = self.inodes.get_mut(start..start + INODE_SIZE) {
            let raw = if n.kind == 0 {
                Inode::empty(0).encode()
            } else {
                n.encode()
            };
            if dst != raw.as_slice() {
                dst.copy_from_slice(&raw);
                self.inode_dirty |= 1 << (start / BLOCK_SIZE);
            }
        }
    }

    pub fn free_count(&self) -> u32 {
        let Some(hdr) = self.header else {
            return 0;
        };
        (hdr.data_start..hdr.total_blocks)
            .filter(|&b| self.bit(b) == Some(false))
            .count() as u32
    }

    fn sync_blocks(
        bytes: &[u8],
        dirty: &mut u32,
        start: u32,
        count: u32,
        store: &mut Store,
    ) -> bool {
        for (i, chunk) in bytes.chunks_exact(BLOCK_SIZE).take(count as usize).enumerate() {
            let mask = 1u32 << i;
            if *dirty & mask != 0 {
                let Ok(block) = <&[u8; BLOCK_SIZE]>::try_from(chunk) else {
                    return false;
                };
                if !store.write_block(start + i as u32, block) {
                    return false;
                }
                *dirty &= !mask;
            }
        }
        *dirty == 0
    }

    /// Write dirty metadata after data/indirect blocks. The request handler
    /// must flush the Store before acknowledging a successful mutation.
    pub fn sync(&mut self, store: &mut Store) -> bool {
        let Some(hdr) = self.header else {
            return false;
        };
        hdr == store.hdr
            && Self::sync_blocks(
                &self.bitmap,
                &mut self.bitmap_dirty,
                hdr.bitmap_start,
                hdr.bitmap_blocks,
                store,
            )
            && Self::sync_blocks(
                &self.inodes,
                &mut self.inode_dirty,
                hdr.inode_start,
                hdr.inode_blocks,
                store,
            )
    }
}

/// The metadata singleton for the fs server loop. The fs process is
/// single-threaded and `main` takes this reference exactly once and never
/// calls `Meta::with`/`load`/`format` (the guarded forms) afterwards, so no
/// second live reference to META exists.
pub fn meta() -> &'static mut Meta {
    // SAFETY: see the function documentation (single-threaded, one owner).
    unsafe { &mut *core::ptr::addr_of_mut!(META) }
}

impl Default for Inode {
    fn default() -> Self { Inode::empty(0) }
}
