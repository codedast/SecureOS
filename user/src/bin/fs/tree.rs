use core::cmp::min;
use core::sync::atomic::{AtomicU64, Ordering};

use super::meta::{Inode, Meta};
use super::store::Store;

const BLOCK: usize = 4096;
const FANOUT: usize = BLOCK / 4;
const DIRECT: usize = 12;
const SLOT: usize = 64;
const INODES: usize = 1024;
const MAX_SIZE: u64 = 64 * 1024 * 1024;
const FILE: u8 = 1;
const DIR: u8 = 2;
const READ_ONLY: u8 = 1;
const NO_READ: u8 = 2;

static MTIME: AtomicU64 = AtomicU64::new(0);

type Block = [u8; BLOCK];
type Result<T> = core::result::Result<T, FsError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FsError {
    NotFound,
    Exists,
    NotDir,
    IsDir,
    NotEmpty,
    Denied,
    NoSpace,
    TooLarge,
    Invalid,
    Io,
    Tampered,
}

impl FsError {
    pub fn reason(&self) -> &'static [u8] {
        match self {
            Self::NotFound => b"not found",
            Self::Exists => b"exists",
            Self::NotDir => b"not a directory",
            Self::IsDir => b"is a directory",
            Self::NotEmpty => b"not empty",
            Self::Denied => b"denied",
            Self::NoSpace => b"no space",
            Self::TooLarge => b"too large",
            Self::Invalid => b"bad request",
            Self::Io => b"io error",
            Self::Tampered => b"tampered",
        }
    }
}

pub fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 58
        && name != b"."
        && name != b".."
        && name.iter().all(|&b| {
            matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b' ' | b'.' | b'_' | b'-')
        })
}

pub fn split_path<'a>(path: &'a [u8], out: &mut [&'a [u8]; 32]) -> Result<usize> {
    if path.len() > 255 {
        return Err(FsError::Invalid);
    }
    let mut n = 0;
    for name in path.split(|&b| b == b'/') {
        if name.is_empty() {
            continue;
        }
        if n == out.len() || !valid_name(name) {
            return Err(FsError::Invalid);
        }
        out[n] = name;
        n += 1;
    }
    Ok(n)
}

fn corrupt<T>(st: &mut Store) -> Result<T> {
    st.tampered = true;
    Err(FsError::Tampered)
}

fn disk_result(st: &Store, ok: bool) -> Result<()> {
    if st.tampered {
        Err(FsError::Tampered)
    } else if !ok {
        Err(FsError::Io)
    } else {
        Ok(())
    }
}

fn pointer(st: &mut Store, b: u32) -> Result<u32> {
    if b != 0 && (b < st.hdr.data_start || b >= st.hdr.total_blocks) {
        return corrupt(st);
    }
    Ok(b)
}

fn load_block(st: &mut Store, b: u32, buf: &mut Block) -> Result<()> {
    disk_result(st, true)?;
    if pointer(st, b)? == 0 {
        buf.fill(0);
        return Ok(());
    }
    let ok = st.read_block(b, buf);
    disk_result(st, ok)
}

fn save_block(st: &mut Store, b: u32, buf: &Block) -> Result<()> {
    disk_result(st, true)?;
    if pointer(st, b)? == 0 {
        return corrupt(st);
    }
    let ok = st.write_block(b, buf);
    disk_result(st, ok)
}

fn allocate(st: &mut Store, m: &mut Meta) -> Result<u32> {
    let b = m.alloc_block().ok_or(FsError::NoSpace)?;
    if pointer(st, b)? == 0 {
        return corrupt(st);
    }
    Ok(b)
}

fn inode(st: &mut Store, m: &mut Meta, ino: u32) -> Result<Inode> {
    disk_result(st, true)?;
    if ino == 0 || ino as usize >= INODES {
        return Err(FsError::NotFound);
    }
    let i = m.inode(ino).ok_or(FsError::NotFound)?;
    if i.kind == 0 {
        return Err(FsError::NotFound);
    }
    if !matches!(i.kind, FILE | DIR)
        || i.size > MAX_SIZE
        || (i.kind == DIR && i.size % SLOT as u64 != 0)
    {
        return corrupt(st);
    }
    Ok(i)
}

fn directory(st: &mut Store, m: &mut Meta, ino: u32) -> Result<Inode> {
    let i = inode(st, m, ino)?;
    if i.kind != DIR {
        return Err(FsError::NotDir);
    }
    Ok(i)
}

fn writable(i: &Inode) -> Result<()> {
    if i.flags & READ_ONLY != 0 {
        return Err(FsError::Denied);
    }
    Ok(())
}

fn touch(m: &mut Meta, ino: u32, i: &mut Inode) {
    i.mtime = MTIME.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    m.set_inode(ino, i);
}

fn word(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

enum Route {
    Direct(usize),
    Single(usize),
    Double(usize, usize),
}

fn route(lbn: usize) -> Result<Route> {
    if lbn < DIRECT {
        return Ok(Route::Direct(lbn));
    }
    let n = lbn - DIRECT;
    if n < FANOUT {
        return Ok(Route::Single(n));
    }
    let n = n - FANOUT;
    if n < FANOUT * FANOUT {
        return Ok(Route::Double(n / FANOUT, n % FANOUT));
    }
    Err(FsError::TooLarge)
}

fn descend(st: &mut Store, mut b: u32, indices: &[usize]) -> Result<u32> {
    let mut buf = [0; BLOCK];
    for &idx in indices {
        if pointer(st, b)? == 0 {
            return Ok(0);
        }
        load_block(st, b, &mut buf)?;
        b = word(&buf, idx * 4);
    }
    pointer(st, b)
}

fn read_data(st: &mut Store, i: &Inode, lbn: usize, buf: &mut Block) -> Result<()> {
    let b = match route(lbn)? {
        Route::Direct(n) => i.direct[n],
        Route::Single(n) => descend(st, i.indirect, &[n])?,
        Route::Double(a, b) => descend(st, i.dindirect, &[a, b])?,
    };
    load_block(st, b, buf)
}

// An empty index path denotes a data block. Initialize new blocks from zeros,
// never from their previous contents. Publish a new child only after writing it.
fn put(
    st: &mut Store,
    m: &mut Meta,
    old: u32,
    indices: &[usize],
    off: usize,
    data: &[u8],
) -> Result<u32> {
    pointer(st, old)?;
    let b = if old == 0 { allocate(st, m)? } else { old };
    let mut buf = [0; BLOCK];

    if let Some((&idx, rest)) = indices.split_first() {
        if old != 0 {
            load_block(st, b, &mut buf)?;
        }
        let at = idx * 4;
        let child = word(&buf, at);
        let new_child = match put(st, m, child, rest, off, data) {
            Ok(b) => b,
            Err(e) => {
                // NoSpace occurs before any write to this branch.
                if e == FsError::NoSpace && old == 0 {
                    m.free_block(b);
                }
                return Err(e);
            }
        };
        if child != new_child {
            buf[at..at + 4].copy_from_slice(&new_child.to_le_bytes());
            save_block(st, b, &buf)?;
        }
    } else {
        if old != 0 && (off != 0 || data.len() != BLOCK) {
            load_block(st, b, &mut buf)?;
        }
        buf[off..off + data.len()].copy_from_slice(data);
        save_block(st, b, &buf)?;
    }
    Ok(b)
}

fn write_data(
    st: &mut Store,
    m: &mut Meta,
    i: &mut Inode,
    lbn: usize,
    off: usize,
    data: &[u8],
) -> Result<()> {
    match route(lbn)? {
        Route::Direct(n) => i.direct[n] = put(st, m, i.direct[n], &[], off, data)?,
        Route::Single(n) => i.indirect = put(st, m, i.indirect, &[n], off, data)?,
        Route::Double(a, b) => i.dindirect = put(st, m, i.dindirect, &[a, b], off, data)?,
    }
    Ok(())
}

pub fn read(st: &mut Store, m: &mut Meta, ino: u32, offset: u64, out: &mut [u8]) -> Result<usize> {
    let i = inode(st, m, ino)?;
    if i.flags & NO_READ != 0 {
        return Err(FsError::Denied);
    }
    if i.kind == DIR {
        return Err(FsError::IsDir);
    }
    let count = min(out.len(), i.size.saturating_sub(offset) as usize);
    let mut buf = [0; BLOCK];
    let mut done = 0;
    while done < count {
        let pos = offset as usize + done;
        let off = pos % BLOCK;
        let n = min(count - done, BLOCK - off);
        read_data(st, &i, pos / BLOCK, &mut buf)?;
        out[done..done + n].copy_from_slice(&buf[off..off + n]);
        done += n;
    }
    Ok(done)
}

pub fn write(st: &mut Store, m: &mut Meta, ino: u32, offset: u64, data: &[u8]) -> Result<usize> {
    let mut i = inode(st, m, ino)?;
    writable(&i)?;
    if i.kind == DIR {
        return Err(FsError::IsDir);
    }
    if offset > MAX_SIZE || data.len() as u64 > MAX_SIZE - offset {
        return Err(FsError::TooLarge);
    }

    let mut done = 0;
    while done < data.len() {
        let pos = offset as usize + done;
        let off = pos % BLOCK;
        let n = min(data.len() - done, BLOCK - off);
        if let Err(e) = write_data(st, m, &mut i, pos / BLOCK, off, &data[done..done + n]) {
            if done != 0 {
                touch(m, ino, &mut i);
                // Report a committed prefix if the next block ran out of space.
                if e == FsError::NoSpace {
                    return Ok(done);
                }
            }
            return Err(e);
        }
        done += n;
        i.size = i.size.max(offset + done as u64);
    }
    if done != 0 {
        touch(m, ino, &mut i);
    }
    Ok(done)
}

// Keep the first `keep` logical data blocks covered by this pointer block.
// Unlink each retired child on disk before freeing it in the bitmap.
fn prune(st: &mut Store, m: &mut Meta, b: u32, depth: u8, keep: usize) -> Result<bool> {
    if pointer(st, b)? == 0 {
        return Ok(true);
    }
    let span = if depth == 1 { 1 } else { FANOUT };
    if keep >= FANOUT * span {
        return Ok(false);
    }
    let mut buf = [0; BLOCK];
    load_block(st, b, &mut buf)?;
    let mut retired = [0; FANOUT];
    let mut nretired = 0;
    let mut empty = true;
    for idx in 0..FANOUT {
        let at = idx * 4;
        let child = pointer(st, word(&buf, at))?;
        if child == 0 {
            continue;
        }
        let n = keep.saturating_sub(idx * span);
        let drop = if n >= span {
            false
        } else if depth == 1 {
            true
        } else {
            prune(st, m, child, depth - 1, n)?
        };
        if drop {
            buf[at..at + 4].fill(0);
            retired[nretired] = child;
            nretired += 1;
        } else {
            empty = false;
        }
    }
    if nretired != 0 {
        save_block(st, b, &buf)?;
        for &child in &retired[..nretired] {
            m.free_block(child);
        }
    }
    Ok(empty)
}

pub fn truncate(st: &mut Store, m: &mut Meta, ino: u32, size: u64) -> Result<()> {
    let mut i = inode(st, m, ino)?;
    writable(&i)?;
    if i.kind == DIR {
        return Err(FsError::IsDir);
    }
    if size > MAX_SIZE {
        return Err(FsError::TooLarge);
    }
    if size == i.size {
        return Ok(());
    }
    let mut retired = [0; DIRECT + 2];
    if size < i.size {
        let end = size as usize;
        let tail = end % BLOCK;
        if tail != 0 {
            let b = match route(end / BLOCK)? {
                Route::Direct(n) => pointer(st, i.direct[n])?,
                Route::Single(n) => descend(st, i.indirect, &[n])?,
                Route::Double(a, b) => descend(st, i.dindirect, &[a, b])?,
            };
            if b != 0 {
                let mut buf = [0; BLOCK];
                load_block(st, b, &mut buf)?;
                buf[tail..].fill(0);
                save_block(st, b, &buf)?;
            }
        }
        let keep = (end + BLOCK - 1) / BLOCK;
        for (idx, p) in i.direct.iter_mut().enumerate() {
            if idx >= keep {
                retired[idx] = pointer(st, *p)?;
                *p = 0;
            }
        }
        if prune(st, m, i.indirect, 1, keep.saturating_sub(DIRECT))? {
            retired[DIRECT] = i.indirect;
            i.indirect = 0;
        }
        if prune(st, m, i.dindirect, 2, keep.saturating_sub(DIRECT + FANOUT))? {
            retired[DIRECT + 1] = i.dindirect;
            i.dindirect = 0;
        }
    }
    i.size = size;
    touch(m, ino, &mut i);
    for &b in &retired {
        if b != 0 {
            m.free_block(b);
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Hit {
    slot: u32,
    ino: u32,
    inode: Inode,
}

struct Scan {
    dir: Inode,
    next: u32,
    loaded: Option<usize>,
    buf: Block,
}

impl Scan {
    fn new(dir: Inode, start: u32) -> Self {
        Self {
            dir,
            next: start,
            loaded: None,
            buf: [0; BLOCK],
        }
    }

    // None is end of directory; an empty slot has no Hit.
    fn next(&mut self, st: &mut Store, m: &mut Meta) -> Result<Option<(u32, Option<(Hit, &[u8])>)>> {
        if self.next as u64 >= self.dir.size / SLOT as u64 {
            return Ok(None);
        }
        let slot = self.next;
        let pos = slot as usize * SLOT;
        let lbn = pos / BLOCK;
        if self.loaded != Some(lbn) {
            read_data(st, &self.dir, lbn, &mut self.buf)?;
            self.loaded = Some(lbn);
        }
        self.next += 1;
        let at = pos % BLOCK;
        let ino = word(&self.buf, at);
        if ino == 0 {
            return Ok(Some((slot, None)));
        }
        let kind = self.buf[at + 4];
        let n = self.buf[at + 5] as usize;
        if ino == 1 || n == 0 || n > 58 {
            return corrupt(st);
        }
        let name = &self.buf[at + 6..at + 6 + n];
        if !valid_name(name) {
            return corrupt(st);
        }
        let i = match inode(st, m, ino) {
            Err(FsError::NotFound) => return corrupt(st),
            other => other?,
        };
        if i.kind != kind {
            return corrupt(st);
        }
        Ok(Some((slot, Some((Hit { slot, ino, inode: i }, name)))))
    }
}

fn find(st: &mut Store, m: &mut Meta, dir: Inode, name: &[u8]) -> Result<(Option<Hit>, u32)> {
    let mut scan = Scan::new(dir, 0);
    let mut vacant = None;
    while let Some((slot, item)) = scan.next(st, m)? {
        match item {
            Some((hit, candidate)) if candidate == name => return Ok((Some(hit), slot)),
            None if vacant.is_none() => vacant = Some(slot),
            _ => {}
        }
    }
    Ok((None, vacant.unwrap_or((dir.size / SLOT as u64) as u32)))
}

pub fn lookup(st: &mut Store, m: &mut Meta, dir: u32, name: &[u8]) -> Result<Option<(u32, u8)>> {
    if !valid_name(name) {
        return Err(FsError::Invalid);
    }
    let d = directory(st, m, dir)?;
    let (hit, _) = find(st, m, d, name)?;
    Ok(hit.map(|h| (h.ino, h.inode.kind)))
}

fn walk(st: &mut Store, m: &mut Meta, root: u32, names: &[&[u8]]) -> Result<u32> {
    let mut ino = root;
    for name in names {
        ino = lookup(st, m, ino, name)?.ok_or(FsError::NotFound)?.0;
    }
    Ok(ino)
}

pub fn resolve(st: &mut Store, m: &mut Meta, root: u32, path: &[u8]) -> Result<u32> {
    let mut names: [&[u8]; 32] = [&[]; 32];
    let n = split_path(path, &mut names)?;
    directory(st, m, root)?;
    walk(st, m, root, &names[..n])
}

pub fn resolve_parent(
    st: &mut Store,
    m: &mut Meta,
    root: u32,
    path: &[u8],
) -> Result<(u32, usize, usize)> {
    let mut names: [&[u8]; 32] = [&[]; 32];
    let n = split_path(path, &mut names)?;
    if n == 0 {
        return Err(FsError::Invalid);
    }
    let end = path.iter().rposition(|&b| b != b'/').ok_or(FsError::Invalid)? + 1;
    let parent = walk(st, m, root, &names[..n - 1])?;
    directory(st, m, parent)?;
    Ok((parent, end - names[n - 1].len(), end))
}

fn entry(ino: u32, kind: u8, name: &[u8]) -> [u8; SLOT] {
    let mut buf = [0; SLOT];
    buf[..4].copy_from_slice(&ino.to_le_bytes());
    buf[4] = kind;
    buf[5] = name.len() as u8;
    buf[6..6 + name.len()].copy_from_slice(name);
    buf
}

fn slot_fits(slot: u32) -> Result<()> {
    if (slot as u64 + 1) * SLOT as u64 > MAX_SIZE {
        return Err(FsError::TooLarge);
    }
    Ok(())
}

fn set_slot(
    st: &mut Store,
    m: &mut Meta,
    dir: u32,
    d: &mut Inode,
    slot: u32,
    buf: &[u8; SLOT],
) -> Result<()> {
    slot_fits(slot)?;
    let pos = slot as usize * SLOT;
    write_data(st, m, d, pos / BLOCK, pos % BLOCK, buf)?;
    d.size = d.size.max((pos + SLOT) as u64);
    touch(m, dir, d);
    Ok(())
}

pub fn create(st: &mut Store, m: &mut Meta, dir: u32, name: &[u8], kind: u8, flags: u8) -> Result<u32> {
    if !valid_name(name) || !matches!(kind, FILE | DIR) || flags & !(READ_ONLY | NO_READ) != 0 {
        return Err(FsError::Invalid);
    }
    let mut d = directory(st, m, dir)?;
    writable(&d)?;
    let (hit, slot) = find(st, m, d, name)?;
    if hit.is_some() {
        return Err(FsError::Exists);
    }
    slot_fits(slot)?;
    let ino = m.alloc_inode().ok_or(FsError::NoSpace)?;
    if ino <= 1 || ino as usize >= INODES {
        return corrupt(st);
    }
    let mut i = Inode { kind, flags, ..Inode::default() };
    touch(m, ino, &mut i);
    if let Err(e) = set_slot(st, m, dir, &mut d, slot, &entry(ino, kind, name)) {
        // An I/O error does not prove that the directory entry was not written.
        if e == FsError::NoSpace {
            m.set_inode(ino, &Inode::default());
        }
        return Err(e);
    }
    Ok(ino)
}

// Only used after the inode has been unlinked and cleared. An I/O failure may
// leak unreclaimed blocks, but must not free blocks through a live inode.
fn release(st: &mut Store, m: &mut Meta, b: u32, depth: u8) -> Result<()> {
    if pointer(st, b)? == 0 {
        return Ok(());
    }
    if depth != 0 {
        let mut buf = [0; BLOCK];
        load_block(st, b, &mut buf)?;
        for at in (0..BLOCK).step_by(4) {
            release(st, m, word(&buf, at), depth - 1)?;
        }
    }
    m.free_block(b);
    Ok(())
}

pub fn remove(st: &mut Store, m: &mut Meta, dir: u32, name: &[u8]) -> Result<()> {
    if !valid_name(name) {
        return Err(FsError::Invalid);
    }
    let mut d = directory(st, m, dir)?;
    writable(&d)?;
    let hit = find(st, m, d, name)?.0.ok_or(FsError::NotFound)?;
    writable(&hit.inode)?;
    if hit.inode.kind == DIR {
        let mut scan = Scan::new(hit.inode, 0);
        while let Some((_, item)) = scan.next(st, m)? {
            if item.is_some() {
                return Err(FsError::NotEmpty);
            }
        }
    }
    set_slot(st, m, dir, &mut d, hit.slot, &[0; SLOT])?;
    m.set_inode(hit.ino, &Inode::default());
    for &b in &hit.inode.direct {
        release(st, m, b, 0)?;
    }
    release(st, m, hit.inode.indirect, 1)?;
    release(st, m, hit.inode.dindirect, 2)
}

fn reject_descendant(st: &mut Store, m: &mut Meta, start: u32, target: u32) -> Result<()> {
    let mut pending = [0u32; INODES];
    let mut seen = [false; INODES];
    let mut n = 1;
    pending[0] = start;
    seen[start as usize] = true;
    while n != 0 {
        n -= 1;
        let ino = pending[n];
        if ino == target {
            return Err(FsError::Invalid);
        }
        let mut scan = Scan::new(directory(st, m, ino)?, 0);
        while let Some((_, item)) = scan.next(st, m)? {
            if let Some((hit, _)) = item {
                if hit.inode.kind == DIR && !seen[hit.ino as usize] {
                    // Scan validated the inode number; each can be pushed once.
                    seen[hit.ino as usize] = true;
                    pending[n] = hit.ino;
                    n += 1;
                }
            }
        }
    }
    Ok(())
}

pub fn rename(
    st: &mut Store,
    m: &mut Meta,
    sdir: u32,
    sname: &[u8],
    ddir: u32,
    dname: &[u8],
) -> Result<()> {
    if !valid_name(sname) || !valid_name(dname) {
        return Err(FsError::Invalid);
    }
    let mut src = directory(st, m, sdir)?;
    let mut dst = if sdir == ddir { src } else { directory(st, m, ddir)? };
    writable(&src)?;
    writable(&dst)?;
    let hit = find(st, m, src, sname)?.0.ok_or(FsError::NotFound)?;
    let (existing, vacant) = find(st, m, dst, dname)?;
    if existing.is_some() {
        return Err(FsError::Exists);
    }
    writable(&hit.inode)?;
    if hit.inode.kind == DIR {
        reject_descendant(st, m, hit.ino, ddir)?;
    }

    let new_entry = entry(hit.ino, hit.inode.kind, dname);
    if sdir == ddir {
        return set_slot(st, m, sdir, &mut src, hit.slot, &new_entry);
    }

    // Back the destination slot before unlinking, so NoSpace leaves the source
    // intact. Unlink before publishing the new entry: without a journal, an
    // I/O failure can orphan the inode, but must not create a second link.
    set_slot(st, m, ddir, &mut dst, vacant, &[0; SLOT])?;
    set_slot(st, m, sdir, &mut src, hit.slot, &[0; SLOT])?;
    set_slot(st, m, ddir, &mut dst, vacant, &new_entry)
}

pub fn list(
    st: &mut Store,
    m: &mut Meta,
    dir: u32,
    start: u32,
    cb: &mut dyn FnMut(u32, &[u8], u8, u64) -> bool,
) -> Result<()> {
    let d = directory(st, m, dir)?;
    if d.flags & NO_READ != 0 {
        return Err(FsError::Denied);
    }
    let mut scan = Scan::new(d, start);
    while let Some((slot, item)) = scan.next(st, m)? {
        if let Some((hit, name)) = item {
            if !cb(slot, name, hit.inode.kind, hit.inode.size) {
                break;
            }
        }
    }
    Ok(())
}

pub fn mkdir_p(st: &mut Store, m: &mut Meta, root: u32, path: &[u8]) -> Result<u32> {
    let mut names: [&[u8]; 32] = [&[]; 32];
    let n = split_path(path, &mut names)?;
    directory(st, m, root)?;
    let mut dir = root;
    for name in &names[..n] {
        dir = match lookup(st, m, dir, name)? {
            Some((ino, DIR)) => ino,
            Some(_) => return Err(FsError::NotDir),
            None => create(st, m, dir, name, DIR, 0)?,
        };
    }
    Ok(dir)
}
