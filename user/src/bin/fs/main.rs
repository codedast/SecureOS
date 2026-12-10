#![no_std]
#![no_main]

mod crypto;
mod store;
mod meta;
mod tree;

use meta::{Inode, Meta};
use store::{Disk, Header, Store};

const BLOCK: usize = 4096;
const SECTOR: usize = 512;
const MAX_BLOCKS: u32 = 1 << 20;
const MAX_FILE: u64 = 64 * 1024 * 1024;
const FILE: u8 = 1;
const DIR: u8 = 2;
const READ_ONLY: u8 = 1;
const NO_READ: u8 = 2;
const END: u32 = u32::MAX;
const REPLY: usize = 600;
const V2_SLOTS: usize = 16;
const V2_PLAIN: usize = 4029;
const V2_MAGIC: &[u8; 8] = b"SOSFS2\0\0";
const V3_MAGIC: &[u8; 8] = b"SOSFS3\0\0";

type Result<T> = core::result::Result<T, &'static str>;

const BAD_REQUEST: &str = "bad request";
const IO_ERROR: &str = "io error";

user::entry!(main);

struct Client {
    root: &'static [u8],
    legacy: &'static [u8],
    reply: u64,
}

/// Only the compositor's login screen (kernel badge 7) may unlock the disk.
const LOGIN_BADGE: u64 = 7;
/// h12: send-only channel to the security guardian.
const GUARDIAN: u64 = 12;
/// Files app: the only client that may grant a file through the portal.
const FILES_BADGE: u64 = 5;
/// Text Editor: sees nothing except the one file the user opened from Files.
const EDITOR_BADGE: u64 = 3;

/// The file portal: one path (relative to /home/user) the Text Editor may use.
struct Portal { path: [u8; 255], len: usize }

impl Portal {
    fn granted(&self) -> Option<&[u8]> { (self.len != 0).then(|| &self.path[..self.len]) }

    /// Files (badge 5) sends ['g', len, path]: the path must name an existing
    /// regular file inside Files' own root. It replaces any earlier grant.
    fn grant(&mut self, st: &mut Store, m: &mut Meta, c: &Client, body: &[u8], out: &mut [u8; REPLY]) -> Result<usize> {
        let mut p = Packet(body);
        let path = p.path()?;
        p.end()?;
        if path.is_empty() || path.first() == Some(&b'/') {
            return Err(BAD_REQUEST);
        }
        let root = tree::resolve(st, m, 1, c.root).map_err(reason)?;
        let id = tree::resolve(st, m, root, path).map_err(reason)?;
        file(m, id)?;
        self.path[..path.len()].copy_from_slice(path);
        self.len = path.len();
        user::print(3, "[fs] portal: Files granted one file to Text Editor\n");
        out[0] = b'O';
        Ok(1)
    }

    /// The editor may only stat, read or write exactly the granted path.
    fn allows(&self, request: &[u8]) -> bool {
        let Some((&op, body)) = request.split_first() else { return false };
        if !matches!(op, b'S' | b'Q' | b'P') { return false; }
        let Ok(path) = Packet(body).path() else { return false };
        self.granted() == Some(path)
    }
}


fn client(badge: u64) -> Option<Client> {
    let (root, legacy, reply): (&[u8], &[u8], u64) = match badge {
        1 => (b"/", b"/home/user", 1),
        2 => (b"/apps/app", b"/apps/app", 2),
        3 => (b"/home/user", b"/home/user/Documents", 6),
        4 => (b"/home/user", b"/home/user", 7),
        5 => (b"/home/user", b"/home/user", 9), // Files app
        6 => (b"/config", b"/config", 10),      // Settings app
        // Login screen (compositor): may only send the unlock request; every
        // other operation is refused below, so this root is never used.
        7 => (b"/nonexistent-login", b"/nonexistent-login", 11),
        _ => return None,
    };
    Some(Client { root, legacy, reply })
}

struct Packet<'a>(&'a [u8]);

impl<'a> Packet<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(BAD_REQUEST);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn word<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn path(&mut self) -> Result<&'a [u8]> {
        let n = self.byte()? as usize;
        self.take(n)
    }

    fn name(&mut self) -> Result<&'a [u8]> {
        let name = self.path()?;
        if !tree::valid_name(name) {
            return Err("invalid name");
        }
        Ok(name)
    }

    fn end(&self) -> Result<()> {
        if self.0.is_empty() { Ok(()) } else { Err(BAD_REQUEST) }
    }
}

fn reason(e: tree::FsError) -> &'static str {
    core::str::from_utf8(e.reason()).unwrap_or("io error")
}

/// resolve_parent returns byte offsets of the last component; turn them into a slice.
fn parent<'p>(st: &mut Store, m: &mut Meta, root: u32, path: &'p [u8]) -> Result<(u32, &'p [u8])> {
    let (dir, start, end) = tree::resolve_parent(st, m, root, path).map_err(reason)?;
    Ok((dir, path.get(start..end).ok_or("bad request")?))
}

fn number(mut n: u32, out: &mut [u8]) -> usize {
    let mut digits = [0u8; 10];
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let len = digits.len() - i;
    out[..len].copy_from_slice(&digits[i..]);
    len
}

fn denied(badge: u64, request: &[u8]) {
    // h12: report the denial (client badge + op only, never a payload) to the guardian.
    let _ = user::send_bytes(GUARDIAN, &[b'D', badge.min(255) as u8, request.first().copied().unwrap_or(b'?')]);
    let mut msg = [0u8; 119];
    let prefix = b"[fs] denied badge ";
    msg[..prefix.len()].copy_from_slice(prefix);
    let mut n = prefix.len();
    n += number(badge as u32, &mut msg[n..]);
    let op = request.first().copied().unwrap_or(b'?');
    msg[n..n + 2].copy_from_slice(b": ");
    msg[n + 2] = log_byte(op);
    n += 3;

    // Never log an unlock payload, a write payload, or numeric arguments.
    if matches!(op, b'S' | b'M' | b'G' | b'Q' | b'P' | b'T' | b'X' | b'N'
        | b'R' | b'r' | b'W' | b'A' | b'D')
    {
        if let Some(len) = request.get(1) {
            let tail = &request[2..];
            msg[n] = b' ';
            n += 1;
            let count = (*len as usize).min(tail.len()).min(msg.len() - n);
            for &b in &tail[..count] {
                msg[n] = log_byte(b);
                n += 1;
            }
        }
    }
    if let Ok(text) = core::str::from_utf8(&msg[..n]) {
        user::print(3, text);
    }
}

fn log_byte(b: u8) -> u8 {
    if (b' '..=b'~').contains(&b) { b } else { b'?' }
}

fn log_tamper(st: &mut Store) {
    if st.tampered {
        user::print(3, "[fs] TAMPER DETECTED\n");
        // h12: tell the security guardian (it sees this fs as badge 1).
        let _ = user::send_bytes(GUARDIAN, b"T");
        st.tampered = false;
    }
}

fn log_v2_tamper(slot: usize) {
    let mut msg = *b"[fs] TAMPER DETECTED in v2 slot 00";
    let n = msg.len();
    msg[n - 2] += (slot / 10) as u8;
    msg[n - 1] += (slot % 10) as u8;
    if let Ok(text) = core::str::from_utf8(&msg) {
        user::print(3, text);
    }
}

fn success_text(out: &mut [u8; REPLY], text: &[u8]) -> usize {
    out[0] = b'O';
    out[1..1 + text.len()].copy_from_slice(text);
    1 + text.len()
}

fn unlocked_text(m: &Meta, migrated: bool, out: &mut [u8; REPLY]) -> usize {
    let mut used: u32 = 0;
    for id in 1..1024 {
        if m.inode(id).map_or(false, |i| i.kind != 0) {
            used += 1;
        }
    }
    let mut n = success_text(out, b"unlocked: ");
    n += number(used.saturating_sub(1), &mut out[n..]);
    let suffix: &[u8] = if migrated {
        b" items (migrated to v3)"
    } else {
        b" items"
    };
    out[n..n + suffix.len()].copy_from_slice(suffix);
    n + suffix.len()
}

fn commit(st: &mut Store, m: &mut Meta) -> Result<()> {
    let synced = m.sync(st);
    let flushed = st.flush();
    if synced && flushed { Ok(()) } else { Err(IO_ERROR) }
}

fn get_inode(m: &Meta, id: u32) -> Result<Inode> {
    m.inode(id).filter(|i| i.kind != 0).ok_or("not found")
}

fn file(m: &Meta, id: u32) -> Result<Inode> {
    let i = get_inode(m, id)?;
    if i.kind != FILE {
        return Err("not a file");
    }
    Ok(i)
}

fn writable(i: Inode) -> Result<()> {
    if i.flags & READ_ONLY != 0 { Err("read only") } else { Ok(()) }
}

fn readable(i: Inode) -> Result<()> {
    if i.flags & NO_READ != 0 { Err("no read") } else { Ok(()) }
}

fn check_end(offset: u64, len: usize) -> Result<()> {
    match offset.checked_add(len as u64) {
        Some(end) if end <= MAX_FILE => Ok(()),
        _ => Err("file too large"),
    }
}

fn ensure_roots(st: &mut Store, m: &mut Meta) -> Result<()> {
    for path in [
        &b"/home/user"[..],
        &b"/home/user/Documents"[..],
        &b"/apps/app"[..],
    ] {
        tree::mkdir_p(st, m, 1, path).map_err(reason)?;
    }
    Ok(())
}

fn initial_tree(st: &mut Store, m: &mut Meta) -> Result<()> {
    ensure_roots(st, m)?;
    for path in [
        &b"/home/user/Downloads"[..],
        &b"/home/user/Pictures"[..],
        &b"/home/user/Music"[..],
        &b"/system"[..],
        &b"/config"[..],
    ] {
        tree::mkdir_p(st, m, 1, path).map_err(reason)?;
    }
    for (path, data, flags) in [
        (&b"/home/user/readme.txt"[..], &b"Welcome to SecureOS!"[..], READ_ONLY),
        (&b"/home/user/motd.txt"[..], &b"Have a secure day."[..], READ_ONLY),
        (&b"/system/secret.txt"[..], &b"top secret: 42"[..], READ_ONLY | NO_READ),
    ] {
        let (dir, name) = parent(st, m, 1, path)?;
        let id = tree::create(st, m, dir, name, FILE, 0).map_err(reason)?;
        write_exact(st, m, id, 0, data)?;
        let mut i = get_inode(m, id)?;
        i.flags = flags;
        m.set_inode(id, &i);
    }
    Ok(())
}

fn write_exact(st: &mut Store, m: &mut Meta, id: u32, offset: u64, data: &[u8]) -> Result<()> {
    if tree::write(st, m, id, offset, data).map_err(reason)? == data.len() {
        Ok(())
    } else {
        Err(IO_ERROR)
    }
}

struct Migration {
    slots: [[u8; V2_PLAIN]; V2_SLOTS],
    sector: [u8; SECTOR],
}

static mut MIGRATION: Migration = Migration {
    slots: [[0; V2_PLAIN]; V2_SLOTS],
    sector: [0; SECTOR],
};

impl Migration {
    fn wipe(&mut self) {
        for record in &mut self.slots {
            crypto::zeroize(record);
        }
        crypto::zeroize(&mut self.sector);
    }

    fn load(&mut self, disk: &mut Disk, key: &[u8; 32]) -> Result<()> {
        for (slot, record) in self.slots.iter_mut().enumerate() {
            let lba = 1 + slot as u32 * 8;
            let mut nonce = [0u8; 24];
            let mut tag = [0u8; 16];

            for j in 0..8 {
                if disk.legacy_read(lba + j as u32, &mut self.sector).into_option().is_none() {
                    return Err(IO_ERROR);
                }
                let start = j * SECTOR;
                let first = start.max(40);
                let last = (start + SECTOR).min(40 + V2_PLAIN);
                if j == 0 {
                    nonce.copy_from_slice(&self.sector[..24]);
                    tag.copy_from_slice(&self.sector[24..40]);
                }
                record[first - 40..last - 40]
                    .copy_from_slice(&self.sector[first - start..last - start]);
            }
            if !crypto::open_v2_record(key, slot, &nonce, &tag, record) {
                log_v2_tamper(slot);
                crypto::zeroize(record);
            }
        }
        Ok(())
    }

    fn restore(&self, st: &mut Store, m: &mut Meta) -> Result<()> {
        for record in &self.slots {
            if record[0] != 1 {
                continue;
            }
            let nl = record[1] as usize;
            let len = u16::from_le_bytes([record[27], record[28]]) as usize;
            if nl == 0 || nl > 16 || len > 4000 {
                continue;
            }
            let name = &record[2..2 + nl];
            if !tree::valid_name(name) {
                continue;
            }
            let mut owner = [0u8; 8];
            owner.copy_from_slice(&record[18..26]);
            let dest: &[u8] = match u64::from_le_bytes(owner) {
                // The three recognized system files already exist with v3 contents and flags.
                0 => continue,
                1 | 4 => b"/home/user",
                2 => b"/apps/app",
                3 => b"/home/user/Documents",
                _ => continue,
            };
            let dir = tree::resolve(st, m, 1, dest).map_err(reason)?;
            // Multiple v2 owners can map to the same v3 directory. Keep the
            // first file, including any file already installed by initial_tree.
            if tree::lookup(st, m, dir, name).map_err(reason)?.is_some() {
                continue;
            }
            let id = tree::create(st, m, dir, name, FILE, 0).map_err(reason)?;
            write_exact(st, m, id, 0, &record[29..29 + len])?;
        }
        Ok(())
    }
}

struct Key([u8; 32]);

impl Drop for Key {
    fn drop(&mut self) {
        crypto::zeroize(&mut self.0);
    }
}

// Normalize the disk module's success indicator without exposing driver errors
// as protocol error strings.
trait IntoOption<T> {
    fn into_option(self) -> Option<T>;
}

impl<T, E> IntoOption<T> for core::result::Result<T, E> {
    fn into_option(self) -> Option<T> { self.ok() }
}

impl<T> IntoOption<T> for Option<T> {
    fn into_option(self) -> Option<T> { self }
}

impl IntoOption<()> for bool {
    fn into_option(self) -> Option<()> {
        if self { Some(()) } else { None }
    }
}

impl IntoOption<Disk> for Disk {
    fn into_option(self) -> Option<Disk> { Some(self) }
}

impl IntoOption<u32> for u32 {
    fn into_option(self) -> Option<u32> { Some(self) }
}

fn geometry(h: &Header, capacity: u32) -> bool {
    if h.total_blocks > capacity || h.total_blocks > MAX_BLOCKS
        || h.table_start != 1 || h.table_blocks == 0
        || h.table_start.checked_add(h.table_blocks) != Some(h.bitmap_start)
        || h.bitmap_blocks != (h.total_blocks + 32767) / 32768
        || h.bitmap_start.checked_add(h.bitmap_blocks) != Some(h.inode_start)
        || h.inode_blocks != 32
        || h.inode_start.checked_add(h.inode_blocks) != Some(h.data_start)
        || h.data_start >= h.total_blocks
    {
        return false;
    }
    let entries = u64::from(h.total_blocks - h.bitmap_start);
    entries <= u64::from(h.table_blocks) * 102
}

fn new_layout(capacity_sectors: u32, salt: [u8; 16], ct: [u8; 16], tag: [u8; 16]) -> Result<Header> {
    let h = Header::for_sectors(capacity_sectors, salt, ct, tag).ok_or("disk too small")?;
    if !geometry(&h, capacity_sectors / 8) {
        return Err("disk too small");
    }
    Ok(h)
}

fn format(st: &mut Store, m: &mut Meta, migration: Option<&Migration>) -> Result<()> {
    let zeros = [0u8; BLOCK];
    for b in st.hdr.table_start..st.hdr.bitmap_start {
        if !st.disk.write_sectors(b * 8, &zeros) {
            return Err(IO_ERROR);
        }
    }
    if !m.format_on(st) {
        return Err(IO_ERROR);
    }
    initial_tree(st, m)?;
    if let Some(old) = migration {
        old.restore(st, m)?;
    }

    // Publish the header only after the new encrypted contents are durable.
    // In-place conversion is not power-loss atomic with respect to v2.
    commit(st, m)?;
    let header = st.hdr.encode();
    if !st.disk.write_sectors(0, &header) || !st.flush() {
        return Err(IO_ERROR);
    }
    Ok(())
}

fn unlock(
    disk: &mut Option<Disk>,
    m: &mut Meta,
    attempts: &mut u8,
    pass: &mut [u8],
    out: &mut [u8; REPLY],
) -> Result<(Store, usize)> {
    let drive = disk.as_mut().ok_or(IO_ERROR)?;
    let mut sector = [0u8; SECTOR];
    if drive.read_sectors(0, 1, &mut sector).into_option().is_none() {
        return Err(IO_ERROR);
    }
    let capacity = drive.sectors().into_option().ok_or(IO_ERROR)? / 8;
    let v3 = &sector[..8] == V3_MAGIC;
    let v2 = &sector[..8] == V2_MAGIC;
    let mut salt = [0u8; 16];
    let mut ct = [0u8; 16];
    let mut tag = [0u8; 16];
    if v3 || v2 {
        salt.copy_from_slice(&sector[8..24]);
        ct.copy_from_slice(&sector[24..40]);
        tag.copy_from_slice(&sector[40..56]);
    } else {
        for half in salt.chunks_exact_mut(8) {
            half.copy_from_slice(&user::rdrand64().ok_or("no rng")?.to_le_bytes());
        }
    }
    let mut derived = [0u8; 32];
    crypto::derive_key(pass, &salt, &mut derived);
    let mut key = Key(derived);
    crypto::zeroize(&mut derived);
    crypto::zeroize(pass);
    if v3 || v2 {
        if !crypto::keycheck_ok(&key.0, &ct, &tag) {
            *attempts += 1;
            return Err(if *attempts >= 3 { "locked out" } else { "wrong passphrase" });
        }
    } else {
        (ct, tag) = crypto::keycheck_make(&key.0).ok_or("crypto error")?;
    }

    let hdr = if v3 {
        let h = Header::parse(&sector).ok_or("invalid header")?;
        if !geometry(&h, capacity) {
            return Err("invalid header");
        }
        h
    } else {
        new_layout(capacity, salt, ct, tag)?
    };

    // SAFETY: The server is single-threaded and dispatches requests serially.
    // No other code accesses MIGRATION, and this reference never escapes unlock.
    let mut migration = if v2 {
        Some(unsafe { &mut *core::ptr::addr_of_mut!(MIGRATION) })
    } else {
        None
    };
    if let Some(old) = migration.as_deref_mut() {
        if let Err(e) = old.load(drive, &key.0) {
            old.wipe();
            return Err(e);
        }
    }

    let mut st = Store::new(disk.take().ok_or(IO_ERROR)?, hdr, key.0);
    crypto::zeroize(&mut key.0);
    let result = if v3 {
        if !m.load_from(&mut st) {
            Err(IO_ERROR)
        } else {
            ensure_roots(&mut st, m).and_then(|()| commit(&mut st, m))
        }
    } else {
        format(&mut st, m, migration.as_deref())
    };
    if let Some(old) = migration {
        old.wipe();
    }
    log_tamper(&mut st);
    if let Err(e) = result {
        st.wipe_key();
        *disk = Some(st.into_disk());
        return Err(e);
    }
    let n = if v3 || v2 {
        unlocked_text(m, v2, out)
    } else {
        success_text(out, b"new encrypted disk created")
    };
    Ok((st, n))
}

fn path_ops(
    st: &mut Store,
    m: &mut Meta,
    root: u32,
    op: u8,
    mut p: Packet<'_>,
    out: &mut [u8; REPLY],
) -> Result<usize> {
    let path = p.path()?;
    match op {
        b'S' => {
            p.end()?;
            let id = tree::resolve(st, m, root, path).map_err(reason)?;
            let i = get_inode(m, id)?;
            out[1] = i.kind;
            out[2] = i.flags;
            out[3..11].copy_from_slice(&i.size.to_le_bytes());
            out[11..19].copy_from_slice(&i.mtime.to_le_bytes());
            Ok(19)
        }
        b'M' => {
            p.end()?;
            let (dir, name) = parent(st, m, root, path)?;
            tree::create(st, m, dir, name, DIR, 0).map_err(reason)?;
            Ok(1)
        }
        b'G' => {
            let start = u32::from_le_bytes(p.word()?);
            p.end()?;
            let id = tree::resolve(st, m, root, path).map_err(reason)?;
            readable(get_inode(m, id)?)?;
            let mut n = 5;
            let next = if start == END {
                if get_inode(m, id)?.kind != DIR {
                    return Err("not a directory");
                }
                END
            } else {
                // `next` = index of the first entry that did not fit (END when done).
                let mut next = END;
                tree::list(st, m, id, start, &mut |index: u32, name: &[u8], kind: u8, size: u64| {
                    let end = n + 10 + name.len();
                    if end > out.len() {
                        next = index;
                        return false;
                    }
                    out[n] = kind;
                    out[n + 1..n + 9].copy_from_slice(&u64::to_le_bytes(size));
                    out[n + 9] = name.len() as u8;
                    out[n + 10..end].copy_from_slice(name);
                    n = end;
                    true
                }).map_err(reason)?;
                next
            };
            out[1..5].copy_from_slice(&next.to_le_bytes());
            Ok(n)
        }
        b'Q' => {
            let offset = u64::from_le_bytes(p.word()?);
            let len = u16::from_le_bytes(p.word()?) as usize;
            p.end()?;
            if len > 560 {
                return Err(BAD_REQUEST);
            }
            let id = tree::resolve(st, m, root, path).map_err(reason)?;
            readable(file(m, id)?)?;
            let n = tree::read(st, m, id, offset, &mut out[1..1 + len]).map_err(reason)?;
            Ok(1 + n)
        }
        b'P' => {
            let flags = p.byte()?;
            let offset = u64::from_le_bytes(p.word()?);
            let data = p.0;
            if flags & !3 != 0 || data.len() + path.len() > 560 {
                return Err(BAD_REQUEST);
            }
            check_end(offset, data.len())?;
            let (dir, name) = parent(st, m, root, path)?;
            let id = match tree::lookup(st, m, dir, name).map_err(reason)? {
                Some((id, _)) => id,
                None if flags & 1 != 0 => {
                    tree::create(st, m, dir, name, FILE, 0).map_err(reason)?
                }
                None => return Err("not found"),
            };
            writable(file(m, id)?)?;
            if flags & 2 != 0 {
                tree::truncate(st, m, id, 0).map_err(reason)?;
            }
            let n = tree::write(st, m, id, offset, data).map_err(reason)?;
            out[1..3].copy_from_slice(&(n as u16).to_le_bytes());
            Ok(3)
        }
        b'T' => {
            let size = u64::from_le_bytes(p.word()?);
            p.end()?;
            check_end(size, 0)?;
            let id = tree::resolve(st, m, root, path).map_err(reason)?;
            writable(file(m, id)?)?;
            tree::truncate(st, m, id, size).map_err(reason)?;
            Ok(1)
        }
        b'X' => {
            p.end()?;
            let (dir, name) = parent(st, m, root, path)?;
            tree::remove(st, m, dir, name).map_err(reason)?;
            Ok(1)
        }
        b'N' => {
            let new_path = p.path()?;
            p.end()?;
            let (src, old_name) = parent(st, m, root, path)?;
            let (dst, new_name) = parent(st, m, root, new_path)?;
            tree::rename(st, m, src, old_name, dst, new_name).map_err(reason)?;
            Ok(1)
        }
        _ => Err(BAD_REQUEST),
    }
}

fn legacy_ops(
    st: &mut Store,
    m: &mut Meta,
    dir: u32,
    op: u8,
    mut p: Packet<'_>,
    out: &mut [u8; REPLY],
) -> Result<usize> {
    if op == b'L' {
        // Legacy clients send [b'L'] or [b'L', 0] (an empty name).
        if p.0 != [0u8] { p.end()?; }
        readable(get_inode(m, dir)?)?;
        let mut n = 1;
        tree::list(st, m, dir, 0, &mut |_, name: &[u8], kind: u8, _| {
            if kind != FILE {
                return true;
            }
            let separator = if n == 1 { 0 } else { 1 };
            if n + separator + name.len() > out.len() {
                return false;
            }
            if separator != 0 {
                out[n] = b' ';
                n += 1;
            }
            out[n..n + name.len()].copy_from_slice(name);
            n += name.len();
            true
        }).map_err(reason)?;
        return Ok(n);
    }

    let name = p.name()?;
    let id = tree::lookup(st, m, dir, name).map_err(reason)?.map(|(ino, _)| ino);
    match op {
        b'R' | b'r' => {
            let offset = if op == b'r' {
                u16::from_le_bytes(p.word()?) as u64
            } else {
                0
            };
            p.end()?;
            let id = id.ok_or("not found")?;
            let i = file(m, id)?;
            readable(i)?;
            let (start, limit) = if op == b'r' {
                out[1..3].copy_from_slice(&(i.size.min(u16::MAX as u64) as u16).to_le_bytes());
                (3, 500)
            } else {
                (1, 590)
            };
            let n = tree::read(st, m, id, offset, &mut out[start..start + limit]).map_err(reason)?;
            Ok(start + n)
        }
        b'W' | b'A' => {
            let data = p.0;
            if data.len() > 500 {
                return Err(BAD_REQUEST);
            }
            let id = match id {
                Some(id) => id,
                None if op == b'W' => tree::create(st, m, dir, name, FILE, 0).map_err(reason)?,
                None => return Err("not found"),
            };
            let i = file(m, id)?;
            writable(i)?;
            let offset = if op == b'A' { i.size } else { 0 };
            check_end(offset, data.len())?;
            if op == b'W' {
                tree::truncate(st, m, id, 0).map_err(reason)?;
            }
            write_exact(st, m, id, offset, data)?;
            Ok(1)
        }
        b'D' => {
            p.end()?;
            writable(file(m, id.ok_or("not found")?)?)?;
            tree::remove(st, m, dir, name).map_err(reason)?;
            Ok(1)
        }
        _ => Err(BAD_REQUEST),
    }
}

fn dispatch(
    st: &mut Store,
    m: &mut Meta,
    c: &Client,
    request: &[u8],
    out: &mut [u8; REPLY],
) -> Result<usize> {
    let (&op, body) = request.split_first().ok_or(BAD_REQUEST)?;
    let root = tree::resolve(st, m, 1, c.root).map_err(reason)?;
    out[0] = b'O';
    let result = match op {
        b'S' | b'M' | b'G' | b'Q' | b'P' | b'T' | b'X' | b'N' => {
            path_ops(st, m, root, op, Packet(body), out)
        }
        b'L' | b'R' | b'r' | b'W' | b'A' | b'D' => {
            let relative = if c.root == b"/" {
                &c.legacy[1..]
            } else if c.legacy == c.root {
                &b""[..]
            } else {
                c.legacy.strip_prefix(c.root)
                    .and_then(|tail| tail.strip_prefix(&b"/"[..]))
                    .ok_or("denied")?
            };
            let dir = tree::resolve(st, m, root, relative).map_err(reason)?;
            legacy_ops(st, m, dir, op, Packet(body), out)
        }
        b'U' => Err("already unlocked"),
        _ => Err(BAD_REQUEST),
    };

    if matches!(op, b'M' | b'P' | b'T' | b'X' | b'N' | b'W' | b'A' | b'D') {
        // A failed tree operation may still have dirtied metadata.
        commit(st, m)?;
    }
    result
}

fn main() -> ! {
    let m = meta::meta();
    let mut disk = Disk::init().into_option();
    let mut mounted: Option<Store> = None;
    let mut attempts = 0u8;
    let mut portal = Portal { path: [0; 255], len: 0 };
    let mut request = [0u8; REPLY];
    let mut reply = [0u8; REPLY];

    loop {
        let msg = match user::recv(0, &mut request) {
            Ok(msg) => msg,
            Err(_) => {
                crypto::zeroize(&mut request);
                user::yield_now();
                continue;
            }
        };
        let Some(c) = client(msg.badge) else {
            crypto::zeroize(&mut request);
            continue;
        };

        let len = msg.len.min(request.len());
        let input = &mut request[..len];
        let result = if msg.len != len {
            Err(BAD_REQUEST)
        } else if let Some(st) = mounted.as_mut() {
            let result = if input.first() == Some(&b'U') && msg.badge != LOGIN_BADGE {
                Err("denied")
            } else if msg.badge == LOGIN_BADGE {
                // The login screen only unlocks; it has no file access.
                if input.first() == Some(&b'U') { Err("already unlocked") } else { Err("denied") }
            } else if input.first() == Some(&b'g') {
                if msg.badge == FILES_BADGE {
                    portal.grant(st, m, &c, &input[1..], &mut reply)
                } else {
                    Err("denied")
                }
            } else if msg.badge == EDITOR_BADGE && !portal.allows(input) {
                Err("denied")
            } else {
                dispatch(st, m, &c, input, &mut reply)
            };
            log_tamper(st);
            result
        } else if input.first() != Some(&b'U') || msg.badge != LOGIN_BADGE {
            Err("locked")
        } else if attempts >= 3 {
            Err("locked out")
        } else if !(3..=34).contains(&len) || input[1] != 0 {
            Err(BAD_REQUEST)
        } else {
            match unlock(&mut disk, m, &mut attempts, &mut input[2..], &mut reply) {
                Ok((st, n)) => {
                    mounted = Some(st);
                    Ok(n)
                }
                Err(e) => Err(e),
            }
        };

        let n = match result {
            Ok(n) => n,
            Err(e) => {
                // Log real access-control denials only: not "locked", missing
                // files or malformed requests (those are normal client flow).
                if e == "denied" {
                    denied(msg.badge, input);
                }
                reply[0] = b'E';
                let n = e.len().min(reply.len() - 1);
                reply[1..1 + n].copy_from_slice(&e.as_bytes()[..n]);
                1 + n
            }
        };
        crypto::zeroize(&mut request);
        let _ = user::send_bytes(c.reply, &reply[..n]);
        crypto::zeroize(&mut reply);
    }
}
