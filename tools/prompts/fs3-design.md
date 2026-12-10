# SecureOS encrypted file system v3 — shared design (all three parts follow this exactly)

Program: user/src/bin/fs/ (bin "fs", path "src/bin/fs/main.rs"), modules: crypto.rs, store.rs, meta.rs, tree.rs, main.rs.
Environment: #![no_std] #![no_main] user program, NO heap allocator: only static / stack arrays. Crates available:
chacha20poly1305 0.10 (default-features=false; use XChaCha20Poly1305, XNonce, Tag, AeadInPlace, KeyInit), pbkdf2 0.12 (hmac), sha2 0.10.
Never implement crypto primitives. Zeroize secrets with core::ptr::write_volatile loops.
User API (crate `user`): recv(cap,&mut buf)->Result<Recv{len,cap:Option<u64>,badge},i64> (Err(-11) = empty), send_bytes(cap,&[u8]),
send_with_grant(cap,&[u8],grant)->Result, yield_now(), shm_create(mem_cap,pages)->Result<u64 handle,i64>, shm_map(cap,vaddr)->Result<u64,i64>,
rdrand64()->Option<u64>, print(cap,&str), entry!(main).

## Capabilities of the fs process
h0 FS requests RECV (badge = client identity, set by the kernel), h1 reply to badge 1 (shell), h2 reply to badge 2 (app), h3 log (System Log),
h4 DISK SEND|GRANT, h5 DISK replies RECV, h6 reply to badge 3 (Text Editor), h7 reply to badge 4 (linuxd), h8 Memory{64 pages}.

## Disk driver protocol (h4 requests, h5 replies)
At start: shm_create(8, 8) -> handle H; shm_map(H, 0x4000_1C00_0000) = TRANSFER buffer (32 KiB); send [b'B'] granting H; expect [b'O'].
[b'I'] -> [b'O', sectors u32 LE]. [b'R', lba u32 LE, count u16 LE] reads count (1..=64) sectors into TRANSFER; [b'W', ...] writes from TRANSFER;
[b'F'] flushes the drive cache. Replies [b'O'] / [b'E']. Poll replies with recv + yield_now, bounded (~2_000_000 polls) -> I/O error.
Legacy (only for reading the old v2 format): [b'R', lba u32 LE] -> [b'O', 512 bytes].

## On-disk layout v3 (block = 4096 bytes = 8 sectors; block b starts at LBA b*8)
- Block 0, sector 0: header, PLAINTEXT: magic b"SOSFS3\0\0" | salt[16] | keycheck ciphertext[16] | keycheck tag[16] | total_blocks u32 LE |
  table_start u32 | table_blocks u32 | bitmap_start u32 | bitmap_blocks u32 | inode_start u32 | inode_blocks u32 | data_start u32.
  Keycheck exactly as v1/v2: 16 zero bytes encrypted with ChaCha20Poly1305 (not X), nonce [0;12], AAD b"SOSFS1-keycheck".
  Key = PBKDF2-HMAC-SHA256(passphrase, salt, 100_000, 32 bytes) (same as v2, so the passphrase stays the same after migration).
- CRYPTO TABLE (plaintext, it only holds public values): blocks [table_start, table_start+table_blocks). Entry for block b = 40 bytes:
  nonce[24] | tag[16]; 102 entries per table block (bytes 0..4080 used). Entry index = b - bitmap_start (only blocks >= bitmap_start are encrypted).
- Every block >= bitmap_start is encrypted with XChaCha20Poly1305: fresh random 24-byte nonce (rdrand64) on EVERY write,
  AAD = b"SOSFS3" || b as u32 LE (binds the block number: blocks cannot be swapped). Write order: data block first, then its table block.
  A block whose table entry is all zero is "never written" and reads as zeros (no decryption).
- BITMAP: 1 bit per block (1 = used), blocks [bitmap_start, +bitmap_blocks). Blocks below data_start are always marked used.
- INODES: 128 bytes each, 32 per block, inode_blocks = 32 (1024 inodes). Inode 0 unused, inode 1 = root "/".
  Inode: kind u8 (0 free, 1 file, 2 dir) | flags u8 (bit0 READ_ONLY, bit1 NO_READ) | _pad u16 | size u64 | mtime u64 |
  direct [u32; 12] | indirect u32 | dindirect u32 | reserved to 128. Block pointer 0 = hole (reads as zeros).
  Indirect blocks hold 1024 u32 pointers. Max file size enforced: 64 MiB.
- DIRECTORIES are files of 64-byte entries: inode u32 LE | kind u8 | name_len u8 | name[58]. inode 0 = empty slot. No "." / ".." entries stored.
- Sizing for a disk of S sectors: total_blocks = S/8 (cap 1<<20); table_start=1; table_blocks = ceil((total_blocks - bitmap_start)*40/4080)
  (compute iteratively); bitmap_start = 1 + table_blocks; bitmap_blocks = ceil(total_blocks/32768); inode_start = bitmap_start + bitmap_blocks;
  inode_blocks = 32; data_start = inode_start + 32.
- Caching: the whole bitmap (<= 32 blocks = 128 KiB static) and the inode table (32 blocks = 128 KiB static) are decrypted into memory at unlock;
  modified bitmap/inode blocks are re-encrypted and written back after each operation (track dirty blocks). Data blocks go through a small
  write-through cache (8 blocks). After each mutating request: write data, then metadata, then [b'F'] flush.

## Names and paths
Name: 1..=58 bytes, allowed [A-Za-z0-9 ._-], not "." or "..". Path: up to 255 bytes, components separated by '/', leading '/' optional,
empty components ignored; any "." or ".." component is rejected (no escaping a root).

## Clients (badge -> root directory and reply cap)
badge 1 shell -> root "/" (reply h1), badge 2 app -> "/apps/app" (h2), badge 3 Text Editor -> "/home/user" (h6), badge 4 linuxd -> "/home/user" (h7).
Unknown badge -> request ignored, no reply. A client can never see anything outside its root. Only badge 1 may unlock.
READ_ONLY inodes reject writes/truncate/remove/rename for everyone; NO_READ inodes reject reads for everyone (stat still works).

## Initial tree (new disk or migration)
/home/user/{Documents,Downloads,Pictures,Music}, /system (dir), /apps/app (dir), /config (dir).
/home/user/readme.txt = "Welcome to SecureOS!" (READ_ONLY), /home/user/motd.txt = "Have a secure day." (READ_ONLY),
/system/secret.txt = "top secret: 42" (READ_ONLY|NO_READ).
