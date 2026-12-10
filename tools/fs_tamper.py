"""Offline tamper test for SecureOS fs v3 (run with the VM powered off).

Usage: python tools/fs_tamper.py before.raw after.raw out.raw [both|flip|wipe]
  before.raw / after.raw: raw clones of data.vdi taken before and after
  `bigwrite` created a large file. Blocks that changed in the data region are
  the new file's blocks. The script writes out.raw with two attacks:
    1. one bit flipped in the ciphertext of one file block  (AEAD tag check)
    2. the crypto-table entry (nonce+tag) of another file block zeroed
  Both must be reported by the fs as "[fs] TAMPER DETECTED".
"""
import struct
import sys

BLOCK, ENTRIES, ENTRY = 4096, 102, 40
before, after, out = sys.argv[1:4]
mode = sys.argv[4] if len(sys.argv) > 4 else "both"
a = open(before, "rb").read()
b = bytearray(open(after, "rb").read())
base = b.find(b"SOSFS3\0\0")
if base < 0 or base % 512:
    sys.exit("fs v3 header not found")
total, table_start, table_blocks, bitmap_start, _, _, _, data_start = struct.unpack_from("<8I", b, base + 56)
print(f"fs at byte {base}: {total} blocks, table {table_start}+{table_blocks}, data from {data_start}")

def blk(img, n):
    return img[base + n * BLOCK: base + (n + 1) * BLOCK]

changed = [n for n in range(data_start, total) if blk(a, n) != blk(b, n)]
print(f"{len(changed)} data blocks changed ({len(changed) * 4} KiB)")
if len(changed) < 8:
    sys.exit("too few changed blocks: run bigwrite first")

flip = changed[len(changed) // 2]
wipe = changed[len(changed) // 4]
if mode in ("both", "flip"):
    b[base + flip * BLOCK + 100] ^= 0x01
i = wipe - bitmap_start
pos = base + (table_start + i // ENTRIES) * BLOCK + (i % ENTRIES) * ENTRY
if mode in ("both", "wipe"):
    b[pos:pos + ENTRY] = bytes(ENTRY)
print(f"attack 1: flipped one bit in block {flip} (file offset ~{changed.index(flip) * BLOCK} if allocated in order)")
print(f"attack 2: zeroed table entry of block {wipe} (file offset ~{changed.index(wipe) * BLOCK})")
open(out, "wb").write(b)
