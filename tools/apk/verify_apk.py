"""Verify Alpine packages offline, the same way apk-tools does.

Chain of trust:
  1. APKINDEX.tar.gz: gzip stream 1 holds .SIGN.RSA.<key>, an RSA-SHA1 signature
     over gzip stream 2 (the index). Checked with the official Alpine public key.
  2. The index line C:Q1<base64> is SHA-1 of the package's control stream.
  3. The control stream's .PKGINFO 'datahash' is SHA-256 of the data stream.
Usage: python -I verify_apk.py <APKINDEX.tar.gz> <key.rsa.pub> [<package.apk> <name>]
"""
import base64, hashlib, io, subprocess, sys, tarfile, tempfile, zlib, os

def split_gzip(data):
    parts, pos = [], 0
    while pos < len(data):
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        d.decompress(data[pos:])
        end = len(data) - len(d.unused_data)
        parts.append(data[pos:end]); pos = end
    return parts

def members(gz):
    with tarfile.open(fileobj=io.BytesIO(zlib.decompress(gz, 16 + zlib.MAX_WBITS))) as t:
        return {m.name: t.extractfile(m).read() for m in t.getmembers() if m.isfile()}

def rsa_sha1_ok(key, sig, data):
    with tempfile.TemporaryDirectory() as d:
        s, m = os.path.join(d, "sig"), os.path.join(d, "msg")
        open(s, "wb").write(sig); open(m, "wb").write(data)
        r = subprocess.run(["openssl", "dgst", "-sha1", "-verify", key, "-signature", s, m], capture_output=True, text=True)
        return r.returncode == 0 and "Verified OK" in r.stdout

index_path, key = sys.argv[1], sys.argv[2]
sig_part, idx_part = split_gzip(open(index_path, "rb").read())[:2]
sigs = {n: v for n, v in members(sig_part).items() if n.startswith(".SIGN.RSA.")}
keyname = os.path.basename(key)
if f".SIGN.RSA.{keyname}" not in sigs or not rsa_sha1_ok(key, sigs[f".SIGN.RSA.{keyname}"], idx_part):
    sys.exit("FAIL: APKINDEX signature does NOT verify")
print("OK  APKINDEX signature verified with", keyname)

if len(sys.argv) > 4:
    apk_path, name = sys.argv[3], sys.argv[4]
    index = members(idx_part)["APKINDEX"].decode()
    rec = next(b for b in index.split("\n\n") if f"\nP:{name}\n" in "\n" + b + "\n")
    q1 = next(l[2:] for l in rec.splitlines() if l.startswith("C:Q1"))
    parts = split_gzip(open(apk_path, "rb").read())
    control, data = parts[1], parts[2]
    if base64.b64encode(hashlib.sha1(control).digest()).decode() != q1[2:]:
        sys.exit("FAIL: control checksum does not match the signed index")
    print("OK  control stream matches the signed index (C:Q1)")
    pkginfo = members(control)[".PKGINFO"].decode()
    datahash = next(l.split(" = ")[1] for l in pkginfo.splitlines() if l.startswith("datahash"))
    if hashlib.sha256(data).hexdigest() != datahash:
        sys.exit("FAIL: data stream hash does not match .PKGINFO datahash")
    print("OK  data stream matches datahash (sha256)")
