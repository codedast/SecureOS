#!/usr/bin/env bash
# Build SecureOS, write a fresh disk to the VirtualBox VM "SecureOS" and boot it.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
V="/c/Program Files/Oracle/VirtualBox/VBoxManage.exe"; W="$(cygpath -w "$PWD")"
RUSTFLAGS="-C relocation-model=static -C code-model=large --cfg poly1305_force_soft --cfg chacha20_force_soft -C link-arg=-T$(cygpath -m "$PWD")/user/link.ld" cargo build -p user -p linuxapp --release --target x86_64-unknown-none --target-dir target/user
R=target/user/x86_64-unknown-none/release
cargo run -q -p signer --release -- keys $R/compositor $R/guardian $R/login $R/broker $R/input $R/vboxmouse $R/display $R/kbd $R/fs $R/shell $R/texteditor $R/files $R/settings $R/assistant $R/linuxd $R/files $R/app $R/hello $R/buggy $R/disk $R/sysfuzz $R/linuxapp $R/net third_party/bin/busybox
cargo build -p kernel --release --target x86_64-unknown-none
cargo run -q -p builder --release -- target/x86_64-unknown-none/release/kernel secureos.img uefi
python -c "import os;n='secureos.img';s=os.path.getsize(n);open(n,'ab').write(b'\0'*((-s)%(1<<20)))"
"$V" controlvm SecureOS poweroff 2>/dev/null || true
for i in $(seq 1 20); do "$V" showvminfo SecureOS --machinereadable | grep -q 'SessionState="locked"' || break; python -c "import time;time.sleep(1)"; done
# IDE primary channel (ports 0x1F0): master = boot disk, slave = persistent data disk.
if ! "$V" showvminfo SecureOS --machinereadable | grep -q 'storagecontrollername1="IDE"'; then
  "$V" storagectl SecureOS --name IDE --add ide --bootable on
fi
[ -f data.vdi ] || "$V" createmedium disk --filename "$W\data.vdi" --size 1 --format VDI >/dev/null
"$V" storageattach SecureOS --storagectl IDE --port 0 --device 1 --type hdd --medium "$W\data.vdi" 2>/dev/null || true
"$V" storageattach SecureOS --storagectl IDE --port 0 --device 0 --medium none 2>/dev/null || true
"$V" closemedium disk "$W\secureos.vdi" --delete 2>/dev/null || rm -f secureos.vdi
"$V" convertfromraw secureos.img secureos.vdi --format VDI >/dev/null
"$V" storageattach SecureOS --storagectl IDE --port 0 --device 0 --type hdd --medium "$W\secureos.vdi"
# Intel e1000 NIC on NAT; host UDP 127.0.0.1:5555 is forwarded to guest port 7 (echo).
for i in $(seq 1 10); do "$V" modifyvm SecureOS --nictype1 82540EM 2>/dev/null && break; python -c "import time;time.sleep(2)"; done
"$V" showvminfo SecureOS --machinereadable | grep -q 'udpecho' || "$V" modifyvm SecureOS --natpf1 "udpecho,udp,127.0.0.1,5555,,7"
# UEFI firmware; RES simulates the monitor size (e.g. RES=800x600 bash tools/run-vbox.sh).
RES="${RES:-1280x800}"
for i in $(seq 1 10); do "$V" modifyvm SecureOS --firmware efi --vram 64 --graphicscontroller vboxsvga 2>/dev/null && break; python -c "import time;time.sleep(2)"; done
"$V" setextradata SecureOS VBoxInternal2/EfiGraphicsResolution "$RES"
rm -f serial.log
for i in $(seq 1 15); do "$V" startvm SecureOS --type gui 2>/dev/null && break; python -c "import time;time.sleep(2)"; done
