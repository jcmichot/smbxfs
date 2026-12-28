#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Run from tests/ in the unpacked project. Target binaries are taken from
# ../bin/<release>-armv7. Use a disposable Samba share and a throwaway password.

set -euo pipefail
export LC_ALL=C

if (( $# != 3 )); then
    echo "Usage: $0 15.2 /path/to/GENERICSD.img.xz samba_port < password" >&2
    exit 2
fi

v=$1
img=$2
port=$3

# These digests identify compressed GENERICSD images. Verify the input
# before interpreting its partition table or extracting executable files.
case $v in
    14.5) hash=8e1f0b3230cb70f9668c4231a6b47332bc54f69f0b4328eca11621dafb396949 ;;
    15.1) hash=d568d7324825af9072405b11b7d0f4ba892d10ca05687fe4fd65e328e72cf7b8 ;;
    15.2) hash=545b0fd5ef26adc3620db60c79e43a941ebc06408748e99ba9a2c1311cfcbb74 ;;
    *) exit 2 ;;
esac
[[ $port =~ ^[0-9]{1,5}$ ]] && (( port >= 1 && port <= 65535 )) || exit 2
echo "$hash  $img" | sha256sum -c -

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
disk=$tmp/guest.img
r=$tmp/root
mkdir -p "$r"/{boot/kernel,libexec,lib,bin,sbin,usr/bin,etc,rescue,tmp,mnt,dev,root,var}

# The test credential becomes part of the temporary read-only ISO.
# Keep the temporary tree private and use only a disposable account.
cat >"$r/lab-password"
[[ -s $r/lab-password ]] || exit 2

xz -dc "$img" | dd of="$disk" bs=1M conv=sparse

# The BSD label starts inside an MBR partition.
start=$(mmls "$disk" | awk '/BSD\/386/{print $3+0;exit}')
rel=$(mmls -o "$start" "$disk" | awk '/4.2BSD/{print $3+0;exit}')
# Sleuth Kit expects an absolute sector offset for the UFS partition.
offset=$((start+rel))
fls -r -p -o "$offset" "$disk" >"$tmp/files"

# Extract only the kernel, rescue tools, loader and base libraries.
awk '$1=="r/r" && $3~/^(boot\/kernel\/kernel|libexec\/ld-elf.so.1|rescue\/rescue|usr\/bin\/uname|etc\/(login.conf|master.passwd|group|passwd)|lib\/[a-zA-Z0-9_.-]*.so.[0-9]+|usr\/lib\/(crt1.o|crti.o|crtn.o|libc_nonshared.a))$/{print $2+0,$3}' "$tmp/files" |
while read -r ino file; do
    mkdir -p "$r/$(dirname "$file")"
    icat -o "$offset" "$disk" "$ino" >"$r/$file"
done

# Prepare the native userland headers separately from the CD.
mkdir -p "$tmp/sysroot/usr/include"
ino=$(awk '$3=="usr/include"{print $2+0;exit}' "$tmp/files")
tsk_recover -o "$offset" -d "$ino" -a "$disk" "$tmp/sysroot/usr/include" >"$tmp/tsk.log" 2>&1
# Restore header aliases that the file recovery step may leave as
# ordinary files. Keep them relative to the extracted target sysroot.
for h in fcntl errno stdint; do
    ln -sfn "sys/$h.h" "$tmp/sysroot/usr/include/$h.h"
done

rm "$disk"
chmod +x "$r"/{rescue/rescue,libexec/*,usr/bin/uname}
# The rescue binary dispatches by argv[0]. Hard links provide all of
# the applet names required by the guest rc script.
for bin in cat kldload kldunload sysctl ifconfig umount halt sh init sleep mkdir mount ls; do
    ln "$r/rescue/rescue" "$r/rescue/$bin"
done
ln "$r/rescue/rescue" "$r/sbin/init"
ln "$r/rescue/rescue" "$r/bin/sh"

cp "../bin/$v-armv7/smbxfs.ko" "$r/"
cp "../bin/$v-armv7/mount_smbxfs" "$r/xmount"
chmod +x "$r/xmount"

# Only the test programs are compiled here. The kernel module and
# mount helper above must already match the release under test.
for p in roundtrip edges ops locks shared; do
    clang-19 -target "armv7-unknown-freebsd$v-gnueabihf" --sysroot="$tmp/sysroot" \
        -Wall -O2 -c "$p.c" -o "$tmp/p.o"
    ld.lld-19 -o "$r/$p" --dynamic-linker /libexec/ld-elf.so.1 \
        "$r"/usr/lib/{crt1.o,crti.o} "$tmp/p.o" "$r"/lib/libcrypto.so.* \
        "$r"/lib/libmd.so.* "$r/lib/libc.so.7" "$r"/usr/lib/{libc_nonshared.a,crtn.o}
done

# Attach the ISO as a raw virtio disk. The guest sees vtbd0 rather
# than an emulated optical drive.
sed "s/PORT/$port/g" rcArmv7.example >"$r/etc/rc"
echo 'cd9660:/dev/vtbd0 / cd9660 ro 0 0' >"$r/etc/fstab"
genisoimage -quiet -R -o "$tmp/arm.iso" "$r"

# QEMU sets up the FDT using its Linux protocol. The ARM instruction
# LDR pc, [pc, #-4] jumps to the physical address of the GENERIC entry.
# The load base is 0x40200000. Check the expected entry offset of
# 0x200 before jumping to physical address 0x40200200.
readelf -h "$r/boot/kernel/kernel" | grep -q '0xc0000200'
printf '\x04\xf0\x1f\xe5\x00\x02\x20\x40' >"$tmp/boot.bin"

timeout 240 qemu-system-arm -M virt -cpu cortex-a15 -m 768 -nographic -monitor none \
    -netdev user,id=n -device virtio-net-device,netdev=n -device virtio-blk-device,drive=root \
    -drive "if=none,id=root,file=$tmp/arm.iso,format=raw,readonly=on" -no-reboot \
    -kernel "$tmp/boot.bin" -device "loader,file=$r/boot/kernel/kernel,force-raw=on,addr=0x40200000" \
    -append 'FreeBSD: vfs.root.mountfrom=cd9660:/dev/vtbd0 kern.cam.boot_delay=100' \
    </dev/null 2>&1 | tee "armv7$v.log"

python3 check_armv7.py "armv7$v.log"
