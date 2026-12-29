#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Build against a matching FreeBSD source tree and extracted target world.
# Use simple absolute paths without spaces. No installation in the sysroot.

set -euo pipefail

if (( $# != 5 )); then
    echo "Usage: $0 version arch /path/to/src/sys /sysroot /output" >&2
    exit 2
fi

v=$1
a=$2
s=$(realpath "$3")
d=$(realpath "$4")
mkdir -p "$5"
out=$(realpath "$5")
root=$(cd "$(dirname "$0")/.." && pwd)
k=$root/kmod
version=$(cat "$root/VERSION")

obj=$(mktemp -d)
trap 'rm -rf "$obj"' EXIT
cd "$obj"

# This is the cross-build matrix only. The amd64 guest runs the native
# FreeBSD makefiles instead. Keep the matrix in sync with check_elf.py.
case "$v/$a" in
    14.5/i386|14.5/powerpc|14.5/powerpcspe) ;;
    14.5/*|15.1/*|15.2/*)
        case "$a" in
            aarch64|riscv64|powerpc64|powerpc64le|armv7) ;;
            *) exit 2 ;;
        esac
        ;;
    *) exit 2 ;;
esac

# Kernel and userland may require different floating point conventions.
machine=$a
flags="-fPIC"
ldflags=""
target=$a-unknown-freebsd$v

# machine names a kernel include directory. target selects the compiler
# ABI, which can differ even when two targets share that directory.
# Only kernel objects receive the extra register and floating point flags.
case $a in
    powerpcspe)
        target="powerpc-unknown-freebsd$v -mcpu=8548"
        machine=powerpc
        flags+=" -msoft-float -mno-altivec -mlongcall"
        ;;
    aarch64)
        machine=arm64
        flags+=" -mgeneral-regs-only -ffixed-x18 -mbranch-protection=standard -mno-outline-atomics"
        ldflags=--no-relax
        ;;
    riscv64)
        machine=riscv
        flags+=" -march=rv64imac_zicsr_zifencei -mabi=lp64 -mcmodel=medany -mno-relax"
        ldflags=--no-relax
        ;;
    armv7)
        target=armv7-unknown-freebsd$v-gnueabihf
        machine=arm
        flags="-mno-movt -mfpu=none -funwind-tables -D__ARM_ARCH_7A__=1"
        ;;
    powerpc*)
        machine=powerpc
        flags+=" -msoft-float -mno-altivec -mlongcall"
        ldflags=--no-toc-optimize
        ;;
    i386)
        flags+=" -mno-sse -mno-mmx -msoft-float"
        ;;
esac

# Reproduce the include layout and generated vnode interfaces expected
# by the matching kernel. Keep symlinks and generated headers in obj.
ln -sfn $s/$machine/include machine
ln -sfn $s/x86/include x86
for x in h p q; do
    awk -f $s/tools/vnode_if.awk $s/kern/vnode_if.src -$x
done

for f in $k/*.c; do
    clang-19 -target $target -nostdinc -I. -I$s -I$k -D_KERNEL -DKLD_MODULE \
        -ffreestanding -fno-common -fno-strict-aliasing -O2 -Wall \
        -Wno-pointer-sign -Werror -fno-omit-frame-pointer $flags -c $f
done

# Resolve references between all three objects before creating the single
# ET_DYN module. The guest kernel will resolve its exported symbols at load.
ld.lld-19 -r -o smbxfs.kld vfs.o wire.o policy.o login.o
ld.lld-19 -shared -z notext -z norelro --hash-style=both $ldflags \
    -o $out/smbxfs.ko smbxfs.kld
file $out/smbxfs.ko

if [ ! -e $d/usr/lib/crt1.o ]; then
    exit 2
fi

# Compile the shared wire and policy code again in userland mode.
# The u- prefix prevents kernel objects from entering the helper link.
for src in $root/tools/*.c $k/wire.c $k/policy.c; do
    clang-19 -target $target --sysroot=$d -Wall -Werror -O2 \
        -DSMBXFS_VERSION=\"$version\" -c $src -o u-$(basename $src).o
done

# The first argument names the executable. Place target startup objects
# around the remaining input objects and the matching target libraries.
link_freebsd() {
    ld.lld-19 -o "$1" --dynamic-linker /libexec/ld-elf.so.1 \
        $d/usr/lib/crt1.o $d/usr/lib/crti.o "${@:2}" \
        $d/lib/libcrypto.so.* $d/lib/libmd.so.* $d/lib/libc.so.7 \
        $d/usr/lib/libc_nonshared.a $d/usr/lib/crtn.o
}

for tool in mount_smbxfs smbxutil; do
    link_freebsd "$out/$tool" "u-$tool.c.o" u-auth.c.o u-wire.c.o u-policy.c.o
    file "$out/$tool"
done
