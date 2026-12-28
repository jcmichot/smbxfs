# FreeBSD ARMv7 guest test

Use [armv7-vm.sh](../../tests/armv7-vm.sh) on Linux to boot a 32-bit FreeBSD guest,
load one SMBXFS module, mount six dialects in sequence and unload it.
This checks interoperability and file contents. The ARMv7 workflow
collects no throughput measurements.

## Inputs

- Install Bash, Python 3, xz, GNU coreutils, awk, sed, grep, binutils,
  Sleuth Kit (`mmls`, `fls`, `icat`, `tsk_recover`), `clang-19`,
  `ld.lld-19`, `genisoimage` and `qemu-system-arm`. Allow temporary
  space for a sparse disk image of about 5 GiB plus the extracted tree
  and boot ISO.
- Obtain the compressed FreeBSD `arm-armv7-GENERICSD.img.xz` image
  for 14.5, 15.1 or 15.2 RELEASE. The launcher checks its SHA-256 against
  the digest for the selected release before extracting it. Keep the
  original compressed image for this check.
- Build `smbxfs.ko` and `mount_smbxfs` for the same release and ARMv7
  ABI. The launcher builds only the five test programs. Place the two
  client binaries in `bin/15.2-armv7/` for a 15.2 run, substituting the
  matching release number for other runs.
- Start an isolated Samba server using [smb.conf](../../tests/smb.conf). The account
  `lab` must be able to create and delete files under the share named
  `share` at `/share`. Use a fresh directory for each run. Forward
  host loopback TCP port 1445 to the server's TCP port 445. The guest
  connects to `10.0.2.2`, the host address on QEMU user networking.

The guest explicitly enables SMB1 for this test. Use a disposable account,
a private temporary directory and a temporary password on a single line.
The launcher copies its standard input to `/lab-password` on a temporary
ISO. It removes its temporary tree on normal exit. After a forced stop,
check for leftover images and discard the test credentials.

## Build and run

The following example starts in the source root. Replace the paths with a
matching FreeBSD source tree, extracted ARMv7 world, original image and a
private password file. The build needs the target headers and libraries.
An existing matching client pair can be used without the cross-build step.

```sh
bash tests/cross.sh 15.2 armv7 /srv/freebsd/15.2/src/sys \
    /srv/freebsd/15.2/armv7 "$PWD/bin/15.2-armv7"
mkdir -p results
cd tests
./armv7-vm.sh 15.2 \
    /images/FreeBSD-15.2-RELEASE-arm-armv7-GENERICSD.img.xz \
    1445 < "$HOME/lab-password"
```

The launcher expects the working directory to be `tests/`. It writes
`armv715.2.log` there and runs [check_armv7.py](../../tests/check_armv7.py) on it.
A repeat run overwrites that file. Keep the log for investigation even
if the command fails. Following a successful run, use these commands
from the same directory to retain and recheck the console.

```sh
cp armv715.2.log ../results/
python3 -B check_armv7.py ../results/armv715.2.log
```

For another release, change the build target, binary directory, image,
launcher argument and log filename together. To run the full validation
described in the [test guide](README.md), collect `armv714.5.log`,
`armv715.1.log` and `armv715.2.log` in the source root's `results/`
directory alongside the other guest logs.

## What to check

The guest should identify a GENERIC arm kernel, ARM Cortex-A15 CPU, ARMv7
Generic Timer and `hw.machine_arch: armv7`. The startup script
[rcArmv7.example](../../tests/rcArmv7.example) installs the complete dialect policy
then intentionally tries to set `2.1,2.1`. Rejection is expected.

Every section begins with `SMALL-` and ends with `DONE-` followed by the
same dialect. The expected order is `1.0`, `2.0.2`, `2.1`, `3.0`, `3.0.2`,
`3.1.1`. Each section must demonstrate all of the following.

| Program | Required behavior |
| --- | --- |
| `ops` | Reject removal of a nonempty directory with `ENOTEMPTY`, then rename and clean up on the same connection. |
| `roundtrip` | Verify overlapping reads, the entire 34,567-byte payload and end of file. |
| `locks` | Write and read back 64 KiB with a lock over the first 16 bytes. |
| `edges` | Write, flush and verify seven lengths from 65,537 through 2,097,171 bytes at file offset 37. |

The last mount also runs `shared`. Four processes operate on distinct
regions of one file. Look for `PASS shared 4x16`, a successful unmount
and `UNLOADED`. A kernel panic, a `FAIL` marker or a missing phase
invalidates the run.

`vfs.smbxfs.compounds` is cumulative. The ARMv7 checker requires zero at
load and after SMB1, nondecreasing samples thereafter and a positive final
count. The final snapshot must also show positive `compound_sets`,
`mbuf_writes` and `mbuf_reads`. These values can include work from earlier
mounts. The separate full-matrix checker requires both compound counters
to increase on every SMB2/3 mount.

## Boot diagnostics

The launcher reads the BSD partition inside the MBR and extracts the
kernel, rescue utilities, libraries and headers from the UFS partition.
The image's kernel remains unchanged. QEMU supplies the device tree to
a small boot stub that enters the kernel at physical address
`0x40200200`. The launcher verifies the expected ELF entry point before
booting. The virtual machine uses the `virt` board with a Cortex-A15,
768 MiB of memory and VirtIO devices over MMIO. The guest mounts its
read-only ISO as `cd9660:/dev/vtbd0`.

If no guest banner appears, check the image digest, partition extraction
and ELF entry check. If the guest boots but stops at a mount, check the
port forwarding, Samba account and share permissions. A stale exclusive
file can also prevent a complete run. The launcher limits the QEMU
process to 240 seconds. Inspect the last completed dialect and the first
error before retrying with a fresh share.
