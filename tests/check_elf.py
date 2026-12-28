"""Check class, byte order, machine, ABI type and exported test pairs."""

from pathlib import Path
import struct
import csv
import sys

root = Path(__file__).resolve().parents[1]
# ELF e_machine, word size, byte order
targets = {
    "amd64": (62, 64, "little"),
    "aarch64": (183, 64, "little"),
    "armv7": (40, 32, "little"),
    "riscv64": (243, 64, "little"),
    "powerpc64": (21, 64, "big"),
    "powerpc64le": (21, 64, "little"),
    "powerpc": (20, 32, "big"),
    "powerpcspe": (20, 32, "big"),
    "i386": (3, 32, "little"),
}
# Run with assertions enabled. Both binaries must match the target,
# even for architectures where the only evidence is a cross-build.
writer = csv.writer(sys.stdout)
writer.writerow(
    ["FreeBSD", "arch", "bits", "endian", "module_bytes", "helper_bytes", "guest_test"]
)
for release in ("14.5", "15.1", "15.2"):
    for arch, (machine, bits, endian) in targets.items():
        if release != "14.5" and arch in ("powerpc", "powerpcspe", "i386"):
            continue
        d = root / "bin" / f"{release}-{arch}"
        sizes = []
        for name in ("smbxfs.ko", "mount_smbxfs"):
            data = (d / name).read_bytes()
            assert data[:4] == b"\x7fELF" and data[4] == bits // 32, d
            assert data[5] == (1 if endian == "little" else 2), d
            # The ELF identification bytes select the decoder for e_type and
            # e_machine. Their offsets and widths match in ELF32 and ELF64.
            kind, number = struct.unpack_from(
                ("<" if endian == "little" else ">") + "HH", data, 16
            )
            assert number == machine, d
            # The native amd64 build emits ET_REL. The cross-build links
            # an ET_DYN module. The helper can be ET_EXEC or PIE.
            if name == "smbxfs.ko":
                assert kind == (1 if arch == "amd64" else 3), d
            else:
                assert kind in (2, 3) and b"/libexec/ld-elf.so.1" in data, d
            sizes.append(len(data))
        # Record guest execution only when the corresponding console exists.
        # The more detailed protocol checks live in check_logs.py.
        prefix = {
            "amd64": "vm",
            "aarch64": "armtest",
            "armv7": "armv7",
            "i386": "i386test",
        }.get(arch)
        if prefix:
            text = (root / "results" / f"{prefix}{release}.log").read_text(
                errors="replace"
            )
            assert "UNLOADED" in text and text.count("PASS operations") >= 6
        writer.writerow(
            [release, arch, bits, endian, *sizes, "QEMU" if prefix else "untested"]
        )
