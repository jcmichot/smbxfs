"""Verify boot, functional tests, compound requests and unload on ARMv7."""

import argparse
from pathlib import Path
import re

DIALECTS = ("1.0", "2.0.2", "2.1", "3.0", "3.0.2", "3.1.1")
MARKERS = (
    "PASS operations",
    "PASS 34567",
    "PASS lock",
    "PASS 64 KiB under lock",
    "PASS edges",
)
COUNTER = re.compile(r"^vfs\.smbxfs\.compounds: ([0-9]+)$", re.M)


def check(name):
    log = name.read_text(errors="replace")

    def require(condition, detail):
        if not condition:
            raise SystemExit(f"{name}: {detail}")

    # GENERIC arm alone does not distinguish the ARM instruction set.
    # Cross-check the guest banner, CPU and hw.machine_arch in the console.
    boot = re.search(r"FreeBSD (14\.5|15\.1|15\.2)-RELEASE .*GENERIC arm\n", log)
    require(boot, "missing FreeBSD GENERIC arm kernel banner")
    if name.name.startswith("armv7"):
        require(boot[1] in name.name, "guest release does not match log filename")
    require("CPU: ARM Cortex-A15" in log and "ARMv7 Generic Timer" in log, "wrong CPU")
    require("hw.machine_arch: armv7" in log, "wrong machine_arch")
    require("panic:" not in log and "FAIL " not in log, "guest failure")
    # rcArmv7.example emits SMALL before mounting and DONE after unmounting.
    # Split at the former so a later successful mount cannot hide an earlier
    # missing operation. The initial counter sample precedes all six mounts.
    head, *sections = log.split("SMALL-")
    require(
        [s.partition("\n")[0] for s in sections] == list(DIALECTS), "wrong dialects"
    )
    require(COUNTER.findall(head) == ["0"], "missing or nonzero initial compound count")
    total = 0
    for dialect, part in zip(DIALECTS, sections):
        lines = part.splitlines()
        for marker in MARKERS:
            require(lines.count(marker) == 1, f"{dialect} missing {marker}")
        require(f"DONE-{dialect}" in lines, f"{dialect} not unmounted")
        samples = COUNTER.findall(part)
        require(len(samples) == 1, f"{dialect} missing compound count")
        value = int(samples[0])
        require(value >= total, f"{dialect} counter decreased")
        if dialect == "1.0":
            require(value == 0, "SMB1 must not use SMB2 compound requests")
        total = value
    require("PASS shared 4x16" in sections[-1], "shared test failed")
    require(total > 0, "no compound requests on SMB2/3")
    require("PASS compound requests" in sections[-1], "guest compound check failed")
    require("UNLOADED" in sections[-1], "module not unloaded")
    # Counters are cumulative over the six mounts. Signed read requests
    # appear in SMB2 even if the final dialect uses encrypted records.
    counters = {}
    for field in ("compound_sets", "mbuf_writes", "mbuf_reads"):
        values = re.findall(rf"^vfs\.smbxfs\.{field}: ([0-9]+)$", sections[-1], re.M)
        require(len(values) == 1 and int(values[0]) > 0, f"inactive {field}")
        counters[field] = int(values[0])
    details = ", ".join(f"{key}={value}" for key, value in counters.items())
    print(
        f"{name} PASS ARMv7 {boot[1]}, six dialects, shared 4x16, "
        f"compounds={total}, {details}, unload"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs="+", type=Path)
    for path in parser.parse_args().logs:
        check(path)
