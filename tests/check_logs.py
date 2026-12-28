# SPDX-License-Identifier: BSD-2-Clause
"""Check BUILD33 functional trials and the raw perf logs. Run without -O."""

from pathlib import Path
import re
from compare import read_runs

base = Path(__file__).resolve().parents[1] / "results"
versions = ("14.5", "15.1", "15.2")
dialects = ("1.0", "2.0.2", "2.1", "3.0", "3.0.2", "3.1.1")


# Each boot owns a separate log. UNLOADED is emitted only after the
# guest returns successfully from kldunload, not just after unmount.
def console(prefix, release):
    path = base / f"{prefix}{release}.log"
    text = path.read_text(errors="replace")
    assert release + "-RELEASE" in text and "panic:" not in text, path
    assert "UNLOADED" in text, path
    return text


# Read the largest observed snapshot. A counter need only be positive
# once to show that a code path ran during this guest boot.
def peak(text, name):
    return max(map(int, re.findall(r"vfs\.smbxfs\." + name + r": (\d+)", text)))


def check_native(release):
    log = console("vm", release)
    # rcN.example deliberately submits invalid sysctls and tries to
    # disable an active dialect. The expected failures are part of the test.
    for marker in (
        "GENERIC amd64",
        "NATIVE_OK",
        "NATIVE_LOADED",
        "Device busy",
        "PASS deferred",
        "PASS mmap",
        "vfs.smbxfs.pages: 3",
        "vfs.smbxfs.delayed: 2",
        "vfs.smbxfs.flushes: 1",
        "depth=0: Invalid argument",
        "block_kib=65: Invalid argument",
        "2.1,2.1: Invalid argument",
        "PASS peer update",
    ):
        assert marker in log, (release, marker)
    for dialect in dialects:
        part = log.split("TEST-" + dialect + "\n")[1].split("DONE-" + dialect + "\n")
        assert len(part) == 2
        for marker in ("PASS operations", "PASS 34567", "PASS lock", "hello smbxfs"):
            assert marker in part[0], (release, dialect, marker)
    # Two extra default-mode mounts repeat some of the per-dialect
    # checks. The retained-handle mount adds one more round trip.
    for marker, n in [
        ("PASS operations", 8),
        ("PASS 34567", 9),
        ("PASS lock", 8),
        ("PASS 64 KiB under lock", 8),
        ("PASS edges", 2),
        ("PASS shared 4x16", 2),
    ]:
        assert log.count(marker) == n, (release, marker)
    for field in (
        "gcm_sessions",
        "recycled",
        "kept_hits",
        "breaks_seen",
        "live_opens",
        "handover",
        "live_fallbacks",
        "read_eof",
        "targeted",
        "mbuf_writes",
        "mbuf_reads",
        "compounds",
        "compound_sets",
    ):
        assert peak(log, field) > 0, (release, field)
    print(
        release, "PASS amd64 native, six dialects, mmap, delayed writes, lease, shared"
    )


# The low-credit server and the TCP fault relay run in separate boots.
# A new file verifies successful remount after the interrupted operation.
# This does not establish how many bytes reached the original file.
def check_aux(release):
    low = console("low", release)
    assert low.count("PASS operations") == 6
    assert peak(low, "compound_fallbacks") > 0
    assert peak(low, "compound_sets") > 0
    assert low.count("PASS edges") == 5 and peak(low, "peak") <= 8
    assert low.count("PASS refresh writev growth truncate EOF growth") == 5
    assert peak(low, "throttled") > 0 and peak(low, "read_eof") > 0
    fault = console("fault", release)
    drops = (base / f"drop{release}.log").read_text()
    assert len(re.findall(r"^DROP [01] \d+", drops, re.M)) == 2
    assert fault.count("IO_FAILED") == fault.count("PASS 34567") == 2
    print(
        release,
        "PASS three credits, depth=1 fallback, vectored write, remote size, forced disconnect/remount",
    )


def check_arch(release, prefix):
    text = console(prefix, release)
    arch = {"armtest": "arm64", "i386test": "i386", "armv7": "arm"}[prefix]
    assert "GENERIC " + arch + "\n" in text
    parts = text.split("SMALL-")[1:]
    assert tuple(part.splitlines()[0] for part in parts) == dialects
    # The module stays loaded across mounts. Require each modern dialect
    # to add work rather than passing on a previous mount's counters.
    previous = previous_sets = 0
    for i, part in enumerate(parts):
        total = peak(part, "compounds")
        sets = peak(part, "compound_sets")
        assert (
            total == sets == 0 if i == 0 else total > previous and sets > previous_sets
        )
        previous, previous_sets = total, sets
        for marker in (
            "PASS operations",
            "PASS lock",
            "PASS edges",
            "PASS 34567",
            "PASS 64 KiB under lock",
        ):
            assert marker in part, (release, prefix, marker)
    assert "PASS shared 4x16" in parts[-1]
    assert peak(text, "handover") > 0 and peak(text, "reused_buffers") > 0
    assert all(peak(text, k) > 0 for k in ("mbuf_writes", "mbuf_reads"))
    if prefix == "armv7":
        assert "hw.machine_arch: armv7" in text and "ARM Cortex-A15" in text
    print(release, prefix, "PASS six dialects, shared, unload")


# Validate the full timing matrix first, then inspect BUILD33 path
# coverage within each load. One load spans both protocol versions.
def check_perf(release):
    read_runs(release)
    text = console("perf", release)
    for part in text.split("BUILD-33\n")[1:]:
        data = part.split("UNLOADED")[0]
        for field in (
            "compounds",
            "compound_sets",
            "mbuf_reads",
            "mbuf_writes",
            "mbuf_rx_kib",
            "mbuf_tx_kib",
            "handoffs",
            "adjusted",
            "reused_buffers",
            "live_reads",
            "live_writes",
            "handover",
            "targeted",
            "readers_peak",
        ):
            assert peak(data, field) > 1, (release, field)
        assert peak(data, "peak") <= 8
    print(release, "PASS three alternating runs per BUILD, both protocols and cycle")


if __name__ == "__main__":
    for version in versions:
        check_native(version)
        check_aux(version)
        check_arch(version, "armtest")
        check_arch(version, "armv7")
        if version == "14.5":
            check_arch(version, "i386test")
        if version != "15.1":
            check_perf(version)
