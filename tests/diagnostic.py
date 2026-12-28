# SPDX-License-Identifier: BSD-2-Clause
"""Initial block size experiment with BUILD32 only, separate from comparison."""

from pathlib import Path
import csv
import re
from statistics import median
import sys

log = (Path(__file__).resolve().parents[1] / "results" / "diag15.2.log").read_text(
    errors="replace"
)
if "15.2-RELEASE" not in log or "UNLOADED" not in log or "panic:" in log:
    raise ValueError("incomplete diagnostic")
# The guest prints one sysctl change immediately before each four-worker
# measurement. Associate each sample with that block limit, not file size.
series = re.findall(r"block_kib: \d+ -> (\d+)\nMANY 4 1048576 (\d+) (\d+)", log)
out = csv.writer(sys.stdout)
out.writerow(
    [
        "FreeBSD",
        "BUILD",
        "SMB",
        "processes",
        "block_kib",
        "op",
        "MB_s",
        "run1_us",
        "run2_us",
        "run3_us",
        "run4_us",
    ]
)
# Each phase transfers four 1 MiB files. Dividing aggregate bytes
# by elapsed microseconds gives decimal MB/s for that phase.
for size in (128, 256, 512, 1024):
    for i, op in enumerate(("write_fsync", "read"), 1):
        times = [int(d[i]) for d in series if int(d[0]) == size]
        if len(times) != 4 or min(times) <= 0:
            raise ValueError("incomplete series")
        out.writerow(
            ["15.2", "32", "2.1", 4, size, op, f"{4194304/median(times):.6f}", *times]
        )
