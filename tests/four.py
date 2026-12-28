# SPDX-License-Identifier: BSD-2-Clause
"""Cross-check all six orders with paired 1 MiB transfers on four files."""

from pathlib import Path
from statistics import median
from itertools import permutations
import csv
import re
import sys

root = Path(__file__).resolve().parents[1]
versions = ("31", "32", "33")
fields = (
    "FreeBSD",
    "SMB",
    "processes",
    "bytes_per_file",
    "op",
    "BUILD",
    "median_us",
    "MB_s",
    "delta_vs_32_pct",
    "wins_vs_32",
    "n",
)
writer = csv.writer(sys.stdout)
writer.writerow([*fields, *(f"run{i}_us" for i in range(1, 13))])


# The guest script defines the exact order for each OS. Validate both
# that sequence and coverage of all six permutations of the three builds.
def runs(os):
    text = (root / "results" / f"four{os}.log").read_text(errors="replace")
    if f"{os}-RELEASE" not in text or "GENERIC amd64" not in text:
        raise ValueError(f"Unexpected kernel for {os}")
    if re.search(
        r"panic:|^(?:four|mount_smbxfs|kldload|kldunload|umount):", text, re.M
    ):
        raise ValueError(f"Guest error for {os}")
    pieces = re.split(r"^BUILD-(\d+)$", text, flags=re.M)
    order = pieces[1::2]
    script = (root / "tests" / "rcFour.example").read_text()
    expected = re.search(re.escape(os) + r'-\*\) order="(.*?)"', script)[1].split()
    if order != expected or {tuple(order[i : i + 3]) for i in range(0, 18, 3)} != set(
        permutations(versions)
    ):
        raise ValueError(f"Invalid mount order for {os}")
    # Each mount contributes two consecutive observations. Preserve that
    # order because the per-build comparison pairs observations by rank.
    samples = {v: [] for v in versions}
    for v, block in zip(order, pieces[2::2]):
        rows = re.findall(r"^MANY 4 1048576 (\d+) (\d+)$", block, re.M)
        if len(rows) != 2 or block.count("UNLOADED") != 1:
            raise ValueError(f"Incomplete mount for {v}/{os}")
        if v == "33":
            for field in ("mbuf_reads", "mbuf_writes", "compounds"):
                if not re.search(rf"^vfs\.smbxfs\.{field}: [1-9]\d*$", block, re.M):
                    raise ValueError(f"Missing {field} for {v}/{os}")
        samples[v].extend((int(a), int(b)) for a, b in rows)
    return samples


for os in ("14.5", "15.2"):
    raw = runs(os)
    for k, op in enumerate(("write_fsync", "read")):
        times = {v: [x[k] for x in raw[v]] for v in versions}
        for v in versions:
            series = times[v]
            if min(series) <= 0 or len(series) != 12:
                raise ValueError(f"Invalid duration for {v}/{os}")
            # For this even sample count, invert the median time rather than
            # averaging the two central rates. Ties are not counted as wins.
            t = median(series)
            wins = sum(a < b for a, b in zip(series, times["32"]))
            gain = 100 * (median(times["32"]) / t - 1)
            writer.writerow(
                [
                    os,
                    "2.1",
                    4,
                    1048576,
                    op,
                    v,
                    t,
                    f"{4194304/t:.6f}",
                    f"{gain:.4f}",
                    wins,
                    len(series),
                    *series,
                ]
            )
