# SPDX-License-Identifier: BSD-2-Clause
"""Validate the paired runs before writing medians and raw times to stdout."""

import csv
import re
import sys
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[1] / "results"
# Match rcPerf.example exactly. Invert the initial order across releases
# and retain the original sample order within each build.
ORDERS = {
    "14.5": ("32", "33", "33", "32", "32", "33"),
    "15.2": ("33", "32", "32", "33", "33", "32"),
}
MIB = 1024 * 1024
SIZES = (65536, MIB, 10 * MIB, 100 * MIB)
COUNTS = (1, 4, 8, 16, 32)
DIALECTS = ("2.1", "3.1.1")
COLUMNS = [
    "test",
    "FreeBSD",
    "SMB",
    "processes",
    "bytes_per_file",
    "op",
    "BUILD32_us",
    "BUILD33_us",
    "BUILD32_MB_s",
    "BUILD33_MB_s",
    "BUILD32_MiB_s",
    "BUILD33_MiB_s",
    "speedup",
    "iterations",
    "BUILD32_cycle_ms",
    "BUILD33_cycle_ms",
] + [f"BUILD{w}_run{n}_us" for w in ("32", "33") for n in (1, 2, 3)]


def read_section(text, location):
    """Return one pair of transfer times per case, and the complete cycle."""
    metrics = {}
    seen = {"WARM": [], "RATE": [], "MANY": [], "CYCLE": []}
    for line in text.splitlines():
        words = line.split()
        if not words or words[0] not in seen:
            continue
        kind = words[0]
        if len(words) != (5 if kind == "MANY" else 4):
            raise ValueError(f"{location}: malformed measurement {line}")
        values = [int(x) for x in words[1:]]
        if min(values) <= 0:
            raise ValueError(f"{location}: nonpositive value {line}")
        size, a, b = values[-3:]
        seen[kind].append(values[0])
        if kind == "WARM":
            continue
        if kind == "CYCLE":
            # This time covers the whole batch. The second number is the batch size.
            metrics["cycle", 1, size, "roundtrip", a] = b
            continue
        # The single-worker parallel test keeps its descriptor open, whereas
        # the size test reopens it. Keep both cases even at the same byte count.
        suite = "parallel" if kind == "MANY" else "size"
        n = values[0] if kind == "MANY" else 1
        if suite == "parallel" and size != MIB:
            raise ValueError(f"{location}: unexpected per-worker size {size}")
        metrics[suite, n, size, "write_fsync", 1] = a
        metrics[suite, n, size, "read", 1] = b

    expected = {
        "WARM": [65536],
        "RATE": list(SIZES),
        "MANY": list(COUNTS),
        "CYCLE": [65536],
    }
    if seen != expected:
        raise ValueError(f"{location}: missing, reordered or duplicate results {seen}")
    return metrics


# The capture groups of re.split alternate marker values and bodies.
# Check the run identity from the console banner before grouping
# times by build, then dialect, then the five-part measurement key.
def read_runs(version):
    log = (ROOT / f"perf{version}.log").read_text(errors="replace")
    if f"{version}-RELEASE" not in log or "GENERIC amd64" not in log:
        raise ValueError(f"FreeBSD {version}: unexpected guest")
    if re.search(
        r"panic:|^(?:rate|many|cycle|xmount|mount_smbxfs|kldload|kldunload):", log, re.M
    ):
        raise ValueError(f"FreeBSD {version}: benchmark or kernel error")
    sections = re.split(r"^BUILD-(\d+)[ \t]*$", log, flags=re.M)
    if tuple(sections[1::2]) != ORDERS[version]:
        raise ValueError(f"FreeBSD {version}: wrong run order {sections[1::2]}")

    runs = {"32": [], "33": []}
    for number, (build, text) in enumerate(zip(sections[1::2], sections[2::2]), 1):
        label = f"FreeBSD {version}, BUILD{build}, run {number}"
        parts = re.split(r"^UNLOADED[ \t]*$", text, flags=re.M)
        if len(parts) != 2 or re.search(
            r"^(SPEED-|RATE |MANY |CYCLE )", parts[-1], re.M
        ):
            raise ValueError(f"{label}: incomplete unload or misplaced data")
        blocks = re.split(r"^SPEED-([0-9.]+)[ \t]*$", parts[0], flags=re.M)
        if tuple(blocks[1::2]) != DIALECTS:
            raise ValueError(f"{label}: missing or duplicate dialect")
        runs[build].append(
            {
                dialect: read_section(body, f"{label}, SMB {dialect}")
                for dialect, body in zip(blocks[1::2], blocks[2::2])
            }
        )
    return runs


# Match by workload, worker count, bytes per file, operation and cycle
# count. Missing rows must fail before emitting any part of the CSV.
def comparisons(version):
    runs = read_runs(version)
    for dialect in DIALECTS:
        cases = runs["32"][0][dialect]
        if any(
            group[dialect].keys() != cases.keys()
            for series in runs.values()
            for group in series
        ):
            raise ValueError(
                f"FreeBSD {version}: inconsistent measurements or cycle counts"
            )
        for key in cases:
            suite, n, size, op, iterations = key
            row = dict(
                test=suite,
                FreeBSD=version,
                SMB=dialect,
                processes=n,
                bytes_per_file=size,
                op=op,
                iterations=iterations,
            )
            for build, groups in runs.items():
                samples = [group[dialect][key] for group in groups]
                us = median(samples)
                for i, t in enumerate(samples, 1):
                    row[f"BUILD{build}_run{i}_us"] = t
                row[f"BUILD{build}_us"] = us
                if suite == "cycle":
                    row[f"BUILD{build}_cycle_ms"] = f"{us / iterations / 1000:.6f}"
                else:
                    # Quantities are constant, so the median of three rates
                    # equals the number of bytes divided by the median time.
                    row[f"BUILD{build}_MB_s"] = f"{size * n / us:.6f}"
                    row[f"BUILD{build}_MiB_s"] = f"{size * n * 1e6 / us / MIB:.6f}"
            # For fixed work, time before divided by time after is the throughput
            # ratio. Values above one mean the new build took less time.
            row["speedup"] = f"{row['BUILD32_us'] / row['BUILD33_us']:.8f}"
            yield row


if __name__ == "__main__":
    rows = [r for version in ORDERS for r in comparisons(version)]
    writer = csv.DictWriter(sys.stdout, fieldnames=COLUMNS)
    writer.writeheader()
    writer.writerows(rows)
