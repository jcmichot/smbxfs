# SPDX-License-Identifier: BSD-2-Clause
"""Compute per-dialect increments of cumulative counters, reset at kldunload.

Absent fields stay empty, not zero. Never subtract high-water marks.
"""

import csv
import re
import sys
from compare import ROOT, ORDERS, read_runs

FIELDS = (
    "wait_switches",
    "io_allocs",
    "tx_busy",
    "multi_requests",
    "throttled",
    "pending_count",
    "reordered",
    "handoffs",
    "rx_chains",
    "gcm_sessions",
    "live_opens",
    "handover",
    "live_reads",
    "live_writes",
    "live_fallbacks",
    "reused_buffers",
    "targeted",
    "mbuf_reads",
    "mbuf_writes",
    "mbuf_rx_kib",
    "mbuf_tx_kib",
    "compounds",
    "compound_sets",
    "compound_fallbacks",
    "cleanup_closes",
)


# Only the first dialect starts at zero. Subtract the preceding
# snapshot within a load, then reset that baseline after UNLOADED.
# The explicit field list excludes tunables and peak gauges.
def increments(release):
    read_runs(release)
    log = (ROOT / f"perf{release}.log").read_text(errors="replace")
    groups = re.findall(r"^BUILD-(32|33)[ \t]*$(.*?)^UNLOADED[ \t]*$", log, re.M | re.S)
    if tuple(w for w, _ in groups) != ORDERS[release]:
        raise ValueError(f"FreeBSD {release}: invalid campaign sequence")
    for run, (build, text) in enumerate(groups, 1):
        previous = None
        for part in re.split(r"^SPEED-", text, flags=re.M)[1:]:
            dialect = part.splitlines()[0].strip()
            counters = {}
            for field, value in re.findall(r"^vfs\.smbxfs\.(\w+): (\d+)$", part, re.M):
                if field in FIELDS:
                    if field in counters:
                        raise ValueError(f"{release}, run {run}: duplicate {field}")
                    counters[field] = int(value)
            # Fields can differ between builds. Within a single module load,
            # a missing counter would make the second increment ambiguous.
            if not counters or (
                previous is not None and counters.keys() != previous.keys()
            ):
                raise ValueError(f"{release}, run {run}: incomplete sysctl snapshot")
            delta = {
                k: v - (previous[k] if previous else 0) for k, v in counters.items()
            }
            if min(delta.values()) < 0:
                raise ValueError(f"{release}, run {run}: counter reset during run")
            yield [release, run, build, dialect, *(delta.get(k, "") for k in FIELDS)]
            previous = counters


if __name__ == "__main__":
    rows = [r for version in ORDERS for r in increments(version)]
    out = csv.writer(sys.stdout)
    out.writerow(["FreeBSD", "round", "BUILD", "SMB", *FIELDS])
    out.writerows(rows)
