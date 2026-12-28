# SPDX-License-Identifier: BSD-2-Clause
"""Report Samba open/close counts only if both filtered logs are consistent.

Each workload has a distinct family of filenames. Match closes to opens
per filename, even when parallel processes interleave their operations.
Never infer a count from timings or from a particular kernel implementation.
"""

from collections import Counter
import csv
from itertools import groupby
import re
import sys
from compare import ROOT, ORDERS, DIALECTS, read_runs

EVENT = re.compile(r"lab (opened|closed) file (speed|many-\d+|cycle) .*")


# Input is the filtered Samba log for one test pair. Reject unknown
# lines so missing boundaries cannot silently shift the workload labels.
def events(log):
    for line_no, line in enumerate(log.splitlines(), 1):
        match = EVENT.fullmatch(line)
        if not match:
            raise ValueError(f"invalid event on line {line_no}")
        verb, name = match.groups()
        if verb == "closed" and not line.endswith("NT_STATUS_OK"):
            raise ValueError(f"close error on line {line_no}")
        suite = (
            "parallel"
            if name.startswith("many-")
            else "size" if name == "speed" else "cycle"
        )
        yield suite, verb, name


def series(release):
    log = (ROOT / f"samba{release}.log").read_text(errors="replace")
    # Keep adjacent groups in arrival order. The guest runs rate, many
    # and cycle consecutively for each protocol. Sorting by filename would
    # destroy the boundaries between runs.
    batches = groupby(events(log), key=lambda x: x[0])
    for run, build in enumerate(ORDERS[release], 1):
        for dialect in DIALECTS:
            for case in ("size", "parallel", "cycle"):
                key, records = next(batches, (None, None))
                if key != case:
                    raise ValueError(
                        f"run {run} SMB {dialect}: expected {case}, found {key}"
                    )
                opened = Counter()
                closed = Counter()
                for _, verb, name in records:
                    if verb == "opened":
                        opened[name] += 1
                    else:
                        closed[name] += 1
                        if closed[name] > opened[name]:
                            raise ValueError(f"run {run}: premature close for {name}")
                if not opened or opened != closed:
                    raise ValueError(
                        f"run {run}: unmatched opens and closes for {case}"
                    )
                if case == "parallel" and set(opened) != {
                    f"many-{i}" for i in range(32)
                }:
                    raise ValueError(f"run {run}: incomplete worker list")
                yield [
                    release,
                    run,
                    build,
                    dialect,
                    case,
                    sum(opened.values()),
                    sum(closed.values()),
                ]
    if next(batches, None) is not None:
        raise ValueError("extra Samba records")


if __name__ == "__main__":
    # Collect both systems before publishing any observations. An empty
    # CSV with just the header tells both report generators to omit the table.
    rows = []
    for version in ORDERS:
        read_runs(version)
        try:
            rows.extend(series(version))
        except (FileNotFoundError, ValueError) as error:
            print(
                f"No Samba counts published. FreeBSD {version}, {error}",
                file=sys.stderr,
            )
            rows = []
            break
    out = csv.writer(sys.stdout)
    out.writerow(["FreeBSD", "round", "BUILD", "SMB", "test", "opens", "closes"])
    out.writerows(rows)
