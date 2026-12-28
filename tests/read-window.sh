#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Run on an idle client with a single matching file on each mount.
# Arguments: mounted file, local reference, connections, KiB, depth.
# Use a read-only SMB 2.1+ share with leases and a file of at least 1 MiB.
set -eu
[ "$#" -eq 5 ] || exit 2
expected=$(( ($3 * $5 + 1) * $4 ))
# Hold the file description across dd's exit to observe the live window.
exec 3< "$1"
dd bs=64k count=1 of=/dev/null <&3
actual=$(sysctl -n vfs.smbxfs.ahead_reserved_kib)
exec 3<&-
echo "Reserved $actual KiB, expected $expected KiB"
[ "$actual" -eq "$expected" ]
cmp "$2" "$1"
