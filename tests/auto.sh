#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Run as root on an isolated guest with a fresh module and no active mounts.
# Arguments: server share user empty-directory password-file
# Set MODERN, LIMITED and LEGACY to ports serving all versions, SMB <= 2.1
# and NT1 alone. Supply a private file with one line of test credentials.
set -eu
[ "$#" -eq 5 ] || exit 2
host=$1 share=$2 user=$3 dir=$4 secret=$5
: "${MODERN:?}" "${LIMITED:?}" "${LEGACY:?}"
helper=${HELPER:-mount_smbxfs}
policy=vfs.smbxfs.allowed_dialects
original=$(sysctl -n "$policy")
[ "$original" = 1.0,2.0.2,2.1,3.0,3.0.2,3.1.1 ]
[ "$(sysctl -n vfs.smbxfs.log_mounts)" = 1 ]
[ "$(sysctl -n vfs.smbxfs.debug)" = 0 ]
mounted=no
cleanup()
{
    if [ "$mounted" = yes ]; then umount "$dir"; fi
    sysctl "$policy=$original" >/dev/null
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# Count new mount records so a stale match cannot validate the next test.
check_mount()
{
    port=$1 expected=$2
    shift 2
    before=$(dmesg -a | grep -Fc "smbxfs: mounted dialect=SMB$expected " || :)
    if "$helper" -i -p "$port" "$@" "$host" "$share" "$user" "$dir" <"$secret"; then
        mounted=yes
        [ "$expected" != denied ]
        after=$(dmesg -a | grep -Fc "smbxfs: mounted dialect=SMB$expected " || :)
        [ "$after" -gt "$before" ]
        umount "$dir"
        mounted=no
    else
        [ "$expected" = denied ]
    fi
    echo "PASS port=$port expected=$expected"
}
check_mount "$MODERN" 3.1.1
check_mount "$LIMITED" 2.1 -v auto
check_mount "$LEGACY" 1.0
check_mount "$MODERN" 2.1 -v 2.1
check_mount "$LIMITED" denied -v 3.1.1
sysctl "$policy=3.0.2,2.1,2.0.2"
check_mount "$MODERN" 3.0.2
check_mount "$LIMITED" 2.1
check_mount "$LEGACY" denied
check_mount "$MODERN" denied -v 1.0
