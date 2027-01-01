#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Run from the source root. No sysctl access or credentials required.
set -eu
helper=./tools/mount_smbxfs
expected="mount_smbxfs $(cat VERSION)"
for option in -V --version; do
	output=$("$helper" "$option")
	test "$output" = "$expected"
done
help=$("$helper" -h)
test "$help" = "$("$helper" --help)"
status=0
usage=$("$helper" 2>&1) || status=$?
test "$status" -eq 1
test "$usage" = "$help"
printf '%s\n' "$help" | grep -Fq "connections=4,vers=3.1.1,sign 192.168.1.254 'Disque dur 1' freebox /freebox"
printf '%s\n' "$help" | grep -Fq '[192.168.1.254:FREEBOX] matches the login freebox'
printf '%s\n' "$help" | grep -Fq 'Passwords are case-sensitive.'
printf 'PASS %s, help and usage examples\n' "$expected"

# Local commands and invalid combinations must not trigger authentication.
util=./tools/smbxutil
test "$("$util" -V)" = "smbxutil $(cat VERSION)"
"$util" status | grep -q '^MOUNTPOINT'
for args in 'view -R host' 'info -v 1.0 -R host' 'view -v 2.1 -R host' 'view -A host' 'info -m host' 'view -mq host' 'view -p 0 host'; do
    status=0
    "$util" $args >/dev/null 2>&1 || status=$?
    test "$status" -eq 2
done
echo "PASS smbxutil local commands and argument checks"
for opt in MaxReadSize=4095 MaxWriteSize=4294967296 MaxTransactSize=64k MaxReadSize=65536,MaxReadSize=65536; do
    if output=$("$helper" -o "$opt" host share user /mnt 2>&1); then
        exit 1
    fi
    echo "$output" | grep -q 'expected one size'
done

# Invalid local permissions must fail before contacting a server.
for mode in 0788 1000 07777 -1 +1 7x; do
    output=$("$helper" -f "$mode" 2>&1) && exit 1
    printf '%s\n' "$output" | grep -Eq 'octal mode|special mode bits'
done
