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
