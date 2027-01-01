# Testing SMBxFS

Start with `make check` in the source root on FreeBSD. It needs a C compiler
and runs offline as an ordinary user. The next level exercises one
`smbxfs.ko` across six dialects in a disposable guest. The throughput
comparison is optional and compares two independently built source trees.

The source distribution contains test sources, guest startup templates and
log readers. Build the binaries and collect fresh logs for the scenarios you
choose. Commands below run from the source root unless stated otherwise.

## Local checks and builds

```sh
make check
```

| Program | What a passing run establishes |
| --- | --- |
| `portable` | All 63 nonempty dialect sets round-trip. Active mounts constrain policy changes. Selected wire fields and sizes match the expected encoding. |
| `credit` | Reservations respect the credit window, pending replies and final completions match, and each completed request returns its grant once. |
| `compound` | The parser handles unaligned input, rejects invalid command boundaries and reserves a sequence of message IDs atomically. |
| `ntlm_time`, `diagnostic` | Validate timestamps, stage transitions and status reporting. |
| `nsmbrc`, `login_case` | Exercise credential matching, duplicate sections and case fallback. |
| `shares`, `table` | Exercise SRVSVC, RAP, malformed records and display widths. |

To compare two source trees on Linux, run the following from the candidate
tree with a C compiler and Python 3. Use trusted trees because the test loads
the resulting libraries. The generator uses a fixed random seed and checks
path encodings against Python's UTF-16LE encoder as well as the reference.

```sh
python3 tests/differential.py /path/to/reference .
```

These user-space checks cover shared code. Loading the module and exercising
the VFS require a FreeBSD guest. Use a clean tree and matching kernel sources
for each release and architecture.

```sh
make SRCTOP=/usr/src
make tests
```

The first command builds `kmod/smbxfs.ko`, `tools/mount_smbxfs` and `tools/smbxutil`.
`make tests` runs the local checks and compiles the integration programs
under `tests/`. It leaves all mount and file operations to the operator.
Keep each module with the helper from the same source revision and target.

## Disposable lab

**Never run an `rc*.example` script on a working system.** Each runs as
root, changes kernel settings or mounts, writes to the share and powers
off the guest. Some cases intentionally enable SMB1. Isolate both VMs from
production networks and use only throwaway credentials and data.

1. Give the Samba server an empty, writable `/share`, a local user and
   Samba account named `lab`, and the configuration in [smb.conf](../../tests/smb.conf).
   Grant that user access to the directory. Create `/share/test.txt`
   containing the line `hello smbxfs`. Use a fresh share for each boot.
   Some programs use exclusive creation and leave files behind.
2. Forward host loopback TCP port 1445 to port 445 in the server VM.
   The FreeBSD client uses QEMU user networking with a VirtIO interface
   named `vtnet0`. It reaches the host at `10.0.2.2` from `10.0.2.15/24`.
3. Prepare the guest with `/mnt`, the target test executables in `/` and
   the temporary password on one line in `/lab-password`. Restrict access
   to the file and any image containing it. The helper's `-i` option reads
   standard input. For a prebuilt client, copy the module to `/smbxfs.ko`
   and the executable helper to `/xmount`.
4. Either run a focused test interactively or install one startup template
   as `/etc/rc` in a disposable boot image. Include the FreeBSD utilities,
   libraries and build tools used by that template. Capture the full serial
   console from boot to shutdown. Destroy any image containing credentials
   after the run.

For a quick check, run the following as root in a fresh guest with the
prebuilt client. Configure `vtnet0` first if the guest has no address.
Stop at any error. Unmount before unloading the module.

```sh
kldload /smbxfs.ko
sysctl vfs.smbxfs.allowed_dialects
/xmount -i -v 3.1.1 -p 1445 10.0.2.2 share lab /mnt < /lab-password
/ops /mnt/operations
/roundtrip /mnt/roundtrip
/locks /mnt/lock
/edges /mnt/boundary
/shared /mnt/shared
umount /mnt
kldunload smbxfs
```

Expect `PASS operations`, `PASS 34567`, `PASS lock`, `PASS 64 KiB under lock`,
`PASS edges` and `PASS shared 4x16`. Check the status of both teardown
commands. The automated templates print `UNLOADED` on successful unload.
That marker alone does not establish that every operation passed.

## Functional scenarios

Run `mkdir -p results` on the host. In the table, replace `V` with a release
number such as `15.2`. Unless specified otherwise, the functional matrix
uses FreeBSD 14.5, 15.1 and 15.2 RELEASE with GENERIC kernels.

| Guest startup | Host log under `results/` | Required setup and scope |
| --- | --- | --- |
| [rcN.example](../../tests/rcN.example) | `vmV.log` | amd64. Include this tree at `/src`, matching sources at `/usr/src`, a compiler, make and `b64encode`. The guest builds under `/tmp` and exports the module and helper as Base64 blocks on the console. |
| [rcArch.example](../../tests/rcArch.example) | `armtestV.log`, `i386test14.5.log` | Use a prebuilt pair for AArch64 or for i386 on 14.5. Run all six dialects and a four-process shared-file test on SMB 3.1.1. |
| [rcArmv7.example](../../tests/rcArmv7.example) | `armv7V.log` | Follow the [ARMv7 VM guide](ARMv7.md). The launcher supplies the port, builds the test programs and validates the log. |
| [rcLow.example](../../tests/rcLow.example) | `lowV.log` | amd64. Start Samba with [smb-low.conf](../../tests/smb-low.conf) for a three-credit limit. Exercise all five SMB2/3 dialects and repeat SMB 2.1 with request depth one. |
| [rcFault.example](../../tests/rcFault.example) | `faultV.log`, `dropV.log` | amd64. Start the loopback relay below and capture its output separately. The guest checks a fresh mount after a disconnect in SMB 2.1 and 3.1.1. |

The full dialect list is `1.0,2.0.2,2.1,3.0,3.0.2,3.1.1`. The native
script deliberately submits a duplicate dialect, attempts to disable a
mounted dialect and requests invalid `depth=0` and `block_kib=65` settings.
Expect rejection. It also checks deferred writes with `-W`, a read-only
mapping with `-M`, and lease breaks with `-H` and a second mount.

The path test checks `ENOTEMPTY`, then renames and removes entries on the
same connection. The lock test covers the first 16 bytes while transferring
64 KiB. The shared-file test assigns disjoint regions to four workers.
`edges` tests seven lengths from 65,537 through 2,097,171 bytes at offset
37. `refresh` keeps a descriptor open while a second session changes file
size, including a truncation and subsequent growth. The credit budget and
the number of outstanding requests are separate limits.

### Directory pages and read-ahead invalidation

Use new paths on a scratch share. Mount it read-write at `/mnt` and
read-only at `/mnt2` with two or four connections. For read-ahead coverage
use a server that grants read leases and check that `ahead_grants` increases.

```sh
tests/directory_io /mnt/pages
sysctl vfs.smbxfs.ahead_grants
tests/ahead /mnt2/window /mnt/window
sysctl vfs.smbxfs.ahead_grants vfs.smbxfs.ahead_drops
sysctl vfs.smbxfs.ahead_active vfs.smbxfs.ahead_reserved_kib
```

The first probe creates 160 long UTF-8 names and checks for missing or
duplicate entries. It also checks a multi-vector write across two 64 KiB
boundaries. The second probe reads sequentially, seeks and closes early.
A writer on the second session then changes a prefetched range and
truncates the file. The reader must observe both changes. On an otherwise
idle guest both the active-window count and reserved KiB should return to
zero after the descriptors close.

### Interrupted transfers

Start the relay on the host immediately before booting the fault guest.
Substitute the release under test. The relay exits after two connections.

```sh
mkdir -p results
python3 -B tests/drop.py 1545 1445 > results/drop15.2.log
```

The relay drops the connection once it receives at least 128 KiB from the
client, including session setup. The chunk crossing that threshold is
withheld. `IO_FAILED` indicates an unsuccessful process exit and cannot
distinguish an I/O error from a signal. A new file on a fresh direct mount
checks recovery. The original file's state and transparent replay remain
unverified.

For a separate credit trace, `ledger.py` accepts one connection on
`127.0.0.1:7446` and forwards to `127.0.0.1:7445`. It prints CSV rows for
clear SMB2 records containing one command each. Encrypted transforms and
compound chains fall outside its accounting model.

## Cross-build and architecture checks

On a Linux host with Bash, Clang and LLD 19, awk, coreutils and `file`,
supply a matching FreeBSD kernel source directory and an extracted target
world containing headers, startup objects and libraries. Use absolute paths
without spaces or shell metacharacters. For example, adapt the input
directories in this ARMv7 build.

```sh
bash tests/cross.sh 15.2 armv7 /srv/freebsd/15.2/src/sys \
    /srv/freebsd/15.2/armv7 "$PWD/bin/15.2-armv7"
```

The script generates the vnode headers in a temporary directory, builds
one module and separately links both user-space tools. It accepts
`aarch64`, `armv7`, `riscv64`, `powerpc64` and `powerpc64le` for all three
releases. It also accepts `i386`, `powerpc` and `powerpcspe` for 14.5.
Build amd64 natively and copy its two outputs to `bin/V-amd64/`.

Only run the following audit when all 21 release/architecture pairs exist
in `bin/V-ARCH/` and their applicable console logs are in `results/`.

```sh
python3 -B tests/check_elf.py > results/architectures.csv
```

It verifies ELF class, byte order, machine and object type for both files.
The guest column uses console markers on amd64, AArch64, ARMv7 and 14.5
i386. Other targets remain `untested` at runtime even when their ELF headers
match. More detailed guest checks are available below.

## Optional throughput comparison

Restrict performance runs to **FreeBSD 14.5 and 15.2 GENERIC amd64**.
The comparison scripts label the reference BUILD32 and the candidate BUILD33.
These are fixed input labels for the scripts. Build both for each kernel. Place `smbxfs.ko` and `mount_smbxfs` from each build in `/w32` and
`/w33` respectively. Without BUILD32, the individual `rate`, `many` and
`cycle` programs can still run on a mounted share.

```sh
/rate /mnt/speed
/many /mnt
/cycle /mnt/cycle
```

The paired comparison uses [rcPerf.example](../../tests/rcPerf.example) and saves one
complete guest console per OS as `results/perf14.5.log` or
`results/perf15.2.log`. Use one client/server pair at a time. The reporting
templates assume QEMU TCG, one virtual CPU and 768 MiB per guest, VirtIO
user networking, a dedicated Debian Samba 4.22.11 server with a memory-backed
share and default client settings. Check the report text if the setup
differs. VM results depend on host load, emulation and caching.

Keep the client running through all six module loads. Each load emits a
`BUILD-` marker, then `SPEED-2.1` for signed traffic and `SPEED-3.1.1` for
encrypted traffic. A successful unload ends the round with `UNLOADED`.
The orders are `32 33 33 32 32 33` on 14.5 and `33 32 32 33 33 32` on
15.2. Each dialect section should contain the following, in order.

| Program | Records | Timed work |
| --- | --- | --- |
| `rate` | One `WARM`, four `RATE` | Skip the 64 KiB warm-up in the medians. Measure 64 KiB, 1 MiB, 10 MiB and 100 MiB files with calls up to 1 MiB. Write with `fsync`, then read after reopening. |
| `many` | Five `MANY` | One 1 MiB file per worker for 1, 4, 8, 16 and 32 processes on one mount. Barriers separate write with `fsync` and read on the same descriptor. |
| `cycle` | One `CYCLE` | Sum ten 64 KiB cycles. Each includes exclusive creation, write, `fsync`, close, reopen, read, close and unlink. |

All times are guest monotonic microseconds. `RATE` lists bytes, write time
and read time. `MANY` prepends the worker count. Both exclude local open
and close calls. Early workers can verify and remove files while others
finish reading. `CYCLE` lists bytes per file, iterations and total duration,
with byte checks outside the timer. Divide the median total by the iteration
count and by 1,000 for milliseconds per file.

### Recreate tables and reports

Run Python 3.9 or later with assertions enabled. Use a fresh `results/`
for each experiment to avoid importing stale optional CSV files. Once both
performance logs are complete, run the main comparison.

```sh
python3 -B tests/compare.py > results/SMBXFS-BUILD32-BUILD33.csv
python3 -B tests/counters.py > results/counters.csv
```

The main CSV contains 72 throughput cases and four cycle cases with all six
raw durations per case. Each build contributes three samples. Aggregate
bytes divided by median microseconds gives decimal MB/s. The CSV also
includes MiB/s and the ratio of BUILD32 time to BUILD33 time. Inspect the raw
spread before interpreting small differences. The counters script subtracts
the first snapshot from the second within each module load. Missing fields
stay blank. Transfer counters describe selected kernel paths and exclude
some allocations and copies inside TCP and OpenCrypto.

The following inputs are optional. Run only the matching command when the
corresponding logs exist.

- `server_counts.py` uses chronological `samba14.5.log` and `samba15.2.log`
  in `results/`. Enable Samba file event logging and filter to lines beginning
  with `lab opened file` or `lab closed file` for `speed`, `many-N` and
  `cycle`. Strip logging prefixes and retain close statuses. Missing events,
  mismatched opens and closes or unsuccessful closes suppress the table.
  The counts measure file events. A single event can span several packets.
- [rcFour.example](../../tests/rcFour.example) also needs BUILD31 in `/w31`. Capture
  `four14.5.log` and `four15.2.log`. Each of the six possible build orders
  runs twice per mount with four 1 MiB files on signed SMB 2.1. The twelve
  observations per build can be correlated. `wins_vs_32` counts strictly
  faster passes at the same group and repetition index.
- [rcDiag.example](../../tests/rcDiag.example) needs only BUILD32 on 15.2. Capture
  `diag15.2.log`. It tests each `block_kib` value of 128, 256, 512 and
  1024 four times. Its CSV stays separate from the comparison.

```sh
python3 -B tests/server_counts.py > results/server_counts.csv
python3 -B tests/four.py > results/four.csv
python3 -B tests/diagnostic.py > results/diagnostic.csv
```

Generate the French HTML and Markdown reports from the main CSV and any
optional tables. The HTML file is `results/SMBXFS-BUILD32-BUILD33.html`.

```sh
python3 -B tests/report.py
python3 -B tests/summary.py > results/SYNTHESE.md
```

## Full matrix validation

Run this final command only after collecting the native, low-credit, fault,
relay and architecture logs for every listed guest plus the two main
performance logs. It checks release banners, expected markers, selected
kernel counters and unloads. The optional experiments are independent.

```sh
python3 -B tests/check_logs.py
```

## Durable and persistent handle checks

Run `sh tests/persistent.sh` from the source root to compile the kernel
lock routine against a simulated CREATE responder. This test needs a C
compiler and arc4random_buf. It makes no network connections. It is
separate from make check.

Build the guest probes with `make tests`. Use only a disposable VM
and a fresh Samba share. The recovery probe takes a fresh file path, a
trigger port and the expected mode (cut, restart or legacy). Legacy
indicates a TCP cut on SMB1, where a stale lock is expected.
The projection probe drops privileges and tests reading, creating,
renaming, truncating and removing entries. Run the owner case first.


## Concurrent writes during reconnection

Start `python3 tests/mux_relay.py 1445` on the QEMU host with the private
Samba fixture listening on loopback port 1445. The relay uses 1446 for SMB
traffic and 1447 for the test signal. In the disposable guest, mount the
test share through `10.0.2.2` port 1446 with a single connection and
recovery enabled. Run `tests/muxfault /mnt/drop 1447` with a fresh prefix.
Stop the relay after unmounting.

Four workers open distinct files on one mount, signal
readiness, then issue simultaneous writes. The relay triggers during
payload transfer. Each worker checks that the session counter increased
exactly once and that the old descriptor returns ESTALE on read and write.
Run tests/four again on the same mount to validate fresh I/O.

Use tests/rate for one file at each size, tests/four for repeated
four-process transfers and tests/many for the load sweep. The whole-file
test reopens before reading. The multi-process tests use one descriptor
per file across both barriers. All reported write intervals include fsync.

## Multiple lock owners

Build with `make tests`. Use two independent writable mounts of the same
disposable Samba share. Do not select delayed writes. The last pathname
must refer to the first file through the second mount.

~~~sh
tests/multilock /mnt/a /mnt/b /mnt2/a
sysctl vfs.smbxfs.locks_active vfs.smbxfs.locks_peak
~~~

The test changes file contents. It checks disjoint ranges, a partial
unlock, server conflicts, GETLK, blocking acquisition, simultaneous
readers, conversion, exit, duplicated descriptors and flock. A successful
isolated run leaves locks_active at zero. The optional fourth argument
`limit` runs the admission test instead and requires max_locks set to 1
by the isolated guest harness. Restore the original limit afterwards.

The VM-only `tests/lockcut` takes two new paths and the decimal control
port of a TCP interruption relay at the QEMU host address. Mount through
that relay with -D and recovery enabled. Require two resumed handles,
the original markers on both descriptors and two successful unlocks.

## End-relative locks and applications

Use an isolated, writable test share. Mount it twice on the same client
at /mnt and /mnt2. Both mount points must expose the same files through
independent SMB sessions. Disable delayed writes and use fresh filenames.
These tests create and change files.

~~~sh
make tests
tests/endlock /mnt/eof.bin /mnt2/eof.bin
tests/lockrate /mnt/rate.bin SET
tests/lockrate /mnt/rate.bin END
~~~

The EOF test checks a remote size update, negative offsets and lengths,
beyond-EOF locks, invalid positions, overflow, a conflict on another mount
and a blocking waiter while the file grows. The rate probe creates an
eight-byte file if absent. For a fair comparison, start with a new file.
Each invocation warms up once and times 32 lock/unlock pairs. Use SET
and END on the same file with no other users.

### SQLite rollback journal

Install SQLite development headers and the library separately. The optional
target uses /usr/local by default. Override SQLITE_PREFIX if needed.

~~~sh
make tests/sqltest
tests/sqltest /mnt/new-test.db /mnt2/new-test.db
~~~

Run the executable with a path, as shown, so the contender can exec it.
The test requires a new database. It checks eight transactions with DELETE
journaling and synchronous=FULL. While one transaction has an uncommitted
insert, another process on the other mount must see only committed rows
and receive SQLITE_BUSY for BEGIN IMMEDIATE. The first process rolls back,
reopens the database through the other mount, commits a new row and checks
the sum and PRAGMA integrity_check on the original mount.

The harness exercises the SQLite library through its normal Unix VFS.
It does not test WAL, simultaneous hosts, crashes or storage durability
after loss of power. The test target links SQLite only into the probe.

### FreeBSD lockf

In one terminal, run the holder. In another, run the second command
during the hold, then repeat it after the holder exits.

~~~sh
lockf -k -t 0 /mnt/test.lock /bin/sleep 15
lockf -k -t 0 /mnt2/test.lock /bin/echo acquired
~~~

The second command should fail with exit status 75 during the hold and
succeed afterwards. Keep the lock file in place for both attempts.

## Offline CPU benchmarks

Build the same probe against each tree. Keep the locale, compiler and output
destination identical. Compare the output before timing it. Each group
contains 1,000 rows, including wide and combining characters. The probe
prints CPU milliseconds on standard error. Network requests are excluded.

```sh
make tests/format_bench tests/encode_bench
tests/format_bench 5 > /tmp/shares.out
tests/format_bench 100 > /dev/null
tests/encode_bench
```

The second probe times two million UTF-8 to UTF-16LE conversions over four
fixed paths. It prints CPU milliseconds followed by the total encoded byte
count. For comparisons with an earlier tree, compile these same test files
with that tree's include directories and `wire.c`. Run each build several
times, alternate the order and compare medians.

## Share discovery

Run `make check` for the offline credential and NDR fixtures. In an isolated
FreeBSD guest, install the matching module and tools, then load the module.
Use a private root .nsmbrc with test accounts only. Provide two readable
disks, one containing a space and apostrophe in its name, and a visible
disk denied to the account.

```sh
smbxutil info -A
smbxutil view -A -H
smbxutil view -A -m -o sign
smbxutil view -A -m -o seal
smbxutil view -lq -N -U lab server
smbxutil status
```

Check that the denied disk and IPC$ never appear in the generated lines.
Review the quoting with `sh -n` before using any example. Mount a known
readable share read-only at a test directory, verify its mode and path in
`status`, then unmount and verify the row disappears. Test each configured
dialect separately on servers that provide SRVSVC. Never enable obsolete
protocols on a production server to run this test.

### SMB1 RAP and multiple identities

Use two isolated servers with NT1 and signing enabled. Leave the SRVSVC
pipe available on alpha and disable the RPC service on beta while keeping
LANMAN transactions available. Configure two test users on each server.
Use four distinct sections in root's private .nsmbrc. Give lab access to
the share named after the server and reader access to ReadOnly. Deny
both accounts access to Prive. Add a share named Disque d'essai to
distinguish Unicode SRVSVC results from short RAP names.

Run each command with the lab TCP port if it differs from 445.

```sh
smbxutil info -A
smbxutil view -v 1.0 -A
smbxutil view -v 1.0 -R -A -H
smbxutil view -v 1.0 -R -A -m
smbxutil view -v 1.0 -R -A -U lab
```

Check for four info rows, four distinct mount examples, no
Prive command and two lab-only listings. Check the beta log for failed
pipe opens followed by successful LANMAN transactions. On alpha, only
the ordinary listing should include the long name. On a disposable
guest, make the second entry invalid and rerun info. Expect exit 1
with three successful rows. Do not copy credential files to test logs.

The offline shares test also exercises invalid offsets, incomplete
transactions, invalid comments, missing terminators and RAP status codes.

### Login case regression

The offline login_case test checks duplicate suppression, domains and
the status and stage conditions for retries. To model a case-sensitive
service in a disposable FreeBSD guest, build a separate test executable
from the repository root. Do not install it.

```sh
cc -o /tmp/case -DSMBXFS_VERSION='"fixture"' -Wl,--wrap=sysctlbyname \
  tools/smbxutil.c tools/auth.c tests/case_fixture.c kmod/wire.c kmod/policy.c \
  -lcrypto -lmd
```

Configure one LAB entry for a test server accepting lab. The wrapper only
intercepts LAB. The lowercase attempt uses the real module and server.
Run `/tmp/case info -d -A` for logon failure and
`TEST_GUEST=1 /tmp/case view -d -A` for guest rejection. Expect a retry
as lab. An explicit `-U LAB` must fail once without retrying.
