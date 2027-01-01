# SMBxFS operator guide

SMBxFS mounts a remote share on FreeBSD. One kernel module, `smbxfs.ko`,
negotiates SMB1, SMB2 and SMB3 and authenticates with SPNEGO/NTLMv2.
Each mount has one remote identity. Local permissions default to those of the mount point.
All mounts use `nosuid` and `noexec`.

**Use an isolated lab, a trusted peer and disposable files.** The client
lacks Kerberos, DFS, multichannel, complete
ACLs and atomic append. SMB1 remains enabled by default. SMB1 and SMB2
expose file contents on the network.

## Identify the installed helper

Run `mount_smbxfs -V` and compare it with `./tools/mount_smbxfs -V`
from the build directory. Both should report the same version.
This identifies the helper only. Use `-h` for usage and examples.
The lowercase `-v` selects a dialect.

A missing `vfs.smbxfs.allowed_dialects` means the kernel interface is
unavailable. Check `kldstat -n smbxfs.ko`. If absent, load the matching
installed module with `kldload smbxfs` or the local build with
`kldload ./kmod/smbxfs.ko`. Unmount all SMBxFS shares before unloading
an old module. Verify with `sysctl vfs.smbxfs.allowed_dialects`.

## Build from source

Use the source tree matching the running kernel under /usr/src, FreeBSD
make, OpenSSL 3 and FreeBSD libmd. Build each target separately and keep
the helper and module at the same revision.

~~~sh
git clone --branch main https://github.com/jcmichot/smbxfs.git
cd smbxfs
make
make check
make tests
~~~

`make module` and `make helper` build individual components. Set
`SYSDIR=/path/to/src/sys` on the make command line for a custom kernel tree.
`make check` runs offline parser, credit and compound checks. `make tests`
also builds the integration tools without running them. `make clean`
removes build products.

Run `make install` as root to install the matching module in
`/boot/kernel/smbxfs.ko`, the helper, `smbxutil` and `smbxfs-trace` in
`/usr/local/sbin`, and all three man pages in `/usr/local/share/man`.
When upgrading from the old layout, update `mountprog=` in `/etc/fstab` and any absolute paths in scripts. Check `command -v mount_smbxfs` for stale copies.
Use `make install DESTDIR=/tmp/stage` for packaging. With matching artifacts already built, use
`make -DNO_BUILD install` to skip compilation. Installation does
not reload the kernel module. Unmount all shares and unload any older
module before loading the new one with `kldload smbxfs`.

## Automatic password lookup

The root-only helper uses the home directory recorded for root, normally
/root, even under sudo. A regular .nsmbrc owned by root with mode 0600
or 0400 can contain multiple sections. Store plaintext credentials only
on a trusted machine. Do not copy this file into logs or bug reports.

~~~ini
[192.0.2.1:EXAMPLE]
password=replace-me
[nas.example.org:backup]
password=another-placeholder
~~~

Host and login matching ignores case. For example, `[192.168.1.254:FREEBOX]`
matches `freebox`. Include the domain prefix when the mount command uses one.
Only the local lookup ignores case. The helper preserves the supplied identity
and the password. Two passwords under names that differ only in case are
ambiguous and cause an error. A numeric address and
a DNS name require separate entries. The share name is not part of the key.
Everything after the first equals sign is literal, including spaces.
Use one password per server and login. The maximum is 1023 bytes per
password and 1 MiB per file. The helper rejects symbolic links, unsafe
modes, duplicate matching passwords and malformed section headers.
A missing file or unmatched entry selects the terminal prompt. Explicit
-i or -o stdin bypasses the file. The file is read only at mount time.
Unmount and mount again after rotating credentials.

## Discover shares and generate mount examples

The installed `smbxutil` uses the same credential file and dialect policy as
the mount helper. Use the root account for network queries. For example,
with a private `/root/.nsmbrc` containing a single account for a NAS:

```sh
smbxutil info -N 192.168.78.26
smbxutil view -H 192.168.78.26
smbxutil view -lq -U JCMICHOT 192.168.78.26
smbxutil view -m -o sign -v 3.1.1 192.168.78.26
smbxutil info -A
smbxutil view -A -m
smbxutil status
```

Use `-A` only with trusted entries. It contacts all configured servers with
their respective credentials, optionally filtered by `-U`. A failure gives
a nonzero final status even if later servers succeed. With an explicit
server and login, a missing password prompts on the terminal unless
`-N` is set. Use `-p` for a nonstandard port.

The default listing excludes hidden shares. A listed share may be
inaccessible. Both `-l` and `-m` attempt to open each disk root for listing,
without testing writes. Each check creates a fresh session. The generated
commands use the negotiated dialect and protection, preserve the login,
and propose mounts under `/smb/share`. Add `-r` for read-only access.
Only nonstandard ports appear in the command. Review the output
before use. Select distinct existing mount points for different accounts.
The utility never creates a directory or runs a printed command.

`status` uses cached local mount data. It requires no credentials and
remains usable when a server is offline. The reported counts are in blocks.
See [smbxutil(8)](smbxutil.8).

Columns align across all servers after the last reply. Use
`smbxutil view -A -m` to print shell-quoted mount commands without debug
traces. For a single server use `smbxutil view -m nas.example.org`.
For scripts, `smbxutil view -A -t`, `smbxutil info -A -t` and
`smbxutil status -t` stream tab-separated fields. The names-only
option `-q` still prints one name per line.

### Login diagnostics and server limits

```sh
smbxutil info -d -A
smbxutil view -d 192.168.1.254
smbxutil info -d -U freebox 192.168.1.254
```

With automatic selection, the first authentication uses the spelling from
the credentials file. On a logon failure, unknown user or rejected guest
or null session, the utility tries distinct ASCII lowercase and uppercase
spellings of the login. For example, FREEBOX can retry as freebox. The
domain and password stay unchanged. A successful spelling is used for
subsequent probes and printed mount commands. The file is never edited.
Use the known working spelling in the file to avoid failed logins.
On systems with lockout policies, use `-U` to disable these extra attempts.
The mount helper still uses its explicitly supplied identity.

The `-d` flag writes diagnostics to stderr, including the user, final
stage, errno and available NTSTATUS. The normal output stays on stdout.
A successful info query proves session setup only. A view query also
needs the IPC$ tree and share enumeration permissions.

| Field | SMB2 and SMB3 meaning |
|---|---|
| MaxReadSize | Maximum read length advertised by the server, in bytes |
| MaxWriteSize | Maximum write length advertised by the server, in bytes |
| MaxTransactSize | Maximum transaction size advertised by the server, in bytes |
| limit | Smaller of MaxReadSize and MaxWriteSize |

These ceilings do not predict throughput or actual request sizes. SMB1
reports its buffer limit and marks the three separate values as n/a.
Install and load the matching kernel module before using the utility.

### Multiple accounts and legacy share discovery

For example, the following private file configures two independent servers.
Replace the examples with the appropriate credentials and set mode 0600.
Create a separate section for each server and login pair.

```ini
[alpha.example.org:lab]
password=example-one
[alpha.example.org:reader]
password=example-two
[beta.example.org:lab]
password=example-three
[beta.example.org:reader]
password=example-four
```

```sh
smbxutil info -A
smbxutil view -A -U reader -l
smbxutil view -A -m
smbxutil view -U lab -v 1.0 beta.example.org
smbxutil view -U lab -v 1.0 -R beta.example.org
```

When a single host has multiple logins, specify `-U` or use `-A` to
visit all configured pairs. A failed query sets the final exit code to 1.
Successful rows from other accounts remain available.

On an established SMB1 session, an unavailable SRVSVC pipe automatically
selects RAP NetShareEnum on IPC$. Authentication and permission errors
are returned directly. Use `-R` only with an explicit `-v 1.0` for direct
RAP, including servers that expose a pipe but cannot bind SRVSVC.
This does not change the kernel dialect policy. Signed NT1 over direct
TCP and the existing authentication method are still required.
RAP supplies short names only. A server may omit names longer than 12
bytes. Non-ASCII OEM names and incomplete replies cause a query error.
Try ordinary SRVSVC enumeration for a complete Unicode listing.
Use the matching module and utility together after upgrading.

## Connection pool test

Unmount and unload the previous module before testing. The matching loader is mandatory.
The source Makefile builds binaries only. Use root on an isolated guest.

~~~sh
make && make check && make tests
kldload "$PWD/kmod/smbxfs.ko"
mkdir -p /mnt/smb
./tools/mount_smbxfs -r -o connections=2,vers=3.1.1,seal nas share user /mnt/smb
./tests/readpool /mnt/smb/file1 /mnt/smb/file2 /mnt/smb/file3 /mnt/smb/file4
umount /mnt/smb
~~~

On a FreeBSD Intel Core i7 client with a Freebox Ultra NAS,
the maintainer measured 105 MB/s with `sign` and 103 MB/s with `seal`.
See the [Freebox results](../README.md#freebox-ultra).

Repeat with connections=1, 2 and 4 and the same four large, distinct,
stable files. The read-only probe prints aggregate MiB/s and deltas for
vfs.smbxfs.lane0_io through lane3_io. These count streaming operations
across the whole module, including failed attempts. Run one test at a
time.

### One reader on a pooled mount

Run one dd at a time against the same large stable file. Remount with
connections=1, 2 and 4. Use the same dialect and protection each time.

~~~sh
df -k /mnt/smb
sysctl vfs.smbxfs.stripe_batches vfs.smbxfs.stripe_fallback
dd if=/mnt/smb/large.bin of=/dev/null bs=1m
sysctl vfs.smbxfs.stripe_batches vfs.smbxfs.stripe_fallback
sysctl vfs.smbxfs | grep lane
~~~

### Asynchronous sequential read-ahead

Enabled by default on read-only mounts for SMB 2.1 and later.
This is separate from the explicit -L mode.
An unambiguous read-only open is eligible when its initial size is at least
1 MiB and a read at offset zero requests at least 4 KiB. File identity
must match across sessions. A separate verified open on the primary must
obtain a read lease. A refusal falls back to ordinary reads.

The receiver completes replies independently of the application. When
a reply reaches the head of the queue, the client can issue the next request
before copying data to the application, even if a small read consumes
only part of the current reply. Delivery remains in offset order.

#### Tuning a read-only mount

| Sysctl under vfs.smbxfs | Default | Values |
|---|---:|---|
| readahead | 1 | 0 disables speculation, 1 enables it |
| readahead_depth | 4 | 1 to 8 requests per session for the window |
| readahead_kib | 256 | 64 to 1024 KiB in multiples of 64 |
| readahead_adaptive | 1 | 0 round robin, 1 adaptive |

Set either or both options on a mount to override the corresponding
sysctl. The values stay fixed through reconnects until unmount. An
omitted option inherits its current sysctl when a window is created.
Zero, out-of-range values and sizes not divisible by 64 are rejected.

~~~sh
mount_smbxfs -r -o connections=4,vers=3.1.1,sign,readahead_kib=512,readahead_depth=3 nas share user /mnt/fast
mount_smbxfs -r -o readahead_depth=2 nas archive user /mnt/archive
~~~

The second mount inherits the block size. Reopen the file after each change. The adaptive flag
is read at dispatch. Server limits, available credits and the separate
transport depth still apply. The normal block_kib setting controls the
non-prefetch data path.

The scheduler checks each session's available credits, outstanding calls
and exponentially smoothed READ latency. The latest sample has weight
1/8 after initialization. It rotates ties and avoids busy queues when
another session is ready. Offsets are assigned after the actual credit
charge is known. A one-connection mount always uses that connection.

The ticket ring holds depth times connections plus one slot for the
response being copied. Defaults reserve 1280, 2304 or 4352 KiB for
one, two or four sessions respectively. Reservations across all mounts
are limited to 65536 KiB and 16 concurrent windows. If the reservation
fails, ordinary reads remain available. Transport buffers, bookkeeping
and allocation rounding consume additional kernel memory.

~~~sh
sysctl vfs.smbxfs.readahead_depth=4
sysctl vfs.smbxfs.readahead_kib=256
sysctl vfs.smbxfs.readahead_adaptive=1
sysctl vfs.smbxfs | grep -E 'lane[0-3]_|ahead_'
~~~

For a smaller fixed window, set depth to 2, size to 128
and adaptive to 0 using the readahead controls above. Early refill and
instrumentation remain active.

The kernel receiver observes lease breaks even between reads. A break on
the primary invalidates its windows conservatively. A seek, lost session
or failed request discards pending ranges and ends speculation for that
open. Reopen to start a new window. Reconnection does not guarantee
survival of the original handle. The last close drains outstanding work.

~~~sh
sysctl vfs.smbxfs.readahead
sysctl vfs.smbxfs | grep -E 'ahead|lane|breaks_seen'
dd if=/mnt/smb/large.bin of=/dev/null bs=64k
sysctl vfs.smbxfs | grep -E 'ahead|lane|breaks_seen'
~~~

Compare counter deltas on an otherwise idle client. The counters are
module-wide. Set vfs.smbxfs.readahead=0 to disable and =1 to enable.
Reopen the file after each change. No remount is needed.

| Counter | Meaning |
|---|---|
| ahead_active | Currently allocated windows |
| ahead_grants | Successfully verified windows |
| ahead_misses | Unavailable windows including lease refusals and resource limits |
| ahead_requests | Submitted READ requests including speculative ranges |
| ahead_hits | Read calls starting with queued or ready data |
| ahead_drops | Windows discarded on invalidation, seek, disable or error |
| breaks_seen | Received revocation notifications |
| ahead_reserved_kib | Current payload reservations across all windows |
| ahead_redirects | Adaptive choices differing from round robin |
| ahead_refills | Requests submitted during the early refill step |

For each session index N from 0 to 3, laneN_bytes and laneN_reads count
authenticated, successfully decoded, nonempty multiplexed READ payloads
and replies. They include speculative data later discarded. laneN_total_us
accumulates completion times from ticket registration through authenticated
reply processing. laneN_latency_us is the cumulative arithmetic mean.
This includes queueing after registration and server work. It excludes
user copies and waiting for credits before registration. It is not a TCP
round-trip measurement. Counters aggregate the same index on every mount.
For an interval use the change in total_us divided by the change in reads
when that denominator is positive.

With read-ahead enabled each lane counts its submitted requests. The
ordinary stripe_batches counter can remain low during an accelerated read.

### Ordinary reads without an active window

For one unambiguous read-only open and at least 64 KiB requested per
connection, the first eligible read opens extra handles. The client
compares FileInternalInformation indices within the same share. If a
server refuses the query, returns an unusable index or reports a different
file, the original handle remains usable. stripe_fallback records such
setup failures. stripe_batches counts distributed batches, including EOF
probes. Lane counters measure participation, not bytes or TCP packets.

The client sends disjoint ranges concurrently and delivers the contiguous
prefix in offset order. A short reply stops delivery and subsequent
requests are drained. Additional handles close on the last reference.
A failed original handle may return ESTALE. Reopen after reconnection.
Concurrent remote updates do not provide snapshot semantics. Writes,
overlapping opens and small requests retain their usual session affinity.

### Volume space

SMB1 uses TRANS2_QUERY_FS_INFORMATION. SMB2 and SMB3 request
FileFsFullSizeInformation on the root and can fall back to
FileFsSizeInformation. The client reports allocation units, physical free
space bounded by the reported total, and space available to the account.
No file count is synthesized. The server may apply quotas. A refused
initial query does not prevent mounting. Subsequent queries can fail.
Use df -k on the mount path to request updated values.

~~~sh
./tools/mount_smbxfs -r -o connections=2,vers=3.1.1,sign nas share user /mnt/smb
umount /mnt/smb
./tools/mount_smbxfs -r -o connections=2,vers=2.1,sign nas share user /mnt/smb
~~~

Use sign only where plaintext is acceptable. seal requires SMB3. The two
flags are mutually exclusive. SMB3 defaults to encryption. Explicit sign
requires SMB2 or SMB3. Both options preserve server protection requirements.
Pooling requires SMB2 or SMB3 and excludes lease, keep, mmap and delay.
One mount uses one account. Each pooled connection has a distinct session,
receiver, credential copy and optional in-kernel recovery worker. All are
released at unmount. See [recovery and lock limitations](TECH.md#disconnects-recovery-and-locks).

## Recovery is enabled by default

The mount command resolves the server, derives a key and exits after nmount.
The kernel opens the TCP connection and completes login before the command returns.

~~~sh
mount_smbxfs server share lab /mnt/smbtest
mount_smbxfs -N server share lab /mnt/smbtest
mount_smbxfs -F server share lab /mnt/smbtest
~~~

Choose one example. Recovery is enabled by default (-R). The old -F and
foreground options are compatibility aliases for recovery.

### Credential lifetime and server selection

The command passes an NTLMv2 ResponseKeyNT, the account, share and resolved
address to the kernel. The password and NT hash are erased in the loader.
Treat the derived key as a password equivalent. It is bound to the identity
by derivation and scoped to the endpoint by the module. Protect kernel dumps.
There is no global key cache. Two mounts of one server have independent keys.
The kernel wipes the recovery credential on unmount or after login with -N.
Remount to change a password, address or DNS target.

A kernel thread waits for connection loss on each recoverable connection. It uses
the original IP, port, FIB and dialect. kmod/connect.inc opens the socket and
kmod/login.c handles negotiation, SPNEGO, session keys and login signatures.
The kernel also handles signing and encryption of file operations.

## Concurrent recovery

Each standard SMB2/3 connection has a single receiver and multiple outstanding
requests. On transport loss the receiver fails the pending tickets, wakes
their owners and notifies the kernel worker once. The replacement waits for the old
receiver and in-flight batches to retire before switching the socket, keys,
credits and message IDs. The new connection gets its own receiver.

The interrupted operation can fail or return a confirmed prefix. SMBxFS
does not replay it. An old cached FileId cannot be used or closed on the
new tree. A unique open that retained its old handle returns ESTALE on
further I/O. Close it and check the file identity and contents before
reopening. Overlapping opens may use pathname-based access per operation.
Durable range locks follow the separate recovery rules below.

### Retry settings

~~~sh
sysctl vfs.smbxfs.reconnect_retries=15
sysctl vfs.smbxfs.reconnect_delay=1
sysctl vfs.smbxfs.reconnect_max_delay=10
sysctl vfs.smbxfs.socket_timeout=15
~~~

| Setting | Range | When it takes effect |
| --- | --- | --- |
| reconnect_retries | 0–1000 | Additional attempts after the immediate attempt. Zero disables only retries. |
| reconnect_delay | 1–300 s | Initial delay, capped by reconnect_max_delay. |
| reconnect_max_delay | 1–300 s | Upper bound on each exponential delay. |
| socket_timeout | 1–3600 s | SO_RCVTIMEO and SO_SNDTIMEO for each newly created socket. |

The kernel worker reads the retry settings on each recovery notification. The
default waits are 1, 2, 4, 8, then 10 seconds for each remaining retry.
The maximum total sleep for 15 retries is 125 seconds. DNS, connection
establishment and socket calls can add time. Changes to socket_timeout
do not modify an established socket. These settings apply to all mounts.
An initial mount still reports a connection failure to its caller.
Authentication rejections are final.

To check concurrency and completed recovery on an isolated client, record
the counters before and after the test. The peak is cumulative since load.

~~~sh
sysctl vfs.smbxfs.readers_peak vfs.smbxfs.meta_peak vfs.smbxfs.reconnects
~~~

## First mount

Run as root from the build directory. Replace the server, share and login.
Use an existing empty mount point. The password prompt uses the terminal.

~~~sh
kldload "$PWD/kmod/smbxfs.ko"
mkdir -p /mnt/smbtest
sysctl vfs.smbxfs.allowed_dialects vfs.smbxfs.log_mounts vfs.smbxfs.debug
./tools/mount_smbxfs server.example.org test 'LAB\tester' /mnt/smbtest
mount | grep smbxfs
ls -la /mnt/smbtest
dmesg | grep 'smbxfs:'
umount /mnt/smbtest
~~~

After `make install`, use `kldload smbxfs`, `mount_smbxfs` and
`smbxfs-trace`. Consult `man 4 smbxfs` and `man 8 mount_smbxfs`.
Unload with `kldunload smbxfs` after unmounting all shares.

## Short mount syntax

After loading the matching module, enable the optional command in the
current shell. The install target places it in a private directory. For sh use

~~~sh
export PATH="/usr/local/libexec/smbxfs:$PATH"
mount -t smbxfs //lab@server/share /mnt/smbtest
umount /mnt/smbtest
mount -t smbxfs -o public,uid=1001,gid=1002,charset=UTF-8,vers=3.1.1 //lab@server/share /mnt/smbtest
~~~

For tcsh use `setenv PATH /usr/local/libexec/smbxfs:$PATH` and `rehash`.
The optional command recognizes the leading pair `-t smbxfs`. It passes
other invocations through to /sbin/mount. It never modifies the base system.
The helper also accepts the UNC form directly without changing PATH.

~~~sh
mount_smbxfs -o public,ro //lab@server/share /mnt/smbtest
~~~

Keep passwords out of the UNC. Use the terminal prompt or a protected
descriptor with `-o stdin`. Use a numeric TCP port with `-o port=445`.
Comma-separated lists and repeated -o arguments are accepted. Unknown
options fail. These examples are alternatives. Unmount between trials.

## Local access and file names

| Helper | Mount option | Local effect |
| --- | --- | --- |
| -a | public | Add read bits to inherited file mode before deriving directory permissions. |
| -u 1001 | uid=1001 | Project every entry onto UID 1001, granting owner access. |
| -g 1002 | gid=1002 | Project every entry onto GID 1002. |
| -f 0660 | file_mode=0660 | Override file permissions. |
| -d 0770 | dir_mode=0770 | Override directory permissions. |
| -C UTF-8 | charset=UTF-8 | Default local filename encoding. |
| -C ISO-8859-1 | charset=ISO-8859-1 | Convert local Latin-1 components and directory entries. |
| -r | ro | Make the entire mount read-only, including owner access. |
| -P | persistent | Prefer persistent SMB3 locks and enable recovery and durability. |

Only root mounts the share. All local users share the same remote account.
Local names and numeric IDs apply to the entire tree. The remote login
never selects a local account. The helper inherits the owner, group and
low nine mode bits of the underlying mount point before mounting.
Directory mode defaults to file mode plus search permission for each
class with read permission. Explicit modes (0000 through 0777) take
precedence over public access. A 0777 mount point permits public writes.
Use uid=0,gid=0,file_mode=0644,dir_mode=0755 for public reads with
root-only writes. Use ro to disable writes for everyone. Parent directories outside
the mount must also allow traversal.

Names use UTF-16LE on the wire and UTF-8 internally. The charset option
only affects local path components. A directory entry outside Latin-1
can cause EILSEQ when listing in Latin-1. Use UTF-8 for mixed languages.
Account names and file contents are unaffected.

## File locking

Locking works on regular files without a special mount option. Use a
writable mount for exclusive locks. Do not combine locking with delayed
writes (`-W`). Ordinary mounts use the primary session for locks even when
the pool contains several connections.

| Interface | Behavior |
|---|---|
| `fcntl(F_SETLK)` | Acquire or replace a shared or exclusive byte range. A conflict returns `EAGAIN`. |
| `fcntl(F_SETLKW)` | Wait for a compatible lock. A signal can interrupt the wait. |
| `fcntl(F_GETLK)` | Report a local conflicting range or probe the server for conflicts. Remote results are approximate. |
| `F_UNLCK` | Use `F_UNLCK` as the lock type with `F_SETLK`. Unlock a subrange, several ranges or the entire file. |
| `flock(LOCK_SH / LOCK_EX)` | Share or exclude access to the entire file. Add `LOCK_NB` for immediate failure or use `LOCK_UN` to release. |

POSIX locks belong to the process. Closing any descriptor for the same
file releases that process's POSIX locks on it. A whole-file flock belongs
to the open file description, survives `dup` and is released on its last
close. Independent opens can conflict even within one process.

Use `SEEK_SET`, `SEEK_CUR` or `SEEK_END`. A zero length covers the
remainder of the file, including future growth. With `SEEK_END`, the
client obtains the remote size at the start of each call. A negative
offset selects a position before EOF. A negative length extends backwards
from that position. For example, on a file of at least 64 bytes:

~~~c
struct flock tail = {
    .l_type = F_WRLCK, .l_whence = SEEK_END, .l_start = -64, .l_len = 64
};
if (fcntl(fd, F_SETLK, &tail) == -1)
    perror("lock last 64 bytes");
~~~

A lock stays at its absolute position if the file grows. Repeating the
same EOF-relative request after growth addresses a different range. Use
an absolute unlock when the original position is known, or unlock the
whole file if all ranges held by the process should be released.

Range splitting
and conversions are not atomic against other SMB clients. Avoid lock
upgrades under contention. There is no distributed deadlock detector.
Acquire multiple locks in a consistent order.

~~~sh
sysctl vfs.smbxfs.max_locks
sysctl vfs.smbxfs | grep 'locks_'
~~~

| Setting under `vfs.smbxfs` | Meaning |
|---|---|
| `max_locks` | Global admission limit, initially 4096. Exceeding it returns `ENOLCK`. Lowering it does not evict holders. |
| `locks_active` | Tracked ranges across mounts, including stale claims pending cleanup. |
| `locks_peak` | Highest simultaneous tracked range count since module load. |
| `locks_conflicts` | Acquisitions that encountered contention, counted once per call. |
| `locks_waiting` | Requests currently sleeping before a retry. |
| `locks_recovered` | Ranges on handles resumed after reconnect. |
| `locks_lost` | Ranges whose protection could not be maintained. |

A partial unlock may turn one range into two and therefore need a free
slot. Check the return value even when unlocking. After `ESTALE`, stop
using the affected file, close it and verify its state before continuing.

## Durable V2 and persistent opens

SMB2 uses DHnQ and DHnC. SMB3 uses DH2Q and DH2C with a per-open
CreateGuid retained across reconnects and the server's default timeout.
Each file and lock owner has its own handle. Ordinary opens
are outside this mechanism. Use -RD for durability or -P for persistence.

~~~sh
mount -t smbxfs -o persistent,vers=3.1.1 //lab@server/share /mnt/smbtest
~~~

Check the
following counters before and after the application takes its lock.

~~~sh
sysctl vfs.smbxfs.v2_grants vfs.smbxfs.persistent_skips
sysctl vfs.smbxfs.persistent_grants vfs.smbxfs.persistent_resumes
~~~

-P restricts this mount to SMB3. It requests persistence only when the
server advertises persistent handles and the share advertises continuous
availability. Otherwise persistent_skips increases and the client requests
ordinary durable V2. A server may also grant durability alone. Check the
persistent_grants delta before assuming persistence. Losing CA on
reconnect makes a previously persistent lock stale. Never assume that
reconnecting the mount restores a lock.

## Native FreeBSD mount

The stock /sbin/mount on the two tested releases did not dispatch the
new filesystem to its helper automatically. Without changing PATH use

~~~sh
/sbin/mount -t smbxfs -o mountprog=/usr/local/sbin/mount_smbxfs,public //lab@server/share /mnt/smbtest
~~~

Use the installed helper's absolute location for a custom prefix.
For -o, the options recover, durable, keep, lease, mmap and delay correspond
to -R, -D, -H, -L, -M and -W. Use vers=auto for automatic negotiation.

## Dialects and policy

| -v value | Protocol | Behavior in this client |
| --- | --- | --- |
| 1.0 | SMB1, NT LM 0.12 | Signed legacy traffic on direct TCP. No durable handles. |
| 2.0.2 | SMB2 | HMAC-SHA256 signing, at most 64 KiB per data request. |
| 2.1 | SMB2 | Signing, multi-credit I/O and optional leases when supported. |
| 3.0 | SMB3 | AES-128-CCM by default, AES-CMAC with sign. |
| 3.0.2 | SMB3 | A distinct wire revision with the same encryption as 3.0. |
| 3.1.1 | SMB3 | Preauthentication integrity. Prefers AES-128-GCM and accepts AES-128-CCM. |

The default `-v auto` offers the allowed modern dialects together. The
server selects the highest common dialect. An SMB1-only policy uses SMB1
directly. A mixed policy permits a separate legacy probe after an unsupported
negotiation or immediate disconnect. Authentication failure never triggers
a downgrade. Recovery pins the original dialect.

The global list takes exact comma-separated names without spaces or
duplicates. Removing an active dialect returns EBUSY. The defaults are

~~~sh
sysctl vfs.smbxfs.allowed_dialects=1.0,2.0.2,2.1,3.0,3.0.2,3.1.1
sysctl vfs.smbxfs.log_mounts=1
sysctl vfs.smbxfs.debug=0
~~~

Mount, recovery and unmount messages include the local mount path.
For example, `smbxfs: unmounted dialect=SMB3.1.1 mount=11 path=/smb`.
Control characters in the path appear as question marks. Disable event
logging with `sysctl vfs.smbxfs.log_mounts=0` to omit the local path.

A failed connection also reports the stage, NTSTATUS and local
errno when mount logging is enabled. No debug mask is required. After a
failed mount, run `dmesg -a | grep 'smbxfs:.*stage=' | tail -20`.
Example messages from different attempts are shown below.

~~~text
smbxfs: mount=12 stage=SESSION_SETUP.authenticate NTSTATUS=0xc000006d errno=80
smbxfs: mount=13 stage=TREE_CONNECT.signature NTSTATUS=0xc0000022 unverified errno=80
~~~

A status of `none` means no usable NTSTATUS for this exchange. Zero means
the server reported success but a local check may have failed. The first
setup reply normally carries `0xc0000016` while authentication continues.
If the server omits MsvAvTimestamp, the client uses its own UTC clock.
Malformed AV lists fail at `SESSION_SETUP.ntlm.target_info`. A status marked
`unverified` cannot establish the cause of the refusal.

A numeric version forces one allowed dialect without fallback. Choose one
command per mount. Use separate host and share arguments, without slashes.

~~~sh
mount_smbxfs -v auto server share lab /mnt/smbtest
mount_smbxfs -v 3.1.1 server share lab /mnt/smbtest
mount_smbxfs -v 2.1 -p 445 server share lab /mnt/smbtest
mount_smbxfs -v 1.0 server share lab /mnt/smbtest
~~~

## Options

~~~text
mount_smbxfs [-aDFHiLMNPRWr] [-u uid] [-g gid] [-C charset] [-o options] [-p port] [-v version] host share user path
~~~

| Option | Effect |
| --- | --- |
| -p | Direct TCP port, default 445. No NetBIOS session service. |
| -i | Read a password line from protected standard input. Keep secrets out of command arguments. |
| -R | Enable automatic recovery in the background (default). |
| -N | Disable recovery and exit after mounting. |
| -F | Compatibility alias for -R. The command exits after mounting. |
| -D | Request durability for SMB2/3 lock handles. Pair with -R for recovery. |
| -H | Briefly retain a leased read handle and attributes, approximately 100 ms. Takes precedence over -L. |
| -L | Keep a leased read window up to 64 KiB. Check for breaks before reuse. |
| -M | Read-only mmap for immutable files. Remote changes can leave stale pages. |
| -W | Buffer contiguous small writes. Flush on close or fsync. Disables range locks and conflicts with -M. Forced unmount can lose data. |

Standard SMB2/3 mounts, including -R, allow concurrent I/O. The range
lock owner uses the locked handle under the mount lock. -M, -W and an
active -L window retain serialized operation. To use the optional retained
handle cache, specify -N -H. Lease options require SMB 2.1 or later and
server support. SMB1 remains serial.

## Recover a session and check the lock separately

Mount once and wait for the command to return.

~~~sh
mount_smbxfs -D -v 3.1.1 server share lab /mnt/smbtest
~~~

Record the counters before and after each event.
Counters cover all mounts since module load. Use one test mount at a time.

~~~sh
sysctl vfs.smbxfs.reconnects vfs.smbxfs.durable_grants
sysctl vfs.smbxfs.durable_resumes vfs.smbxfs.durable_failures
dmesg | grep 'smbxfs:'
~~~

1. Acquire a nonblocking fcntl byte-range lock. Check that durable_grants
   increased. Ordinary opens do not request durable handles.
2. Interrupt the connection or restart the isolated Samba service. Issue
   I/O to expose the disconnect. The first operation can fail. The client
   never replays an uncertain write.
3. On a recovery notification the kernel worker makes one attempt and allows up
   to reconnect_retries additional attempts after failed TCP connects,
   negotiation send failures or immediate disconnects before a reply.
   Waits follow the capped exponential schedule above.
   Socket delays extend the total time. A rejected login ends recovery.
4. A reconnected event and increased reconnects indicate session replacement.
   Only durable_resumes confirms a successful handle handoff. Verify data
   on the same descriptor and unlock it. A durable grant alone cannot
   guarantee survival across a service restart.
5. On ESTALE stop using the affected descriptor. Close it, verify the
   file identity and committed contents, then explicitly acquire a new
   lock before resuming work. A pathname can refer to a replacement file.
   If recovery fails, unmount and mount again after resolving the error.

## Tracing and tests

Use `smbxfs-trace 3` as root. Reproduce the problem in another terminal
and press Enter. The script prints the private trace.txt path and restores
the previous mask if unchanged. Include FreeBSD release, architecture,
mount options, counter deltas and relevant lifecycle lines. Review logs
before sharing. Omit credentials and session keys.

Add mask values for errors (1), mounts (2), RPC (4), credits (8), I/O (16),
compound commands (32) and cache events (64). Check
`sysctl vfs.smbxfs.debug_dropped` for rate-limited records.

On a disposable mounted share, use fresh paths for each run.

~~~sh
./tests/roundtrip /mnt/smbtest/new-file
./tests/locks /mnt/smbtest/new-lock
./tests/rate /mnt/smbtest/new-benchmark
~~~

The rate test needs 200 MiB of memory and transfers 64 KiB, 1 MiB,
10 MiB and 100 MiB files. The recovery probe requires the separate QEMU
fault controller described in the validation archive.

See tests/README.md for more tests, DEPENDENCIES.md for external components
and LICENSE for the BSD-2-Clause terms.

## observations

FreeBSD 14.5-RELEASE and 15.2-RELEASE amd64 ran the same matrix against
standalone Samba 4.22.11. Each client recovered all five SMB2/3 locks after
a TCP cut, including all three SMB3 V2 grants. SMB1 also reconnected
with a stale lock after the cut. Each client also reconnected all six dialects after a full
smbd stop and start with the share intact. The server rejected all five
SMB2/3 durable reconnects after restart on each client. SMB1 had no
durable grant. All six old lock owners received ESTALE on read and write.
A fresh open read the original marker and a separate 34,567-byte transfer
passed in each case. The Samba host OS stayed running. This experiment
does not establish recovery across a host reboot or storage failure.


On each guest the non-CA share produced six persistent_skips and zero
persistent grants. Run sh tests/persistent.sh to exercise a simulated
grant, a durability-only reply and loss of CA using the client code.
Real persistent failover remains unverified. Local tests used separate
unprivileged processes for owner, group, unrelated reader and private
denial, with a filename shared across UTF-8 and ISO-8859-1 mounts.

## recovery results

FreeBSD 14.5 and 15.2 amd64 each handled ten recovery events against
Samba 4.22.11. Each VM experienced five TCP cuts and five full smbd
restarts. On both SMB 2.1 and 3.1.1, four writers were interrupted
together twice on one mount. Each interruption produced one replacement
session. The old handles returned ESTALE and the next four-file transfer
passed its content comparison. A broken transport now reports a file
I/O error instead of delivering SIGPIPE to a regular file writer.

In the separate lock tests SMB2.1 and SMB3.1.1 recovered the durable
lock after a TCP cut. After a service restart the server rejected the
old handle. The client blocked stale reads and writes. SMB1 recovered
the session without recovering the lock. The server OS stayed up.
The VM tests did not include a continuously available share.

## Per-mount SMB2 and SMB3 limits

`smbxutil view -A -m` includes the byte limits returned by each disk probe.
For example, to mount a share with a 64 KiB ceiling on each operation:

```sh
mount_smbxfs -r -o vers=3.1.1,seal,MaxReadSize=65536,MaxWriteSize=65536,MaxTransactSize=65536 nas 'Family photos' alice /mnt/photos
```

Each option is optional and accepts 4096 through 4294967295 decimal bytes.
The client limits reads, writes and directory listing buffers respectively.
Each new session applies the smaller of the configured and advertised values.
Credits and local buffer sizes can reduce the actual request size further.
The connection count and read-ahead depth remain independent settings.
SMB1 commands omit all three options.
