# SMBxFS internals

SMBxFS exposes an SMB share through the FreeBSD virtual file system (VFS).
A single kernel module, `smbxfs.ko`, implements SMB1, SMB2 and SMB3 over
direct TCP. The unit of administration is a **mount**. The unit of transport
and recovery is a **session**. A mount has one remote identity, even when it
uses several sessions or allows multiple local users to access the share.

This document describes how a file operation reaches the server, which
state survives a disconnect, and where the implementation differs from
a local file system. For commands and configuration, see the
[operator guide](smbxfs.md), [mount_smbxfs(8)](mount_smbxfs.8) and
[smbxfs(4)](smbxfs.4).

## Mount and session lifetime

1. **Prepare the mount.** `mount_smbxfs` parses the options, resolves the
   server address and obtains the password. It checks the root account's
   `.nsmbrc` or prompts on the terminal. The `-i` option reads a password
   from standard input instead.
2. **Transfer credentials.** The helper derives the NTLMv2 response key.
   It passes a pointer to a private bootstrap structure through `nmount(2)`.
   The kernel copies and validates the structure before opening a socket.
   The mount option list does not contain the key itself.
3. **Establish the sessions.** The kernel negotiates a dialect, authenticates
   with SPNEGO/NTLMv2 and connects to the share. It checks each additional
   session against the first session's dialect and protection settings.
   A request for four connections must establish all four to succeed.
4. **Publish the mount.** VFS operations can now use the share. The helper
   exits. The kernel retains the selected address, dialect and credentials
   needed for recovery. With recovery disabled, it clears the recovery
   credential after login.
5. **Unmount.** The client flushes delayed writes and asks VFS to drain the
   vnodes. A failed normal unmount leaves the mount available for error
   handling. Successful teardown stops the workers, releases the sockets
   and clears each session's credentials.

The helper and module share a native ABI defined in `kmod/session.h`.
Build and install them together. Treat kernel crash dumps as sensitive.
Remount to change the remote address or credentials.

### Negotiation and protection

The allowed dialects are the intersection of the global
`vfs.smbxfs.allowed_dialects` policy and the mount's requirements.
Automatic negotiation offers the permitted SMB2 and SMB3 dialects.
SMB1 uses a separate negotiation on a fresh socket. When policy permits
it, the client can try SMB1 after an unsupported negotiation or an
immediate disconnect before a reply. Authentication rejection ends the
attempt. An explicit `vers=` value requires an exact match.

| Dialect | Traffic protection | Transport constraints |
|---|---|---|
| SMB1 | Signed, plaintext file data | One connection. Enabled in the default policy. |
| SMB 2.0.2 | HMAC-SHA256 signing | Individual requests are limited to 64 KiB. |
| SMB 2.1 | HMAC-SHA256 signing | Larger requests depend on multi-credit support. Read leases can enable read-ahead. |
| SMB 3.0 and 3.0.2 | AES-CCM encryption by default, AES-CMAC for signed plaintext | Encryption requirements apply independently to the session and share. |
| SMB 3.1.1 | Preauthentication integrity, AES-GCM preferred with AES-CCM available, AES-CMAC for signed plaintext | The selected protection must be compatible across the pool. |

The default policy permits SMB1 and SMB2, so automatic negotiation alone
does not guarantee confidentiality. Use `seal` to require SMB3 encryption.
Use `sign` to request signed plaintext on SMB2 or SMB3. A server or share
that requires encryption cannot be mounted with `sign`. The client offers
no unsigned mode.

SMB3 signing computes CMAC over contiguous records using the kernel
Rijndael primitive. It does not request accelerated CMAC from OpenCrypto.
An available AES-GCM provider therefore says little about signed-read
performance.

## From a vnode to a remote handle

An SMB FileId belongs to the session that opened it. FreeBSD's
`VOP_READ` and `VOP_WRITE` receive a vnode without identifying the
originating file descriptor. This distinction determines when the
client can safely reuse a remote handle.

| Situation | Client behavior |
|---|---|
| One ordinary open on a vnode | Select a session in round-robin order and retain the handle while ownership is unambiguous. Writes use the owning session. |
| Overlapping opens on the same vnode | Fall back to per-operation access until the last close. |
| Large read on an eligible read-only open | Open the file on additional sessions and compare the remote file identity before splitting the read. |
| Directory operations, namespace changes and byte-range locks | Use the primary session. |

A pool contains one, two or four independent TCP sessions to the same
server, share and account. Each has its own message IDs, credit balance,
keys and socket state. This design does not implement SMB Multichannel.
A larger pool consumes more memory and server resources. It can help a
single sequential reader only when the file and server permit parallel reads.

### Request dispatch and completion

The multiplexed SMB2/3 transport reserves a request slot and the required
credits before sending. The receiver matches replies by message ID and
accounts for credit grants. An interim `STATUS_PENDING` response keeps
the request live until its final completion. Replies to independent
requests can arrive out of order.

A synchronous RPC under the mount lock has a separate 4 KiB reply area
per connection. This keeps a fast reply from overwriting a request still
in use by the sending thread. Larger replies may transfer ownership of the
authenticated receive buffer to the caller. The caller releases that buffer
after copying the result, including on an error path.

For a WRITE, the client copies the UIO cursor before preparing the payload.
One vector fits on the stack. A scatter/gather write needs a private copy
of the vector array because advancing the cursor changes its entries.
The caller's cursor advances only over the confirmed contiguous prefix.

A compound request groups related SMB commands into a single exchange.
Each part has its own status and credit accounting. The client can select
a simpler path before submission. After a disconnect, it cannot assume
that a submitted operation failed merely because its reply is missing.

### Sequential read-ahead

Consider a process reading a large file in 64 KiB calls. Its application
buffer size need not equal the SMB READ size. The client can fetch larger
ranges, return only the bytes requested and keep the unused portion for
the next call.

A new window requires a read-only mount, SMB 2.1 or later, an unambiguous
open, an initial file size of at least 1 MiB and a read of at least 4 KiB
at offset zero. The primary session must obtain a read lease on a separate
verified open. If the lease or memory reservation is unavailable, the
client continues with ordinary reads.

1. Reserve a bounded ring of requests for the open file.
2. Assign disjoint byte ranges to eligible sessions. The default scheduler
   considers available credits, queue occupancy and smoothed READ latency.
3. Let the session receivers authenticate replies independently. Deliver
   data in file-offset order.
4. Refill the ring before copying the head reply to the application.
   The extra slot keeps the reply valid during the copy.
5. Discard speculative ranges on a seek or lease break. A session failure
   completes outstanding requests before the session is replaced.

A second local mount can complete a write before the receiver on the
first mount processes a lease break. A read-ahead window therefore also
records a local generation for its relative path. The module updates that
generation on writes, delayed flushes and size changes. The reader checks
it again after waiting for a reply and before returning cached bytes.
A change discards the window without adding a network round trip to every
read. The 4,096 generation counters are shared across mounts. A hash
collision or an identical path on another share can discard a valid window.
Writes from other machines and alternate spellings of a path continue to
depend on the server's lease notifications.

**Session selection and window sizing are independent.** The scheduler
chooses where to send a request. Size and depth stay fixed for the life
of a window. An explicit mount option overrides its corresponding sysctl
until unmount. An omitted setting is sampled when the window opens.

| Control under `vfs.smbxfs` | Default | Meaning |
|---|---:|---|
| `readahead` | 1 | Enable lease-protected sequential read-ahead. |
| `readahead_kib` | 256 | Target READ size in KiB, from 64 to 1024 in steps of 64. |
| `readahead_depth` | 4 | Target number of outstanding reads per connection, from 1 to 8. |
| `readahead_adaptive` | 1 | Select sessions using load and latency. Set to 0 for round robin. |

The payload reservation per open is
`(connections × depth + 1) × size_KiB`. With four connections and the
default settings, 17 slots reserve 4,352 KiB. This is a memory budget,
not a promise that 16 requests will always be in flight. Credits,
transport limits and server capabilities can reduce concurrency.

Across all mounts the client allows up to 16 windows and 64 MiB of
reserved payload. Transport buffers, bookkeeping and allocation overhead
consume additional memory.

## File system semantics

Local ownership and permissions are synthetic. The UID, GID and
`public` options control local access. The server sees the mount account
for every operation. A public mount can therefore expose files to local
users who have no account on the server. Mounts enforce `nosuid` and
`noexec`.

The client reports remote allocation units and free space through
`statfs(2)`. Available space can reflect the account quota. File counts
are unknown and reported as zero. Ownership, permission and timestamp
changes, append writes, Kerberos, DFS and full ACL handling are unsupported.

### Optional caching and write modes

The normal data path has no dirty-page cache. The following options
select specific behaviors and require a single connection.

| Option | Resource retained | Consistency boundary |
|---|---|---|
| `-H` | Read handle and attributes for about 100 ms under a lease | An SMB ECHO precedes reuse to process lease breaks. File contents are not cached. Takes precedence over `-L`. |
| `-L` | One leased read window of at most 64 KiB per mount | Serializes callers when leasing is available. Separate from sequential read-ahead. |
| `-M` | Read-only mapped pages | Use only for immutable remote files. Changes on the server can leave stale pages. |
| `-W` | One extent of contiguous, small, asynchronous writes under an exclusive open | A read, extent change, close, fsync or unmount triggers a flush. A staged write has not yet been confirmed by the server. |

Mapping and delayed writes are mutually exclusive. Delayed writes disable
byte-range locking. A flush error can prevent normal unmount. Forcing an
unmount can discard buffered data.

## Disconnects, recovery and locks

Recovery is enabled by default. Each affected session reconnects to the
original address, negotiates the original dialect and authenticates again.
The default retry policy allows up to 15 retries for eligible connection
and early negotiation failures. The delay doubles from one second to a
maximum of ten seconds. Socket timeouts add to the elapsed time.
Authentication rejection stops recovery. Use `-N` to disable recovery.

**A restored session does not establish the outcome of an interrupted
write.** The server may have applied the write before the connection
failed. The client returns the error without replaying the operation.
An existing handle may become stale. Reopening by name after a remote
rename or replacement can select a different object.

A failed pool member recovers independently. The client does not transfer
its handles to a healthy member or remove it from the pool. A permanent
failure can require a remount.

### Ownership and range updates

The primary session owns a list keyed by vnode, lock family and owner.
FreeBSD supplies the process leader for POSIX locks and a file description
for flock. Each entry holds one SMB FileId and an ordered list of half-open
ranges. Independent owners can hold overlapping shared ranges. Operations
on unrelated files no longer compete for a single holder slot.

The mount sx serializes changes. Each acquisition checks for local
conflicts before submitting an immediate SMB lock. A blocking caller
drops the sx and vnode lock before sleeping. Local changes wake waiters.
Timed retries (about 200 ms) also observe releases by other clients.
The wait is interruptible. There is no fairness or deadlock guarantee.

SMB requires exact unlocks. A split or conversion releases intersecting
records and acquires the replacement fragments on the same handle.
A global atomic admission budget covers any extra fragments. If a
replacement fails the client attempts to restore the previous ranges.
A failed rollback invalidates the owner. Other clients can acquire a
range during the gap, even if restoration succeeds. Applications requiring
atomic range conversion must avoid this sequence.

For a local conflict, `F_GETLK` reports the recorded type and range and,
for POSIX locks, the PID. SMB lacks an equivalent query. The client
temporarily tries a nonblocking lock on a separate handle for intervals
outside its own locks and releases it immediately on success. A remote
conflict reports PID -1, the probed interval and a conservative write
lock type. A probe can briefly contend with other clients and may require
write access. It cannot identify the remote owner.

Vnode I/O does not carry the originating descriptor. For flock the client
checks whether the current process holds a descriptor referencing the
owning file description. This does not distinguish simultaneous reads or
writes through different descriptors in that same process. POSIX and
flock owners share the server's conflict rules.

### End-relative ranges

For `SEEK_END`, the client obtains the size through a fresh metadata
request on the primary session. It resolves the offset once before the
blocking retry loop. This adds a network operation for queries, locks
and unlocks relative to EOF. It does not add an EOF query for
`SEEK_SET` or `SEEK_CUR`. Negative absolute positions fail with
`EINVAL`. An unrepresentable signed offset or end fails with `EOVERFLOW`.

The size lookup uses the vnode path. A remote rename, replacement or
truncate can race with the subsequent lock request. The server sees
absolute byte ranges. It does not move an existing lock as EOF changes.

### Recovery of lock handles

Each owner retains its own grant and generation. Recovery attempts each
durable handoff independently and never reacquires a lost lock by path.
A stale owner remains visible until cleanup. Unlock or close removes its
claim. The recovery counters count ranges, while durable grant counters
count handles.

- `-D` requests a durable handle for the lock. The server can decline.
  Recovery of the lock requires session recovery. A stale lock can
  produce `ESTALE`.
- `-P` requires SMB3 and enables recovery and durable handles V2. The
  client requests persistence where the server and share support it.
  It accepts an ordinary durable V2 grant otherwise. Check
  `vfs.smbxfs.persistent_grants` before and after acquiring the lock.

These options apply to the lock handle. They do not make ordinary file
opens durable or guarantee continuity across a server restart.

## Observability

### Mount events

With `vfs.smbxfs.log_mounts=1`, the kernel records the negotiated dialect,
a module-local identifier and the local mount path. The identifier stays
with the session across recovery. Each pool member has its own identifier.

```text
smbxfs: mounted dialect=SMB3.1.1 mount=11 path=/smb
smbxfs: reconnected dialect=SMB3.1.1 mount=11 path=/smb
smbxfs: unmounted dialect=SMB3.1.1 mount=11 path=/smb
```

Control characters in local paths appear as question marks. Set
`vfs.smbxfs.log_mounts=0` to suppress these events independently of
the debug mask.

### Connection diagnostics

Each connection owns a diagnostic record. CONNECT, NEGOTIATE, the two
SESSION_SETUP exchanges and TREE_CONNECT each start with an empty status.
A substage retains the current reply status. SMB1 DOS errors have no
NTSTATUS. A rejected plaintext TREE_CONNECT reply can supply an unverified
status only after matching the header, command, message ID and session.
Failed decryption never supplies a status. Diagnostics never drive retries,
signature decisions or errno mapping.

Terminal failures use LOG_NOTICE under `vfs.smbxfs.log_mounts` and share
the XD_ERROR budget. The record contains no identity, path, key or token.
A successful fallback does not log the first negotiation as a failure.

### Diagnosing slow reads

Take counter snapshots before and after one controlled transfer. Isolate
other mounts when interpreting global counters.

```sh
sysctl vfs.smbxfs | grep -E 'lane[0-3]_|ahead_'
```

- Compare `ahead_grants` and `ahead_misses` to determine whether the
  client obtained a usable window.
- Check `ahead_active` and `ahead_reserved_kib` during the transfer.
  Both can return to zero when the file closes.
- Compare the change in each session's byte count. Equal byte counts
  are not required. A slower connection may receive fewer requests.
- Correlate the result with server CPU use, link utilization and the
  negotiated protection mode before increasing the pool or window size.

### Structured tracing

The global `vfs.smbxfs.debug` mask defaults to zero. Combine the decimal
values below to select events.

| Value | Events |
|---:|---|
| 1 | Socket, queue, I/O and server errors, including some ordinary lookup misses |
| 2 | Mount, recovery and unmount stages |
| 4 | Dispatch and replies with command, message ID and status |
| 8 | SMB2/3 credit reservations, waits and grants |
| 16 | Vnode reads, writes and staged writes |
| 32 | Compound request submission and part counts |
| 64 | Lease invalidation and delayed-write flushes |

Run `smbxfs-trace 15` as root to investigate a stall. Reproduce the issue
in a second terminal and press Enter in the first. The collector compares
two kernel log snapshots without clearing the ring. It selects structured
`smbxfs_dbg` records separately from mount events. After an interrupted
capture, check the mask and restore its previous value.

Match dispatch and receive records by mount identifier and message ID
within a connection. The `d` field indexes the dialects in ascending
order from 0 (SMB1) to 5 (SMB 3.1.1). Status `0x103` means pending.
A compound exchange can produce several completion records.

The kernel admits up to 96 ordinary and 32 error events per uptime
second across all mounts. Check `vfs.smbxfs.debug_dropped` for quota
and contention losses. Ring overwrite can cause additional gaps.
Review traces for activity patterns and transfer sizes before sharing.
Include the operation, expected result and observed error.

## Implementation and maintenance

Paths in this table are relative to the repository root.

| Responsibility | Source files |
|---|---|
| Option parsing, credentials and mount ABI | `tools/mount_smbxfs.c`, `tools/nsmbrc.inc`, `tools/auth.c`, `kmod/session.h` |
| VFS operations and mount lifetime | `kmod/vfs.c`, `kmod/connect.inc`, `kmod/login.c` |
| Shared policy and wire encoding | `kmod/policy.c`, `kmod/wire.c`, `kmod/x.h` |
| Transport, request slots and credits | `kmod/transport.inc`, `kmod/mux.inc`, `kmod/credits.h` |
| Vnode I/O dispatch and write cursors | `kmod/file_io.inc`, `kmod/write_cursor.inc` |
| Read distribution and buffering | `kmod/pool.inc`, `kmod/stripe.inc`, `kmod/ahead.inc`, `kmod/stream.inc`, `kmod/window.inc`, `kmod/mbuf.inc`, `kmod/lane_stats.inc` |
| Metadata and compound operations | `kmod/private.inc`, `kmod/compound.h`, `kmod/compound.inc`, `kmod/directory.inc`, `kmod/mutate.inc` |
| Handles, leases, mapping and locks | `kmod/live.inc`, `kmod/retained.inc`, `kmod/cache.inc`, `kmod/pager.inc`, `kmod/locks.inc` |
| Share enumeration and formatting | `tools/smbxutil.c`, `tools/shares.inc`, `tools/rap.inc`, `tools/table.inc`, `kmod/discovery.inc` |
| Trace collection | `kmod/debug.inc`, `tools/smbxfs-trace` |

### Concurrency and ownership rules

- Recovery acquires the mount sx lock before the exclusive session gate.
  Metadata operations and stream batches holding the shared gate must
  release it before taking the mount sx lock.
- The send path takes the transmit lock before the queue mutex. The
  receiver needs only the queue mutex to return credits. Never hold that
  mutex during socket I/O, crypto dispatch or copies to user memory.
- A request slot borrows its caller's request object until completion.
  Keep the address stable while the waiter sleeps. A speculative request
  belongs to the open file and can outlive the submitting system call.
- A READ reply can occupy inline storage, an owned linear buffer or a
  detached mbuf chain. Track ownership through completion and cleanup.
  A WRITE transfers its payload chain to the send path.
- Preserve the include order of the kernel fragments in `vfs.c`. The
  shared wire code must handle unaligned data and explicit byte order.

### Verification

Run `make check` for offline protocol, credit, compound and credential
parser tests. `make tests` also builds the integration programs without
running them. Use a disposable share for tests that create or modify files.

| Change under review | Checks to perform |
|---|---|
| Dialect or mount options | Exercise automatic selection, explicit selection, rejected combinations and matching helper/kernel structures. |
| Request or credit handling | Cover reply bounds, credit exhaustion, interim replies, duplicate completions and out-of-order delivery. |
| Read-ahead or pool scheduling | Compare data byte for byte, vary the connection count and verify independent per-mount settings. Exercise seeks, early close and a conflicting write through another mount. |
| Recovery | Interrupt a transfer, inspect completion errors, reopen the file and verify its contents. Check lock recovery separately from ordinary opens. |
| Teardown | Exercise normal and forced unmount, outstanding requests, flush failures and release of reserved memory. |

See the [integration test guide](tests/README.md) for the test environment
and [dependency notes](DEPENDENCIES.md) for external components.

## Short-lived discovery sessions

The [smbxutil(8)](smbxutil.8) utility resolves names and imports credentials
using the mount helper's parser and key derivation code. A privileged
binary sysctl accepts a fixed query and returns negotiated capabilities or
one bounded reply. The module checks the dialect policy and reuses the
serial transport. Each query owns a private connection and clears the
bootstrap on teardown. No mount, recovery worker or new device is needed.

Share discovery opens srvsvc on IPC$ and requests NetrShareEnum level 1
over DCE/RPC. Only NDR32 is offered. Each reply is bounded to 128 fragments
and 256 KiB. User space validates the deferred UTF-16 strings, checks the
resume handle and limits enumeration to 128 pages. An unavailable srvsvc pipe
on the first SMB1 page triggers a single RAP NetShareEnum level 1 request
through the LANMAN transaction endpoint on the same IPC$ tree. A transport
failure, access denial or continuation page cannot trigger this fallback.
SMB2 and SMB3 never issue RAP. The kernel builds a fixed SMB transaction.
User space validates offsets, byte counts, comment pointers and the
converter before exposing any rows. RAP responses must fit in one
transaction reply. Fragmented or incomplete listings fail explicitly.
Only ASCII share names are accepted because the OEM code page is unknown.
The extra access probe opens the existing root with FILE_LIST_DIRECTORY.
It neither establishes write access nor verifies access to every file.
Local status uses getmntinfo with MNT_NOWAIT and never reads credentials.

### Session diagnostics and negotiated limits

The private discovery reply carries a bounded stage name, an operation
error and optional NTSTATUS. Transport and sysctl failures remain distinct.
Session-only queries stop before TREE_CONNECT. Enumeration and access
probes use the original tree setup path. The NEGOTIATE decoder keeps the
three independent SMB2 size fields alongside the common I/O ceiling.
This change does not alter read or write scheduling.

Only the first page with an implicit identity can retry spelling. A
failed guest or null session is discarded. The next variant starts a
fresh connection. The response key is independent of the ASCII case
of the account component. The domain stays unchanged and the utility
wipes the plaintext password before opening a connection.

## Negotiated request sizes

The mount helper passes optional SMB2/3 size ceilings to the kernel
only when requested. Recovery keeps the original
ceilings across reconnects and applies them separately on each pool member.
Multi-credit transfers use directional limits. Directory queries also respect
MaxTransactSize. Discovery reports raw negotiated values before mount limits.
