<p align="center">
  <img src="docs/smbxfs.png?v=94547686" width="640" alt="SMBxFS for FreeBSD">
</p>

# SMBxFS 1.1.13 — SMB client for FreeBSD

SMBxFS mounts a remote SMB share as a local FreeBSD file system. Applications
can use ordinary paths such as `/smb/backups` with `ls`, `cp`, `dd` or `rsync`.

One kernel module, `smbxfs.ko`, handles SMB1, SMB2 and SMB3. The mount helper
resolves the server name, imports a derived credential and exits. The kernel
manages connections, authentication and recovery.

[Operator guide](docs/smbxfs.md) · [Mount options](docs/mount_smbxfs.8) · [Kernel settings](docs/smbxfs.4) · [Technical guide](docs/TECH.md) · [BSD-2-Clause](LICENSE)

## Build and install

Use the FreeBSD source tree matching the running kernel in `/usr/src`,
FreeBSD make, OpenSSL 3 and libmd. Build the module and helper together
on each target system. Run installation and mount commands as root.

```sh
git clone https://github.com/jcmichot/smbxfs.git
cd smbxfs
make
make check
make install
kldload smbxfs
mkdir -p /smb
```

Installation places the module in `/boot/kernel`, the helper and trace tool
in `/usr/local/bin`, and the manuals in `/usr/local/share/man`.
When upgrading, unmount all SMBxFS shares and unload the previous module
before loading the new one. Installation alone does not reload it.

## Mount a share

```text
mount_smbxfs [options] server share login mountpoint
mount_smbxfs [options] //login@server/share mountpoint
```

For example, mount the share read-only, inspect it and unmount it.

```sh
mount_smbxfs -r -o vers=3.1.1,seal nas.example.org backups alice /smb
df -h /smb
ls -la /smb
umount /smb
```

The same mount using FreeBSD's `mount` command with an explicit helper:

```sh
/sbin/mount -t smbxfs -o mountprog=/usr/local/bin/mount_smbxfs,ro,vers=3.1.1,seal //alice@nas.example.org/backups /smb
```

For the short `mount -t smbxfs` syntax, see the [optional wrapper](docs/smbxfs.md#short-mount-syntax).
The helper prompts for a password unless a matching entry exists in
`/root/.nsmbrc` (root-owned, mode 0600 or 0400). This file contains plaintext
secrets. Keep it out of source control and diagnostic reports.
Host and login matching ignores case, including any domain prefix.
Passwords retain their original case. Keep one password per host and login.

### Common options

| Option | Effect |
|---|---|
| `-r` or `-o ro` | Read-only mount. |
| `-o vers=auto` | Negotiate the highest permitted dialect. SMB1 is allowed by default. |
| `-o vers=3.1.1` | Require this dialect without fallback. Also accepts 1.0, 2.0.2, 2.1, 3.0 and 3.0.2. |
| `-o sign` | Sign SMB2/3 traffic. File contents remain visible on the network. |
| `-o seal` | Require SMB3 encryption, the SMB3 default. Choose either `sign` or `seal`. |
| `-o connections=4` | Use 1 (default), 2 or 4 independent TCP sessions for SMB2/3 reads. |
| `-o public` | Allow all local users to read and traverse the share using the mount identity. |
| `-o uid=1001,gid=1002,charset=UTF-8` | Set local ownership and filename encoding. |
| `-N` | Disable automatic in-kernel recovery for this mount. |

### Tune sequential reads

```sh
mount_smbxfs -r -o connections=4,vers=3.1.1,seal,readahead_kib=512,readahead_depth=3 nas.example.org backups alice /smb
```

With a read lease on a read-only SMB 2.1 or later mount, the client can
fetch upcoming ranges of a single file across several sessions. Writes
stay on the first session. This pool uses independent sessions and does
not implement SMB Multichannel.

| Mount option | Range | Inherited sysctl | Default |
|---|---|---|---:|
| `readahead_kib` | 64–1024 KiB in steps of 64 | `vfs.smbxfs.readahead_kib` | 256 |
| `readahead_depth` | 1–8 requests per connection | `vfs.smbxfs.readahead_depth` | 4 |

Each explicit value stays fixed until unmount. An omitted value follows
its sysctl when a new read window opens. Reopen the file after changing
the defaults. Server limits, available credits and the global memory
budget can reduce the effective window.

## Field measurements

### Orange Pi 5+ running Samba on FreeBSD over Gigabit Ethernet

The project maintainer measured sequential reads of a large file with
`dd` on an Intel N97 client and an Orange Pi 5+ running Samba on FreeBSD.
Both mounts used SMB 3.1.1 and four connections on the same 1 Gbit/s link.

| Protection | Read throughput | Equivalent payload rate |
|---|---:|---:|
| Signed (`sign`) | **115 MB/s** | 920 Mbit/s |
| Encrypted (`seal`) | **61 MB/s** | 488 Mbit/s |

The signed transfer reached 92% of the nominal link rate. These are
observations from this hardware, not release-specific performance guarantees.
Use encryption when file contents must remain confidential.

The two mount commands used for the measurements are shown below.
Unmount the first share before running the second command.

```sh
./mount_smbxfs -r -o connections=4,vers=3.1.1,sign 192.168.78.254 dd8t SHARE /smb
```

```sh
./mount_smbxfs -r -o connections=4,vers=3.1.1,seal 192.168.78.254 dd8t SHARE /smb
```

To compare settings locally, read the same large file after each mount.
The following example uses a 1 MiB block size.

```sh
dd if=/smb/large-file of=/dev/null bs=1m
```

### Freebox Ultra with SMBxFS 1.1.10

The project maintainer measured read throughput on two Intel clients
using the Freebox Ultra as the SMB server. Both clients used SMB 3.1.1
with signing and four connections.

| Client CPU | Server | Read throughput | Equivalent payload rate |
|---|---|---:|---:|
| Intel N97 | Freebox Ultra | **94 MB/s** | 752 Mbit/s |
| Intel Core i7 | Freebox Ultra | **103 MB/s** | 824 Mbit/s |

The share was mounted read/write for these read measurements.

```sh
mount_smbxfs -o connections=4,vers=3.1.1,sign 192.168.1.254 'Disque dur 1' freebox /freebox
```

## File locking

Multiple processes can lock different files or independent byte ranges
on one mount. Shared readers can overlap. Use `fcntl(2)` for byte ranges
or `flock(2)` for whole files. Byte ranges can be relative to the start,
current offset or end of the file (`SEEK_SET`, `SEEK_CUR`, `SEEK_END`). The default global limit is 4096 tracked
ranges. Delayed writes (`-W`) disable locking. See the [locking guide](docs/smbxfs.md#file-locking)
for ownership, remote queries and recovery limits.

## Logs and troubleshooting

```sh
dmesg -a | grep 'smbxfs: .*dialect=SMB'
sysctl vfs.smbxfs
```

Example events for a single mount:

```text
smbxfs: mounted dialect=SMB3.1.1 mount=11 path=/smb
smbxfs: unmounted dialect=SMB3.1.1 mount=11 path=/smb
```

Event logging defaults to `vfs.smbxfs.log_mounts=1`. Set it to 0 to hide
local mount paths. Detailed tracing is off by default (`vfs.smbxfs.debug=0`).
Run `smbxfs-trace 3` as root and reproduce the issue in another terminal.
Review the report before sharing it.

## Compatibility and limits

Each mount uses one remote identity. Kerberos, DFS, complete ACL handling
and atomic append are unavailable. Recovery cannot safely replay an
interrupted write. A forced unmount may discard buffered data. Test with
disposable files before relying on a workload.

See [recovery and lock limitations](docs/TECH.md#disconnects-recovery-and-locks), [tests](docs/tests/README.md), [dependencies](docs/DEPENDENCIES.md),
[contributors](docs/AUTHORS) and [third-party notices](docs/THIRD_PARTY_NOTICES).
