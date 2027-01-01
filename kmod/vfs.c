/* SPDX-License-Identifier: BSD-2-Clause
 * SMB client with pooled reads and session-bound writes. No dirty page caching.
 */
#include "x.h"
#include "session.h"
#include "diagnostic.h"
#include <sys/kernel.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/refcount.h>
#include <sys/mbuf.h>
#include <sys/kthread.h>
#include <sys/condvar.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/sx.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/proc.h>
#include <sys/mount.h>
#include <sys/vnode.h>
#include <sys/namei.h>
#include <sys/dirent.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/capsicum.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/sysctl.h>
#include <sys/priv.h>
#include <sys/uio.h>
#include <sys/unistd.h>
#include <sys/hash.h>
#include <sys/rwlock.h>
#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/vm_page.h>
#include <vm/vm_extern.h>
#include <vm/vm_object.h>
#include <vm/vm_pager.h>
#include <vm/pmap.h>
#include <sys/md5.h>
#include <opencrypto/cryptodev.h>

static MALLOC_DEFINE(M_SMBX, "smbxfs", "SMBX mount and vnode state");

/*
 * One policy applies to all mounts. A counter includes an in-progress mount
 * from dialect admission through release_mount. All six dialects are initially
 * enabled.
 */
static struct mtx policy_lock;
MTX_SYSINIT(smbx_policy, &policy_lock, "smbx policy", MTX_DEF);
static unsigned allowed = 63, active[6];
static struct vop_vector x_ops;

/* Half-open ranges are kept in the exact units submitted to SMB.
 * One remote open per vnode and owner keeps locked I/O on the same FileId. */
struct xregion {
	struct xregion *next;
	uint64_t start, end;
	bool exclusive;
};

struct xlock {
	struct xlock *next;
	struct xregion *ranges;
	struct vnode *vp;
	void *owner; /* POSIX process leader or flock file description */
	pid_t pid;
	uint8_t guid[16];
	struct xhandle file;
	char path[MAXPATHLEN];
	uint64_t generation;
	bool flock, writable, persistent, durable, lost;
};

/*
 * Delayed writes hold one exclusive open for a contiguous range. A nonzero
 * error records an uncertain outcome and prevents automatic replay.
 */
struct dirty_extent {
	uint32_t path_hash;
	struct xhandle file;
	uint64_t offset;
	unsigned used;
	int error;
	char path[MAXPATHLEN];
	uint8_t bytes[X_CHUNK];
};

/*
 * Lifetime runs from x_mount through the last vnode flush. The mount sx
 * protects the shared packet, recovery state, locks and caches. Multiplexed
 * I/O uses private packets and has separate queue synchronization. The reader
 * never needs the mount sx to complete a request.
 */
struct recover_state {
	struct xs_bootstrap config;
	struct xs_limits limits;
	uint8_t instance[16];
	struct ucred *cred;
	int fib;
	struct mtx lock;
	struct cv event;
	bool pending, running, stop;
};

struct xmount {
	/* Only the primary owns peers. Membership is immutable after mount. */
	struct xmount *peer[XS_CONNECTIONS - 1];
	unsigned connections, next_peer, index;
	bool ahead_capable;
	unsigned read_kib, read_depth; /* Immutable across reconnects. */
	bool space_initialized; /* Initial VFS_STATFS is part of mount. */
	bool ca;
	struct xs_local local;
	unsigned trace_id;
	struct xs_diagnostic diag;
	char log_path[MNAMELEN]; /* Local mount point, never an SMB filename. */
	struct xs_mux *mux;
	struct dirty_extent *dirty;
	struct xlock *locks;
	struct sx lock;
	/* Order: mount lock, session gate, transmit lock, queue mutex.
	 * Private RPCs need only a shared gate. Never acquire the mount
	 * lock from inside a gated batch. */
	struct sx gate;
	unsigned mode;
	struct socket *so;
	struct recover_state *recover;
	bool counted;
	uint64_t generation;
	unsigned dialect;
	bool dead;
	struct xs_session session;
	crypto_session_t tx, rx;
	/*
	 * body points 120 bytes into packet, leaving room for TCP framing, a
	 * transform and an SMB2 header. Reserve trailing space for a SHA-256
	 * digest.
	 */
	uint8_t *body;
	uint8_t packet[120 + X_MAX + 32];
	uint64_t nonce;
	uint32_t seq, tree, status, chunk;
	bool broken;
	/* One clean window per mount, serialized by lock. */
	struct xhandle cached;
	char cached_path[MAXPATHLEN];
	uint8_t key[16], block[X_CHUNK];
	uint64_t offset;
	unsigned valid;
	bool leasing, read_grant;
};

/*
 * One node per hashed path. staged bridges lookup to open, live tracks an
 * unambiguous active open, and kept belongs to the optional read-lease cache.
 * The cached handle and its readers use a separate lifetime from live.
 */
struct xnode {
	struct live_file *live, *staged;
	struct thread *opener;
	unsigned opens;
	struct xhandle kept;
	unsigned readers;
	int expires;
	bool keep, discard;
	unsigned epoch;
	char path[MAXPATHLEN];
	uint32_t hash;
};

/*
 * Separate mounts can reach the same file through independent TCP sessions.
 * A local write may finish before the reader processes its lease break. Use
 * the existing relative path hash to invalidate speculative reads on return
 * from the write. A collision only discards an unrelated window. Aliases and
 * writes from other machines still rely on the server's lease protocol.
 */
static unsigned write_epochs[4096];

static unsigned
local_write_epoch(uint32_t path_hash)
{
	return atomic_load_acq_int(
	    &write_epochs[path_hash % nitems(write_epochs)]);
}

static void
record_local_write(uint32_t path_hash)
{
	atomic_add_rel_int(&write_epochs[path_hash % nitems(write_epochs)], 1);
}

/*
 * Copy the current mask under policy_lock, then drop the mutex before
 * sysctl_handle_string can sleep. Recheck active dialects when committing a
 * new value so a concurrent mount cannot lose its admission.
 */
static int
policy(SYSCTL_HANDLER_ARGS)
{
	char buf[X_NAMES];
	unsigned mask;
	int error;

	mtx_lock(&policy_lock);
	x_format(allowed, buf);
	mtx_unlock(&policy_lock);
	error = sysctl_handle_string(oidp, buf, sizeof(buf), req);
	if (error || !req->newptr)
		return error;
	error = x_parse(buf, &mask);
	if (error)
		return error;
	mtx_lock(&policy_lock);
	error = x_change(&allowed, mask, active);
	mtx_unlock(&policy_lock);
	return error;
}

SYSCTL_NODE(
    _vfs, OID_AUTO, smbxfs, CTLFLAG_RW | CTLFLAG_MPSAFE, 0, "SMB client");
SYSCTL_PROC(_vfs_smbxfs, OID_AUTO, allowed_dialects,
    CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0, policy, "A",
    "Permitted SMB dialects");

/* Recovery runs in a kernel worker. Publish bounded, global defaults here so
 * existing workers can sample them again at the next disconnect. */
struct recovery_setting {
	unsigned value, min, max;
};
static struct recovery_setting retry_count = { 15, 0, 1000 };
static struct recovery_setting retry_delay = { 1, 1, 300 };
static struct recovery_setting delay_cap = { 10, 1, 300 };
static struct recovery_setting socket_timeout = { 15, 1, 3600 };

static int
recovery_setting_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct recovery_setting *setting = arg1;
	int value = atomic_load_acq_int(&setting->value);
	int error = sysctl_handle_int(oidp, &value, 0, req);
	if (error || !req->newptr)
		return error;
	if (value < 0 || (unsigned)value < setting->min ||
	    (unsigned)value > setting->max)
		return EINVAL;
	atomic_store_rel_int(&setting->value, value);
	return 0;
}

SYSCTL_PROC(_vfs_smbxfs, OID_AUTO, reconnect_retries,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, &retry_count, 0,
    recovery_setting_sysctl, "I", "Additional attempts after connection loss");
SYSCTL_PROC(_vfs_smbxfs, OID_AUTO, reconnect_delay,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, &retry_delay, 0,
    recovery_setting_sysctl, "I", "Initial retry delay in seconds");
SYSCTL_PROC(_vfs_smbxfs, OID_AUTO, reconnect_max_delay,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, &delay_cap, 0,
    recovery_setting_sysctl, "I", "Maximum retry delay in seconds");
SYSCTL_PROC(_vfs_smbxfs, OID_AUTO, socket_timeout,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, &socket_timeout, 0,
    recovery_setting_sysctl, "I", "Send and receive timeout on new sockets");

#include "debug.inc"

/*
 * Transfer exactly n bytes over the connected socket, accounting for partial
 * progress. The owning transport handles framing failures. The serial path
 * marks the mount dead immediately and the multiplexed path fails its pending
 * queue.
 */
static int
transfer(struct xmount *mount, void *data, size_t bytes, enum uio_rw direction)
{
	struct socket *so = mount->so;
	struct iovec vec = { data, bytes };
	struct uio cursor = { .uio_iov = &vec,
		.uio_iovcnt = 1,
		.uio_resid = bytes,
		.uio_segflg = UIO_SYSSPACE,
		.uio_rw = direction,
		.uio_td = curthread };
	while (cursor.uio_resid > 0) {
		ssize_t before = cursor.uio_resid;
		int flags = 0, error;
		if (direction == UIO_WRITE)
			error = sosend(so, NULL, &cursor, NULL, NULL,
			    MSG_NOSIGNAL, curthread);
		else
			error =
			    soreceive(so, NULL, &cursor, NULL, NULL, &flags);
		if (error || cursor.uio_resid >= before) {
			XD(mount, XD_ERROR,
			    "socket write=%d remaining=%jd errno=%d",
			    direction == UIO_WRITE, (intmax_t)cursor.uio_resid,
			    error ? error : ENOTCONN);
			if (!mount->mux)
				mount->dead = true;
			return error ? error : ENOTCONN;
		}
	}
	return 0;
}

static unsigned reconnects;
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, reconnects, CTLFLAG_RD, &reconnects, 0,
    "Authenticated replacement sessions");

/* Signal the mount's worker without waiting for TCP or authentication. */
static void
request_session(struct xmount *mount)
{
	struct recover_state *r = mount->recover;
	if (!r)
		return;
	mtx_lock(&r->lock);
	if (r->running && !r->stop) {
		r->pending = true;
		cv_signal(&r->event);
	}
	mtx_unlock(&r->lock);
}

#include "transport.inc"

static u_int hits, grants, invalidations;
SYSCTL_UINT(
    _vfs_smbxfs, OID_AUTO, cache_hits, CTLFLAG_RD, &hits, 0, "Validated hits");
SYSCTL_UINT(
    _vfs_smbxfs, OID_AUTO, read_leases, CTLFLAG_RD, &grants, 0, "Read grants");
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, invalidations, CTLFLAG_RD, &invalidations, 0,
    "Lost read leases");

/*
 * Build a CREATE in the shared packet under the mount sx. An exclusive staged
 * writer denies sharing. Read-only lease requests use a fresh key. The serial
 * window records its own open here, whereas retained handles are installed by
 * transfer_with_retention after checking the grant.
 */
static int
remote_open(struct xmount *mount, const char *path, struct xhandle *handle,
    unsigned access, unsigned disposition)
{
	bool legacy = mount->dialect == 0;
	unsigned reply_bytes;
	int request_bytes =
	    x_open(mount->body, legacy, path, access, disposition);
	if (request_bytes > 0 && access == 0x100082)
		le32enc(mount->body + 32,
		    0); /* deny competing access while staged */
	if (request_bytes > 0 && disposition == 2 && access == 0x100081)
		le32enc(mount->body + 40, 1);
	bool request_lease = access == 0x81 &&
	    (mount->leasing ||
		(mount->mux && mount->session.leases &&
		    (mount->mode & XS_KEEP)));
	mount->read_grant = false;
	if (request_bytes > 0 && request_lease) {
		mount->broken = false;
		arc4random_buf(mount->key, sizeof(mount->key));
		request_bytes = x_lease(mount->body, request_bytes, mount->key);
	}
	int error = rpc(mount, legacy ? 0xa2 : 5, request_bytes, &reply_bytes);
	if (error)
		return error;
	error = x_opened(mount->body, reply_bytes, legacy, handle);
	if (!error && request_lease &&
	    x_granted(mount->body, reply_bytes, mount->key)) {
		mount->read_grant = true;
		if (mount->leasing) {
			mount->cached = *handle;
			strlcpy(mount->cached_path, path,
			    sizeof(mount->cached_path));
		}
		atomic_add_int(&grants, 1);
	}
	return error;
}

/*
 * Close a shared-packet open with the dialect's native command. The caller
 * remains responsible for detaching any cached reference to it.
 */
static int
remote_close(struct xmount *mount, struct xhandle *handle)
{
	bool legacy = mount->dialect == 0;
	unsigned reply_bytes;
	return rpc(mount, legacy ? 4 : 6, x_close(mount->body, legacy, handle),
	    &reply_bytes);
}

/*
 * Invalidate the serial window before attempting CLOSE. A network failure must
 * not make the old data visible again.
 */
static void
invalidate_read_window(struct xmount *mount)
{
	if (!mount->cached_path[0])
		return;
	mount->valid = 0;
	mount->cached_path[0] = 0;
	(void)remote_close(mount, &mount->cached);
}

static void advance_write(struct uio *, int);
#include "private.inc"
#include "compound.inc"

/* Pin the FileId to its issuing session for its whole lifetime.
 * Metadata, range locks and recovery of locked handles use the primary. */
static struct xmount *
data_peer(struct xmount *mount)
{
	if (mount->connections <= 1)
		return mount;
	unsigned i =
	    atomic_fetchadd_int(&mount->next_peer, 1) % mount->connections;
	return i ? mount->peer[i - 1] : mount;
}

#include "live.inc"
#include "retained.inc"
#include "write_cursor.inc"
#include "cache.inc"
static int fetch_or_create_attributes(
    struct xmount *, const char *, struct xhandle *, int);
#include "locks.inc"

/*
 * Balance the active-open reference first on standard multiplexed mounts.
 * Other modes discard cached state for this vnode and report any delayed write
 * error at close.
 */
static int
x_vclose(struct vop_close_args *ap)
{
	struct xmount *mount = ap->a_vp->v_mount->mnt_data;
	struct xnode *node = ap->a_vp->v_data;
	if (node && mount->mux && !(mount->mode & ~XS_RECOVER) &&
	    ap->a_vp->v_type == VREG && (ap->a_fflag & (FREAD | FWRITE)))
		return live_end(mount, node);
	sx_xlock(&mount->lock);
	forget_handle(mount, node);
	int error = flush_extent(mount);
	if (node && !strcmp(mount->cached_path, node->path))
		invalidate_read_window(mount);
	sx_xunlock(&mount->lock);
	return error;
}

/*
 * Obtain the attributes returned by CREATE without retaining the open. The
 * share root is synthetic. Prefer a related CREATE and CLOSE when available
 * and fall back only before submission.
 */
static int
fetch_or_create_attributes(
    struct xmount *mount, const char *path, struct xhandle *handle, int create)
{
	if (!*path) {
		memset(handle, 0, sizeof(*handle));
		handle->attrs = 16;
		return 0;
	}
	if (mount->mux) {
		bool sent;
		unsigned access =
		    create == 2 ? 0x100081 : (create ? 0x82 : 0x80);
		sx_slock(&mount->gate);
		int error = chain_metadata(mount, path, access, create ? 2 : 1,
		    handle, 0, NULL, 0, &sent);
		if (!sent && !error) {
			error = private_packet(
			    mount, handle, path, access, create ? 2 : 1);
			if (!error)
				error =
				    private_packet(mount, handle, NULL, 0, 0);
		}
		sx_sunlock(&mount->gate);
		return error;
	}
	sx_xlock(&mount->lock);
	int serial_error = flush_extent(mount);
	if (!serial_error)
		serial_error = remote_open(mount, path, handle,
		    create == 2 ? 0x100081 : (create ? 0x82 : 0x80),
		    create ? 2 : 1);
	if (!serial_error)
		serial_error = remote_close(mount, handle);
	sx_xunlock(&mount->lock);
	return serial_error;
}

/*
 * The VFS hash callback returns zero for a match. Compare full names because
 * the hash alone does not identify a path.
 */
static int
compare_path(struct vnode *vp, void *path)
{
	struct xnode *node = vp->v_data;
	return node == NULL || strcmp(node->path, path) != 0;
}

/*
 * Return a locked vnode for the path. An existing entry with a changed type is
 * stale. Another lookup may insert an equivalent vnode during allocation, so
 * accept the winner returned by vfs_hash_insert.
 */
static int
get_path_vnode(
    struct mount *mp, char *path, int type, int flags, struct vnode **result)
{
	uint32_t hash = hash32_str(path, HASHINIT);
	struct vnode *vp;
	struct xnode *node;
	int error = vfs_hash_get(
	    mp, hash, flags, curthread, result, compare_path, path);
	if (error || *result) {
		if (!error && (*result)->v_type != type) {
			vput(*result);
			*result = NULL;
			return ESTALE;
		}
		return error;
	}
	error = getnewvnode("smbxfs", mp, &x_ops, &vp);
	if (error)
		return error;
	node = malloc(sizeof(*node), M_SMBX, M_WAITOK | M_ZERO);
	strlcpy(node->path, path, sizeof(node->path));
	node->hash = hash;
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	vp->v_type = type;
	if (!*path)
		vp->v_vflag |= VV_ROOT;
	error = insmntque(vp, mp);
	if (error) {
		free(node, M_SMBX);
		return error;
	}
	vp->v_data = node;
	error = vfs_hash_insert(
	    vp, hash, flags, curthread, result, compare_path, path);
	if (!error && !*result)
		*result = vp;
	return error;
}

/* The empty share-relative path designates the root directory. */
static int
x_root(struct mount *mp, int flags, struct vnode **out)
{
	return get_path_vnode(mp, "", VDIR, flags, out);
}

/*
 * Reclaim runs after VFS use has drained. Release outstanding remote-handle
 * references while the mount still exists, then unlink the hash entry before
 * freeing its comparison key.
 */
static int
x_reclaim(struct vop_reclaim_args *ap)
{
	struct vnode *vp = ap->a_vp;
	vnode_destroy_vobject(vp);
	if (vp->v_data) {
		struct xmount *mount = vp->v_mount->mnt_data;
		if (mount) {
			sx_xlock(&mount->lock);
			discard_locks(mount, vp);
			if (mount->mode & XS_KEEP)
				forget_handle(mount, vp->v_data);
			sx_xunlock(&mount->lock);
		}
		/* Reclaim runs with the vnode exclusively locked. */
		struct xnode *node = vp->v_data;
		if (mount)
			live_cancel(mount, node);
		if (mount && node->live)
			(void)live_end(mount, node);
		vfs_hash_remove(vp);
		free(vp->v_data, M_SMBX);
		vp->v_data = NULL;
	}
	return 0;
}

/* Callback for vn_vget_ino_gen, which handles vnode lock ordering for '..'. */
static int
parent_get(struct mount *mp, void *path, int flags, struct vnode **vp)
{
	return get_path_vnode(mp, path, VDIR, flags, vp);
}

/* Keep internal paths in UTF-8. Lookup, create and rename must apply
 * the same conversion before constructing any wire request. */
static int
build_child_path(char *path, const char *parent, struct componentname *cn,
    const struct xs_local *local)
{
	size_t used = strlcpy(path, parent, MAXPATHLEN);
	if (used >= MAXPATHLEN - 1)
		return ENAMETOOLONG;
	if (used)
		path[used++] = '\\';
	for (long i = 0; i < cn->cn_namelen; i++) {
		uint8_t byte = cn->cn_nameptr[i];
		if (!byte || byte == '\\' || byte == ':' || byte == '/')
			return EINVAL;
		bool expand = local->latin1 && byte >= 128;
		if (used + 1 + expand >= MAXPATHLEN)
			return ENAMETOOLONG;
		if (expand) {
			path[used++] = 192 | (byte >> 6);
			byte = 128 | (byte & 63);
		}
		path[used++] = byte;
	}
	path[used] = 0;
	return 0;
}

static mode_t
local_mode(const struct xs_local *local, int type)
{
	bool dir = type == VDIR;
	mode_t mode = dir ? 0700 : 0600;
	if (local->everyone)
		mode |= dir ? 0055 : 0044;
	else if (local->group_read)
		mode |= dir ? 0050 : 0040;
	return mode;
}

static int
local_access(struct vnode *vp, accmode_t mode, struct ucred *cred)
{
	struct xmount *mount = vp->v_mount->mnt_data;
	if ((mode & VWRITE) && (vp->v_mount->mnt_flag & MNT_RDONLY))
		return EROFS;
	if (!cred->cr_uid)
		return 0;
	return vaccess(vp->v_type, local_mode(&mount->local, vp->v_type),
	    mount->local.uid, mount->local.gid, mode, cred);
}

/*
 * Resolve one component or create the final entry. Keep separators out of
 * component names and handle parent traversal locally. For a missing final
 * CREATE or RENAME target, EJUSTRETURN lets namei continue with the operation.
 */
static int
lookup_or_create_child(
    struct vnode *dvp, struct componentname *cn, struct vnode **out, int create)
{
	struct mount *mp = dvp->v_mount;
	struct xnode *parent = dvp->v_data;
	struct xhandle handle;
	char path[MAXPATHLEN];
	int error;
	*out = NULL;
	if (dvp->v_type != VDIR)
		return ENOTDIR;
	/* Name-based mutation requires write permission on the parent. */
	bool change = create ||
	    ((cn->cn_flags & ISLASTCN) &&
		(cn->cn_nameiop == DELETE || cn->cn_nameiop == RENAME));
	error = local_access(dvp, VEXEC | (change ? VWRITE : 0), cn->cn_cred);
	if (error)
		return error;
	if (cn->cn_flags & ISDOTDOT) {
		strlcpy(path, parent->path, sizeof(path));
		char *sep = strrchr(path, '\\');
		if (sep)
			*sep = 0;
		else
			path[0] = 0;
		return vn_vget_ino_gen(
		    dvp, parent_get, path, LK_EXCLUSIVE, out);
	}
	if (cn->cn_namelen == 1 && cn->cn_nameptr[0] == '.') {
		vref(dvp);
		*out = dvp;
		return 0;
	}
	struct xmount *mount = mp->mnt_data;
	error = build_child_path(path, parent->path, cn, &mount->local);
	if (error)
		return error;
	unsigned flags = cn->cn_flags;
	unsigned open_rights = ((flags & OPENREAD) ? FREAD : 0) |
	    ((flags & OPENWRITE) ? FWRITE : 0);
	/*
	 * Use the requested access at lookup only when the final component is
	 * being opened. An ordinary metadata lookup must not request file data
	 * rights.
	 */
	bool prepare = mount->mux && !(mount->mode & ~XS_RECOVER) &&
	    open_rights && (flags & ISOPEN) && (flags & ISLASTCN) &&
	    cn->cn_cred->cr_uid == 0 &&
	    (create == 1 ||
		(!create && cn->cn_nameiop == LOOKUP && open_rights == FREAD));
	struct xmount *lane = prepare ? data_peer(mount) : mount;
	if (prepare) {
		unsigned access = 0x80 | ((open_rights & FREAD) ? 1 : 0) |
		    ((open_rights & FWRITE) ? 2 : 0);
		error =
		    private_rpc(lane, &handle, path, access, create ? 2 : 1);
		/* A directory may permit traversal but not FILE_LIST_DIRECTORY.
		 */
		if (!create && (error == EACCES || error == EISDIR))
			prepare = false;
	}
	if (!prepare)
		error =
		    fetch_or_create_attributes(mount, path, &handle, create);
	if (error == ENOENT && !create &&
	    (cn->cn_nameiop == CREATE || cn->cn_nameiop == RENAME) &&
	    (cn->cn_flags & ISLASTCN))
		return (mp->mnt_flag & MNT_RDONLY) ? EROFS : EJUSTRETURN;
	if (error)
		return error;
	error = get_path_vnode(
	    mp, path, handle.attrs & 16 ? VDIR : VREG, LK_EXCLUSIVE, out);
	if (!prepare)
		return error;
	/*
	 * Transfer the open only to a singly referenced, locked regular vnode.
	 * Otherwise release it here, including when vnode allocation failed.
	 */
	if (!error && (*out)->v_type == VREG && vrefcnt(*out) == 1) {
		struct xnode *node = (*out)->v_data;
		live_cancel(mount, node);
		struct live_file *lf =
		    malloc(sizeof(*lf), M_SMBX, M_WAITOK | M_ZERO);
		lf->lane = lane;
		lf->file = handle;
		lf->rights = open_rights;
		refcount_init(&lf->refs, 1);
		node->staged = lf;
		node->opener = curthread;
		return 0;
	}
	int close_error = private_rpc(lane, &handle, NULL, 0, 0);
	if (!error && close_error) {
		vput(*out);
		*out = NULL;
		return close_error;
	}
	return error;
}

static int
x_lookup(struct vop_lookup_args *ap)
{
	return lookup_or_create_child(ap->a_dvp, ap->a_cnp, ap->a_vpp, false);
}

static int
x_create(struct vop_create_args *ap)
{
	if (ap->a_vap->va_type != VREG)
		return EOPNOTSUPP;
	return lookup_or_create_child(ap->a_dvp, ap->a_cnp, ap->a_vpp, true);
}

/*
 * A still-valid read lease may supply attributes. Otherwise fetch a new CREATE
 * response. Ownership, permissions and the path-based file number are local
 * projections. Convert SMB FILETIME ticks from the 1601 epoch.
 */
static int
x_getattr(struct vop_getattr_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct xnode *node = vp->v_data;
	struct vattr *va = ap->a_vap;
	struct xhandle handle;
	struct xmount *mount = vp->v_mount->mnt_data;
	sx_xlock(&mount->lock);
	bool hit = retained_handle_valid(mount, node);
	if (hit) {
		handle = node->kept;
		atomic_add_int(&attr_hits, 1);
	}
	sx_xunlock(&mount->lock);
	int error =
	    hit ? 0 : fetch_or_create_attributes(mount, node->path, &handle, 0);
	if (error)
		return error;
	VATTR_NULL(va);
	va->va_type = vp->v_type;
	va->va_mode = local_mode(&mount->local, vp->v_type);
	va->va_uid = mount->local.uid;
	va->va_gid = mount->local.gid;
	va->va_nlink = 1;
	va->va_fsid = vp->v_mount->mnt_stat.f_fsid.val[0];
	va->va_fileid = node->hash ? node->hash : 1;
	va->va_blocksize = X_CHUNK;
	va->va_bytes = va->va_size = handle.size;
	va->va_flags = va->va_gen = va->va_filerev = 0;
	va->va_mtime.tv_sec = handle.modified ?
	    (int64_t)(handle.modified / 10000000) - 11644473600LL :
	    0;
	va->va_mtime.tv_nsec = (handle.modified % 10000000) * 100;
	va->va_atime = va->va_ctime = va->va_birthtime = va->va_mtime;
	return 0;
}

static int set_remote_file_info(struct vnode *, int, const char *, uint64_t);

/*
 * Only a size change on a writable regular file is supported. Reject combined
 * attribute updates before changing the remote file.
 */
static int
x_setattr(struct vop_setattr_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct vattr *va = ap->a_vap;
	if (vp->v_mount->mnt_flag & MNT_RDONLY)
		return EROFS;
	if (vp->v_type != VREG || va->va_size == (uint64_t)VNOVAL ||
	    va->va_uid != (uid_t)VNOVAL || va->va_gid != (gid_t)VNOVAL ||
	    va->va_mode != (u_short)VNOVAL || va->va_flags != (u_long)VNOVAL ||
	    va->va_atime.tv_sec != VNOVAL || va->va_mtime.tv_sec != VNOVAL)
		return EOPNOTSUPP;
	/* A path-based truncate must obey the same policy as open for write. */
	int error = local_access(vp, VWRITE, ap->a_cred);
	if (error)
		return error;
	return set_remote_file_info(vp, 20, NULL, va->va_size);
}

static int
x_access(struct vop_access_args *ap)
{
	return local_access(ap->a_vp, ap->a_accmode, ap->a_cred);
}

/*
 * Advance offsets without copying bytes. Use this on the original uio only for
 * acknowledged writes, or on a temporary cursor to skip ranges already
 * submitted. Restore the caller's segment type before returning.
 */
static void
advance_write(struct uio *uio, int bytes)
{
	enum uio_seg saved = uio->uio_segflg;
	uio->uio_segflg = UIO_NOCOPY;
	(void)uiomove(NULL, bytes, uio);
	uio->uio_segflg = saved;
}

#include "window.inc"
#include "stream.inc"
#include "ahead.inc"

#include "file_io.inc"

static int
x_read(struct vop_read_args *ap)
{
	struct xmount *mount = ap->a_vp->v_mount->mnt_data;
	struct uio *uio = ap->a_uio;
	ssize_t requested = uio->uio_resid;
	int error = transfer_file_data(ap->a_vp, uio, false);
	XD(mount, XD_RESULT(XD_IO, error),
	    "read requested=%jd done=%jd errno=%d", (intmax_t)requested,
	    (intmax_t)(requested - uio->uio_resid), error);
	return error;
}

/*
 * Path-based append cannot provide atomic append semantics. Only eligible
 * small asynchronous writes may enter the optional delayed extent.
 */
static int
x_write(struct vop_write_args *ap)
{
	if (ap->a_ioflag & IO_APPEND)
		return EOPNOTSUPP;
	struct xmount *mount = ap->a_vp->v_mount->mnt_data;
	struct uio *uio = ap->a_uio;
	int error;
	ssize_t requested = uio->uio_resid;
	if (mount->dirty && uio->uio_resid > 0 &&
	    uio->uio_resid <= mount->chunk && ap->a_vp->v_type == VREG &&
	    uio->uio_offset >= 0 && !(ap->a_ioflag & IO_SYNC) &&
	    !(ap->a_vp->v_mount->mnt_flag & MNT_RDONLY))
		error = stage_extent(mount, ap->a_vp->v_data, uio);
	else
		error = transfer_file_data(ap->a_vp, uio, true);
	/* A failed request may still have changed a prefix on the server. */
	if (requested > 0 && ap->a_vp->v_type == VREG) {
		struct xnode *node = ap->a_vp->v_data;
		record_local_write(node->hash);
	}
	/* The broken pipe is the private TCP transport. Returning EPIPE to
	 * write(2) would deliver SIGPIPE to an ordinary file writer. */
	if (error == EPIPE)
		error = EIO;
	XD(mount, XD_RESULT(XD_IO, error),
	    "write requested=%jd done=%jd errno=%d", (intmax_t)requested,
	    (intmax_t)(requested - uio->uio_resid), error);
	return error;
}

#include "pager.inc"
#include "directory.inc"
#include "mutate.inc"

#include "space.inc"

#include "connect.inc"

static int
replace_session(struct xmount *current, struct xmount *candidate)
{
	int error;
	sx_xlock(&current->lock);
	sx_xlock(&current->gate);
	bool failed = current->mux ? mux_failed(current->mux) : current->dead;
	if (!failed || candidate->dialect != current->dialect ||
	    candidate->session.seal != current->session.seal ||
	    memcmp(
		&candidate->local, &current->local, sizeof(candidate->local)) ||
	    candidate->session.mode != current->session.mode ||
	    timingsafe_bcmp(
		candidate->session.instance, current->session.instance, 16) ||
	    strcmp(candidate->session.unc, current->session.unc)) {
		error = EPERM;
	} else {
		/* Preserve the mount lock and VFS state. Never reuse a
		 * previous session's FileId, credits, nonce or
		 * unconfirmed write. */
		struct socket *previous = current->so;
		current->so = candidate->so;
		candidate->so = previous;
		release_crypto(current);
		current->session = candidate->session;
		current->seq = candidate->seq;
		current->nonce = candidate->nonce;
		current->tree = candidate->tree;
		current->ca = candidate->ca;
		current->chunk = candidate->chunk;
		current->ahead_capable = candidate->ahead_capable;
		current->leasing = candidate->leasing;
		current->cached_path[0] = 0;
		current->valid = 0;
		current->generation++;
		error = init_crypto(current);
		if (!error && current->mux)
			error = mux_restart(current);
		current->dead = (error != 0);
		if (!error)
			resume_locks(current);
		if (!error)
			atomic_add_int(&reconnects, 1);
	}
	mount_event(current, error ? "reconnect" : "reconnected", error);
	XD(current, XD_RESULT(XD_MOUNT, error),
	    "reconnect candidate=%u errno=%d", candidate->trace_id, error);
	sx_xunlock(&current->gate);
	sx_xunlock(&current->lock);
	return error;
}

/* A failed socket is never re-used. The candidate owns only its new
 * connection until the swap, then closes the previous one. */
static int
recover_once(struct xmount *current, bool *retry)
{
	struct xmount *candidate =
	    malloc(sizeof(*candidate), M_SMBX, M_WAITOK | M_ZERO);
	candidate->body = candidate->packet + 120;
	candidate->trace_id = current->trace_id;
	int error = establish(
	    candidate, current->recover, 1u << current->dialect, false, retry);
	if (!error)
		error = replace_session(current, candidate);
	release_crypto(candidate);
	if (candidate->so)
		soclose(candidate->so);
	explicit_bzero(candidate, sizeof(*candidate));
	free(candidate, M_SMBX);
	return error;
}

/* Sleep on a condition variable so unmount interrupts even a long backoff.
 * Connection setup is bounded by the socket timeouts. */
static void
recovery_thread(void *arg)
{
	struct xmount *mount = arg;
	struct recover_state *recovery = mount->recover;
	mtx_lock(&recovery->lock);
	while (!recovery->stop) {
		if (!recovery->pending) {
			cv_wait(&recovery->event, &recovery->lock);
			continue;
		}
		recovery->pending = false;
		unsigned attempts = atomic_load_acq_int(&retry_count.value);
		unsigned cap = atomic_load_acq_int(&delay_cap.value);
		unsigned delay = atomic_load_acq_int(&retry_delay.value);
		if (delay > cap)
			delay = cap;
		for (;;) {
			mtx_unlock(&recovery->lock);
			bool retry;
			int error = recover_once(mount, &retry);
			mtx_lock(&recovery->lock);
			if (!error || recovery->stop)
				break;
			if (!retry || !attempts) {
				mtx_unlock(&recovery->lock);
				mount_event(mount, "recovery", error);
				mtx_lock(&recovery->lock);
				break;
			}
			attempts--;
			(void)cv_timedwait(
			    &recovery->event, &recovery->lock, delay * hz);
			if (recovery->stop)
				break;
			delay = MIN(delay * 2, cap);
		}
	}
	recovery->running = false;
	cv_broadcast(&recovery->event);
	mtx_unlock(&recovery->lock);
	kthread_exit();
}

static void
release_mount(struct xmount *mount)
{
	/* VFS has drained all vnodes, including any borrowed live handles. */
	for (unsigned i = 0; i < XS_CONNECTIONS - 1; i++)
		if (mount->peer[i])
			release_mount(mount->peer[i]);
	struct recover_state *recovery = mount->recover;
	mtx_lock(&policy_lock);
	if (mount->counted)
		active[mount->dialect]--;
	mtx_unlock(&policy_lock);
	mtx_lock(&recovery->lock);
	recovery->stop = true;
	cv_broadcast(&recovery->event);
	while (recovery->running)
		cv_wait(&recovery->event, &recovery->lock);
	mtx_unlock(&recovery->lock);
	discard_locks(mount, NULL);
	if (mount->mux)
		mux_stop(mount->mux);
	release_crypto(mount);
	if (mount->dirty)
		free(mount->dirty, M_SMBX);
	if (mount->so)
		soclose(mount->so);
	crfree(recovery->cred);
	cv_destroy(&recovery->event);
	mtx_destroy(&recovery->lock);
	explicit_bzero(recovery, sizeof(*recovery));
	free(recovery, M_SMBX);
	sx_destroy(&mount->gate);
	sx_destroy(&mount->lock);
	explicit_bzero(mount, sizeof(*mount));
	free(mount, M_SMBX);
}

static struct xmount *
new_lane(void)
{
	struct xmount *mount =
	    malloc(sizeof(*mount), M_SMBX, M_WAITOK | M_ZERO);
	sx_init(&mount->gate, "smbx session");
	sx_init(&mount->lock, "smbx transport");
	struct recover_state *recovery =
	    malloc(sizeof(*recovery), M_SMBX, M_WAITOK | M_ZERO);
	mount->recover = recovery;
	mtx_init(&recovery->lock, "smbx recovery", NULL, MTX_DEF);
	cv_init(&recovery->event, "smbx recover");
	recovery->cred = crhold(curthread->td_ucred);
	recovery->fib = curthread->td_proc->p_fibnum;
	arc4random_buf(recovery->instance, sizeof(recovery->instance));
	mount->body = mount->packet + 120;
	return mount;
}

static int
start_lane(struct xmount *mount)
{
	int error;
	struct recover_state *recovery = mount->recover;
	struct xs_bootstrap *b = &recovery->config;
	unsigned dialect = mount->dialect;
	if (mount->mode & XS_RECOVER) {
		recovery->running = true;
		error = kthread_add(
		    recovery_thread, mount, NULL, NULL, 0, 0, "smbxrec");
		if (error) {
			recovery->running = false;
			return error;
		}
	} else
		explicit_bzero(b, sizeof(*b));
	if (mount->session.seal && mount->session.gcm)
		atomic_add_int(&gcm_sessions, 1);
	/*
	 * Use one socket reader for the standard and retained-handle SMB2/3
	 * paths. The other modes continue to drive the serial transport
	 * themselves.
	 */
	if (dialect && !mount->leasing &&
	    !(mount->mode & ~(XS_KEEP | XS_RECOVER | XS_DURABLE))) {
		error = mux_start(mount);
		if (error) {

			return error;
		}
	}
	return 0;
}

#include "discovery.inc"

/* Check the private bootstrap before taking any network action. */
static int
x_mount(struct mount *mp)
{
	void *option_data, *address;
	int size, error = priv_check(curthread, PRIV_VFS_MOUNT);
	if (error)
		return error;
	if (mp->mnt_flag & MNT_UPDATE)
		return EOPNOTSUPP;
	bool capped = vfs_getopt(mp->mnt_optnew, "bootstrap118", &option_data,
			  &size) == 0;
	if ((!capped &&
		vfs_getopt(
		    mp->mnt_optnew, "bootstrap117", &option_data, &size)) ||
	    size != sizeof(address))
		return EINVAL;
	memcpy(&address, option_data, sizeof(address));
	struct xmount *mount = new_lane();
	struct recover_state *recovery = mount->recover;
	struct xs_bootstrap *config = &recovery->config;
	error = copyin(address, config, sizeof(*config));
	if (error)
		goto fail;
	if (capped) {
		error = EINVAL;
		if (vfs_getopt(
			mp->mnt_optnew, "limits118", &option_data, &size) ||
		    size != sizeof(recovery->limits) || (config->offer & 1))
			goto fail;
		memcpy(
		    &recovery->limits, option_data, sizeof(recovery->limits));
		if ((recovery->limits.read && recovery->limits.read < 4096) ||
		    (recovery->limits.write && recovery->limits.write < 4096) ||
		    (recovery->limits.transact &&
			recovery->limits.transact < 4096))
			goto fail;
		error = 0;
	}
	/* Validate even when nmount is called without the helper. */
	if (config->read_depth > 8 || config->read_kib > 1024 ||
	    config->read_kib % 64) {
		error = EINVAL;
		goto fail;
	}
	mount->read_depth = config->read_depth;
	mount->read_kib = config->read_kib;
	if ((config->connections != 1 && config->connections != 2 &&
		config->connections != XS_CONNECTIONS) ||
	    config->protection > XS_SEAL ||
	    (config->connections > 1 &&
		(config->leases ||
		    (config->mode & ~(XS_RECOVER | XS_DURABLE))))) {
		error = EINVAL;
		goto fail;
	}
	if (config->connections > 1 || config->protection)
		config->offer &= config->protection == XS_SEAL ? 0x38 : 0x3e;
	bool ipv4 = config->peer[1] == AF_INET &&
	    config->peer[0] == sizeof(struct sockaddr_in);
	bool ipv6 = config->peer[1] == AF_INET6 &&
	    config->peer[0] == sizeof(struct sockaddr_in6);
	if ((!ipv4 && !ipv6) || !config->offer || config->offer > 63 ||
	    !config->identity[0] || config->identity[254] ||
	    config->identity[255] || !config->unc[0] ||
	    config->unc[sizeof(config->unc) - 1] ||
	    config->local.uid == UINT32_MAX ||
	    config->local.gid == UINT32_MAX ||
	    ((config->mode & XS_MAP) && (config->mode & XS_DELAY))) {
		error = EINVAL;
		goto fail;
	}
	mtx_lock(&policy_lock);
	unsigned offer = allowed & config->offer;
	mtx_unlock(&policy_lock);
	if (!offer) {
		error = EACCES;
		goto fail;
	}
	save_log_path(mount, mp->mnt_stat.f_mntonname);
	mount->trace_id = atomic_fetchadd_int(&debug_next, 1) + 1;
	mount->body = mount->packet + 120;
	bool retry;
	error = establish(mount, recovery, offer, true, &retry);
	if (error)
		goto fail;
	unsigned dialect = mount->dialect;
	mtx_lock(&policy_lock);
	if (allowed & (1u << dialect)) {
		active[dialect]++;
		mount->counted = true;
	} else
		error = EACCES;
	mtx_unlock(&policy_lock);
	if (error)
		goto fail;
	/* Build the entire pool before publishing it. A partial failure
	 * tears down every socket and worker. Never silently shrink a pool. */
	mount->connections = config->connections;
	for (unsigned i = 1; i < mount->connections; i++) {
		struct xmount *lane = new_lane();
		mount->peer[i - 1] = lane;
		lane->index = i;
		strlcpy(
		    lane->log_path, mount->log_path, sizeof(lane->log_path));
		lane->trace_id = atomic_fetchadd_int(&debug_next, 1) + 1;
		lane->recover->config = *config;
		lane->recover->limits = recovery->limits;
		error = establish(
		    lane, lane->recover, 1u << dialect, false, &retry);
		if (error)
			goto fail;
		if (lane->dialect != dialect ||
		    lane->session.seal != mount->session.seal ||
		    lane->session.gcm != mount->session.gcm) {
			error = EAUTH;
			xs_begin(&lane->diag, "POOL.consistency");
			connection_failure(lane, error);
			goto fail;
		}
		error = start_lane(lane);
		if (error)
			goto fail;
	}
	error = start_lane(mount);
	if (error)
		goto fail;
	if (mount->session.mode & XS_DELAY)
		mount->dirty =
		    malloc(sizeof(*mount->dirty), M_SMBX, M_WAITOK | M_ZERO);
	if (mount->mode & XS_MAP)
		mp->mnt_flag |= MNT_RDONLY;
	XD(mount, XD_MOUNT, "mounted mux=%d chunk=%u", mount->mux != NULL,
	    (unsigned)mount->chunk);
	mp->mnt_data = mount;
	mp->mnt_flag |= MNT_NOSUID | MNT_NOEXEC;
	vfs_getnewfsid(mp);
	vfs_mountedfrom(mp, "smbxfs");
	mount_event(mount, "mounted", 0);
	if (atomic_load_acq_int(&log_mounts))
		printf("smbxfs: mount=%u connections=%u protection=%s\n",
		    mount->trace_id, mount->connections,
		    mount->session.seal ? "seal" : "sign");
	return 0;
fail:
	release_mount(mount);
	return error;
}

/*
 * An ordinary unmount propagates delayed-write failures. A forced unmount may
 * discard that extent. Keep the mount intact if vflush cannot drain the
 * vnodes.
 */
static int
x_unmount(struct mount *mp, int flags)
{
	struct xmount *mount = mp->mnt_data;
	sx_xlock(&mount->lock);
	int error = flush_extent(mount);
	sx_xunlock(&mount->lock);
	XD(mount, XD_RESULT(XD_MOUNT, error), "unmount force=%d flush_errno=%d",
	    !!(flags & MNT_FORCE), error);
	if (error)
		mount_event(mount, "flush", error);
	if (error && !(flags & MNT_FORCE))
		return error;
	error = vflush(mp, 0, (flags & MNT_FORCE) ? FORCECLOSE : 0, curthread);
	XD(mount, XD_RESULT(XD_MOUNT, error), "vflush errno=%d", error);
	mount_event(mount,
	    error ? "unmount" :
		    ((flags & MNT_FORCE) ? "force-unmounted" : "unmounted"),
	    error);
	if (!error) {
		release_mount(mp->mnt_data);
		mp->mnt_data = NULL;
	}
	return error;
}

/*
 * All dialects share this vnode vector and one VFS registration.
 * Protocol-specific behavior is selected by the mount's negotiated session.
 */
static struct vop_vector x_ops = {
	.vop_default = &default_vnodeops,
	.vop_lookup = x_lookup,
	.vop_create = x_create,
	.vop_open = x_vopen,
	.vop_fsync = x_fsync,
	.vop_getpages = x_getpages,
	.vop_advlock = x_advlock,
	.vop_mkdir = x_mkdir,
	.vop_remove = x_remove,
	.vop_rmdir = x_rmdir,
	.vop_rename = x_rename,
	.vop_close = x_vclose,
	.vop_access = x_access,
	.vop_getattr = x_getattr,
	.vop_setattr = x_setattr,
	.vop_read = x_read,
	.vop_write = x_write,
	.vop_readdir = x_readdir,
	.vop_inactive = x_inactive,
	.vop_reclaim = x_reclaim,
};
VFS_VOP_VECTOR_REGISTER(x_ops);

static struct vfsops x_vfs = {
	.vfs_mount = x_mount,
	.vfs_unmount = x_unmount,
	.vfs_root = x_root,
	.vfs_statfs = x_statfs,
};
VFS_SET(x_vfs, smbxfs, VFCF_NETWORK);
MODULE_VERSION(smbxfs, 1);
