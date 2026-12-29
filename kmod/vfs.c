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
	int e = sysctl_handle_int(oidp, &value, 0, req);
	if (e || !req->newptr)
		return e;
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
transfer(struct xmount *m, void *data, size_t n, enum uio_rw direction)
{
	struct socket *so = m->so;
	struct iovec vec = { data, n };
	struct uio u = { .uio_iov = &vec,
		.uio_iovcnt = 1,
		.uio_resid = n,
		.uio_segflg = UIO_SYSSPACE,
		.uio_rw = direction,
		.uio_td = curthread };
	while (u.uio_resid > 0) {
		ssize_t before = u.uio_resid;
		int flags = 0, e;
		if (direction == UIO_WRITE)
			e = sosend(
			    so, NULL, &u, NULL, NULL, MSG_NOSIGNAL, curthread);
		else
			e = soreceive(so, NULL, &u, NULL, NULL, &flags);
		if (e || u.uio_resid >= before) {
			XD(m, XD_ERROR,
			    "socket write=%d remaining=%jd errno=%d",
			    direction == UIO_WRITE, (intmax_t)u.uio_resid,
			    e ? e : ENOTCONN);
			if (!m->mux)
				m->dead = true;
			return e ? e : ENOTCONN;
		}
	}
	return 0;
}

static unsigned reconnects;
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, reconnects, CTLFLAG_RD, &reconnects, 0,
    "Authenticated replacement sessions");

/* Signal the mount's worker without waiting for TCP or authentication. */
static void
request_session(struct xmount *m)
{
	struct recover_state *r = m->recover;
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
 * data_io after checking the grant.
 */
static int
remote_open(struct xmount *m, const char *path, struct xhandle *f,
    unsigned access, unsigned disp)
{
	bool old = m->dialect == 0;
	unsigned len;
	int n = x_open(m->body, old, path, access, disp);
	if (n > 0 && access == 0x100082)
		le32enc(
		    m->body + 32, 0); /* deny competing access while staged */
	if (n > 0 && disp == 2 && access == 0x100081)
		le32enc(m->body + 40, 1);
	bool request = access == 0x81 &&
	    (m->leasing ||
		(m->mux && m->session.leases && (m->mode & XS_KEEP)));
	m->read_grant = false;
	if (n > 0 && request) {
		m->broken = false;
		arc4random_buf(m->key, sizeof(m->key));
		n = x_lease(m->body, n, m->key);
	}
	int e = rpc(m, old ? 0xa2 : 5, n, &len);
	if (!e && request && x_granted(m->body, len, m->key) &&
	    !x_opened(m->body, len, 0, f)) {
		m->read_grant = true;
		if (m->leasing) {
			m->cached = *f;
			strlcpy(m->cached_path, path, sizeof(m->cached_path));
		}
		atomic_add_int(&grants, 1);
	}
	return e ? e : x_opened(m->body, len, old, f);
}

/*
 * Close a shared-packet open with the dialect's native command. The caller
 * remains responsible for detaching any cached reference to it.
 */
static int
remote_close(struct xmount *m, struct xhandle *f)
{
	bool old = m->dialect == 0;
	unsigned len;
	return rpc(m, old ? 4 : 6, x_close(m->body, old, f), &len);
}

/*
 * Invalidate the serial window before attempting CLOSE. A network failure must
 * not make the old data visible again.
 */
static void
drop_window(struct xmount *m)
{
	if (!m->cached_path[0])
		return;
	m->valid = 0;
	m->cached_path[0] = 0;
	(void)remote_close(m, &m->cached);
}

static void advance_write(struct uio *, int);
#include "private.inc"
#include "compound.inc"
/* Pin the FileId to its issuing session for its whole lifetime.
 * Metadata, range locks and recovery of locked handles use the primary. */
static struct xmount *
data_peer(struct xmount *m)
{
	if (m->connections <= 1)
		return m;
	unsigned i = atomic_fetchadd_int(&m->next_peer, 1) % m->connections;
	return i ? m->peer[i - 1] : m;
}

#include "live.inc"
#include "retained.inc"
#include "cache.inc"
static int metadata(struct xmount *, const char *, struct xhandle *, int);
#include "locks.inc"

/*
 * Balance the active-open reference first on standard multiplexed mounts.
 * Other modes discard cached state for this vnode and report any delayed write
 * error at close.
 */
static int
x_vclose(struct vop_close_args *ap)
{
	struct xmount *m = ap->a_vp->v_mount->mnt_data;
	struct xnode *node = ap->a_vp->v_data;
	if (node && m->mux && !(m->mode & ~XS_RECOVER) &&
	    ap->a_vp->v_type == VREG && (ap->a_fflag & (FREAD | FWRITE)))
		return live_end(m, node);
	sx_xlock(&m->lock);
	forget_handle(m, node);
	int error = flush_extent(m);
	if (node && !strcmp(m->cached_path, node->path))
		drop_window(m);
	sx_xunlock(&m->lock);
	return error;
}

/*
 * Obtain the attributes returned by CREATE without retaining the open. The
 * share root is synthetic. Prefer a related CREATE and CLOSE when available
 * and fall back only before submission.
 */
static int
metadata(struct xmount *m, const char *path, struct xhandle *f, int create)
{
	if (!*path) {
		memset(f, 0, sizeof(*f));
		f->attrs = 16;
		return 0;
	}
	if (m->mux) {
		bool sent;
		unsigned access =
		    create == 2 ? 0x100081 : (create ? 0x82 : 0x80);
		sx_slock(&m->gate);
		int error = chain_metadata(
		    m, path, access, create ? 2 : 1, f, 0, NULL, 0, &sent);
		if (!sent && !error) {
			error =
			    private_packet(m, f, path, access, create ? 2 : 1);
			if (!error)
				error = private_packet(m, f, NULL, 0, 0);
		}
		sx_sunlock(&m->gate);
		return error;
	}
	sx_xlock(&m->lock);
	int e = flush_extent(m);
	if (!e)
		e = remote_open(m, path, f,
		    create == 2 ? 0x100081 : (create ? 0x82 : 0x80),
		    create ? 2 : 1);
	if (!e)
		e = remote_close(m, f);
	sx_xunlock(&m->lock);
	return e;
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
node_get(struct mount *mp, char *path, int type, int flags, struct vnode **out)
{
	uint32_t hash = hash32_str(path, HASHINIT);
	struct vnode *vp;
	struct xnode *node;
	int e =
	    vfs_hash_get(mp, hash, flags, curthread, out, compare_path, path);
	if (e || *out) {
		if (!e && (*out)->v_type != type) {
			vput(*out);
			*out = NULL;
			return ESTALE;
		}
		return e;
	}
	e = getnewvnode("smbxfs", mp, &x_ops, &vp);
	if (e)
		return e;
	node = malloc(sizeof(*node), M_SMBX, M_WAITOK | M_ZERO);
	strlcpy(node->path, path, sizeof(node->path));
	node->hash = hash;
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	vp->v_type = type;
	if (!*path)
		vp->v_vflag |= VV_ROOT;
	e = insmntque(vp, mp);
	if (e) {
		free(node, M_SMBX);
		return e;
	}
	vp->v_data = node;
	e = vfs_hash_insert(
	    vp, hash, flags, curthread, out, compare_path, path);
	if (!e && !*out)
		*out = vp;
	return e;
}

/* The empty share-relative path designates the root directory. */
static int
x_root(struct mount *mp, int flags, struct vnode **out)
{
	return node_get(mp, "", VDIR, flags, out);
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
		struct xmount *m = vp->v_mount->mnt_data;
		if (m) {
			sx_xlock(&m->lock);
			discard_locks(m, vp);
			sx_xunlock(&m->lock);
		}
		if (m && (m->mode & XS_KEEP)) {
			sx_xlock(&m->lock);
			forget_handle(m, vp->v_data);
			sx_xunlock(&m->lock);
		}
		/* Reclaim runs with the vnode exclusively locked. */
		struct xnode *node = vp->v_data;
		if (m)
			live_cancel(m, node);
		if (m && node->live)
			(void)live_end(m, node);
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
	return node_get(mp, path, VDIR, flags, vp);
}

/* Keep internal paths in UTF-8. Lookup, create and rename must apply
 * the same conversion before constructing any wire request. */
static int
component_path(char *path, const char *parent, struct componentname *cn,
    const struct xs_local *local)
{
	size_t n = strlcpy(path, parent, MAXPATHLEN);
	if (n >= MAXPATHLEN - 1)
		return ENAMETOOLONG;
	if (n)
		path[n++] = '\\';
	for (long i = 0; i < cn->cn_namelen; i++) {
		uint8_t c = cn->cn_nameptr[i];
		if (!c || c == '\\' || c == ':' || c == '/')
			return EINVAL;
		bool expand = local->latin1 && c >= 128;
		if (n + 1 + expand >= MAXPATHLEN)
			return ENAMETOOLONG;
		if (expand) {
			path[n++] = 192 | (c >> 6);
			c = 128 | (c & 63);
		}
		path[n++] = c;
	}
	path[n] = 0;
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
	struct xmount *m = vp->v_mount->mnt_data;
	if ((mode & VWRITE) && (vp->v_mount->mnt_flag & MNT_RDONLY))
		return EROFS;
	if (!cred->cr_uid)
		return 0;
	return vaccess(vp->v_type, local_mode(&m->local, vp->v_type),
	    m->local.uid, m->local.gid, mode, cred);
}

/*
 * Resolve one component or create the final entry. Keep separators out of
 * component names and handle parent traversal locally. For a missing final
 * CREATE or RENAME target, EJUSTRETURN lets namei continue with the operation.
 */
static int
child(
    struct vnode *dvp, struct componentname *cn, struct vnode **out, int create)
{
	struct mount *mp = dvp->v_mount;
	struct xnode *parent = dvp->v_data;
	struct xhandle f;
	char path[MAXPATHLEN];
	int e;
	*out = NULL;
	if (dvp->v_type != VDIR)
		return ENOTDIR;
	/* Name-based mutation requires write permission on the parent. */
	bool change = create ||
	    ((cn->cn_flags & ISLASTCN) &&
		(cn->cn_nameiop == DELETE || cn->cn_nameiop == RENAME));
	e = local_access(dvp, VEXEC | (change ? VWRITE : 0), cn->cn_cred);
	if (e)
		return e;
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
	struct xmount *m = mp->mnt_data;
	e = component_path(path, parent->path, cn, &m->local);
	if (e)
		return e;
	unsigned flags = cn->cn_flags;
	unsigned rw = ((flags & OPENREAD) ? FREAD : 0) |
	    ((flags & OPENWRITE) ? FWRITE : 0);
	/*
	 * Use the requested access at lookup only when the final component is
	 * being opened. An ordinary metadata lookup must not request file data
	 * rights.
	 */
	bool prepare = m->mux && !(m->mode & ~XS_RECOVER) && rw &&
	    (flags & ISOPEN) && (flags & ISLASTCN) &&
	    cn->cn_cred->cr_uid == 0 &&
	    (create == 1 ||
		(!create && cn->cn_nameiop == LOOKUP && rw == FREAD));
	struct xmount *lane = prepare ? data_peer(m) : m;
	if (prepare) {
		unsigned access =
		    0x80 | ((rw & FREAD) ? 1 : 0) | ((rw & FWRITE) ? 2 : 0);
		e = private_rpc(lane, &f, path, access, create ? 2 : 1);
		/* A directory may permit traversal but not FILE_LIST_DIRECTORY.
		 */
		if (!create && (e == EACCES || e == EISDIR))
			prepare = false;
	}
	if (!prepare)
		e = metadata(m, path, &f, create);
	if (e == ENOENT && !create &&
	    (cn->cn_nameiop == CREATE || cn->cn_nameiop == RENAME) &&
	    (cn->cn_flags & ISLASTCN))
		return (mp->mnt_flag & MNT_RDONLY) ? EROFS : EJUSTRETURN;
	if (e)
		return e;
	e = node_get(mp, path, f.attrs & 16 ? VDIR : VREG, LK_EXCLUSIVE, out);
	if (!prepare)
		return e;
	/*
	 * Transfer the open only to a singly referenced, locked regular vnode.
	 * Otherwise release it here, including when vnode allocation failed.
	 */
	if (!e && (*out)->v_type == VREG && vrefcnt(*out) == 1) {
		struct xnode *node = (*out)->v_data;
		live_cancel(m, node);
		struct live_file *lf = malloc(sizeof(*lf), M_SMBX, M_WAITOK | M_ZERO);
		lf->lane = lane;
		lf->file = f;
		lf->rights = rw;
		refcount_init(&lf->refs, 1);
		node->staged = lf;
		node->opener = curthread;
		return 0;
	}
	int ce = private_rpc(lane, &f, NULL, 0, 0);
	if (!e && ce) {
		vput(*out);
		*out = NULL;
		return ce;
	}
	return e;
}

static int
x_lookup(struct vop_lookup_args *ap)
{
	return child(ap->a_dvp, ap->a_cnp, ap->a_vpp, false);
}

static int
x_create(struct vop_create_args *ap)
{
	if (ap->a_vap->va_type != VREG)
		return EOPNOTSUPP;
	return child(ap->a_dvp, ap->a_cnp, ap->a_vpp, true);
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
	struct xhandle f;
	struct xmount *m = vp->v_mount->mnt_data;
	sx_xlock(&m->lock);
	bool hit = fresh(m, node);
	if (hit) {
		f = node->kept;
		atomic_add_int(&attr_hits, 1);
	}
	sx_xunlock(&m->lock);
	int e = hit ? 0 : metadata(m, node->path, &f, 0);
	if (e)
		return e;
	VATTR_NULL(va);
	va->va_type = vp->v_type;
	va->va_mode = local_mode(&m->local, vp->v_type);
	va->va_uid = m->local.uid;
	va->va_gid = m->local.gid;
	va->va_nlink = 1;
	va->va_fsid = vp->v_mount->mnt_stat.f_fsid.val[0];
	va->va_fileid = node->hash ? node->hash : 1;
	va->va_blocksize = X_CHUNK;
	va->va_bytes = va->va_size = f.size;
	va->va_flags = va->va_gen = va->va_filerev = 0;
	va->va_mtime.tv_sec =
	    f.modified ? (int64_t)(f.modified / 10000000) - 11644473600LL : 0;
	va->va_mtime.tv_nsec = (f.modified % 10000000) * 100;
	va->va_atime = va->va_ctime = va->va_birthtime = va->va_mtime;
	return 0;
}

static int change_file(struct vnode *, int, const char *, uint64_t);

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
	return change_file(vp, 20, NULL, va->va_size);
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
advance_write(struct uio *u, int n)
{
	enum uio_seg saved = u->uio_segflg;
	u->uio_segflg = UIO_NOCOPY;
	(void)uiomove(NULL, n, u);
	u->uio_segflg = saved;
}

#include "window.inc"
#include "stream.inc"
#include "ahead.inc"

/*
 * Select a data path while holding the mount sx. The optional serial window is
 * checked first. Multiplexed operations can release the sx once the FileId
 * lifetime is secured. A lock owner must keep using the exact server handle
 * that owns the range.
 */
static int
data_io(struct vnode *vp, struct uio *u, bool wr)
{
	struct xnode *node = vp->v_data;
	struct xmount *m = vp->v_mount->mnt_data;
	struct xhandle f;
	bool old = m->dialect == 0;
	unsigned len, start, want;
	int e, n;
	if (vp->v_type != VREG || u->uio_offset < 0)
		return EINVAL;
	if (wr && (vp->v_mount->mnt_flag & MNT_RDONLY))
		return EROFS;
	sx_xlock(&m->lock);
	if ((e = flush_extent(m)))
		goto done;
	if (!wr && !m->locks && m->valid &&
	    !strcmp(node->path, m->cached_path) &&
	    (uint64_t)u->uio_offset >= m->offset &&
	    (uint64_t)u->uio_offset - m->offset < m->valid) {
		/* Order reuse after a signed echo and any pending lease break.
		 */
		memcpy(m->body, m->key, 16);
		e = rpc(m, X_VALIDATE, 16, &len);
		if (!e && len == 1 && m->body[0] == 1) {
			unsigned skip = (uint64_t)u->uio_offset - m->offset;
			unsigned avail = m->valid - skip;
			if (u->uio_resid <= avail ||
			    m->offset + m->valid == m->cached.size) {
				atomic_add_int(&hits, 1);
				e = uiomove(m->block + skip,
				    MIN(avail, u->uio_resid), u);
				goto done;
			}
		} else {
			atomic_add_int(&invalidations, 1);
		}
	}
	drop_window(m);
	struct xlock *held = io_lock(m, vp, wr);
	/*
	 * Borrow the active handle across the unlocked operation. With
	 * overlapping opens the vnode no longer identifies a unique handle, so
	 * open and close a private one for this call.
	 */
	if (m->mux && !held && !(m->mode & XS_KEEP)) {
		struct live_file *lf = node->live;
		if (lf && (lf->rights & (wr ? FWRITE : FREAD))) {
			refcount_acquire(&lf->refs);
			sx_xunlock(&m->lock);
			atomic_add_int(wr ? &live_writes : &live_reads, 1);
			/* The CREATE length may predate a truncate or remote
			 * write. Only a separate verified lease allows retaining
			 * data across calls. Ordinary reads determine EOF. */
			f = lf->file;
			f.size = INT64_MAX;
			if (!wr && lf->rights == FREAD &&
			    (vp->v_mount->mnt_flag & MNT_RDONLY) &&
			    ahead_read(m, lf, node->path, u, &e)) {
				/* The sequential window supplied this read. */
			} else if (!wr && lf->rights == FREAD && m->connections > 1 &&
			    u->uio_resid >= (ssize_t)(m->connections * X_CHUNK) &&
			    stripe_ready(m, lf, node->path))
				e = stripe_read(m, lf, u);
			else
				e = stream_io(lf->lane, &f, u, wr);
			int ce = live_drop(m, lf);
			return e ? e : ce;
		}
		sx_xunlock(&m->lock);
		/* Overlapping opens have no stable descriptor identity.
		 * Keep this private OPEN, I/O and CLOSE on the same lane. */
		m = data_peer(m);
		e = private_rpc(m, &f, node->path, wr ? 0x82 : 0x81, 1);
		if (e)
			return e;
		e = stream_io(m, &f, u, wr);
		int ce = private_rpc(m, &f, NULL, 0, 0);
		return e ? e : ce;
	}
	if (m->mux && !held) {
		bool cache = !wr && (m->mode & XS_KEEP) && !m->locks;
		bool reuse = cache && fresh(m, node);
		if (!reuse)
			forget_handle(m, node);
		unsigned epoch = atomic_load_acq_int(&m->mux->epoch);
		if (reuse) {
			f = node->kept;
			atomic_add_int(&kept_hits, 1);
		} else {
			e = remote_open(m, node->path, &f, wr ? 0x82 : 0x81, 1);
			if (e)
				goto done;
			if (cache && !node->keep && m->read_grant) {
				node->epoch = epoch;
				node->kept = f;
				node->expires =
				    (unsigned)ticks + MAX(hz / 10, 1);
				node->keep = true;
				reuse = true;
			}
		}
		/*
		 * Pin the retained handle until this stream has drained.
		 * Invalidation while readers are active sets discard and defers
		 * CLOSE.
		 */
		if (reuse)
			node->readers++;
		f.generation = m->generation;
		sx_xunlock(&m->lock);
		e = stream_io(m, &f, u, wr);
		sx_xlock(&m->lock);
		if (reuse) {
			node->readers--;
			if (e || node->discard)
				forget_handle(m, node);
		} else {
			int ce = remote_close(m, &f);
			if (!e)
				e = ce;
		}
		goto done;
	}
	/*
	 * Use the mount's serial scratch buffer for locked I/O even when the
	 * receive thread routes its responses. Never substitute a reopened
	 * pathname after a failed reconnect.
	 */
	if (held) {
		if (held->lost || held->generation != m->generation) {
			e = ESTALE;
			goto done;
		}
		f = held->file;
		e = 0;
	} else
		e = remote_open(m, node->path, &f, wr ? 0x82 : 0x81, 1);
	if (e)
		goto done;
	/*
	 * The serial burst path owns the socket until all replies are drained.
	 * SMB1, range locks and an active lease window use the single-request
	 * loop.
	 */
	if (!old && !held && !m->cached_path[0] && u->uio_resid > m->chunk) {
		e = window_io(m, &f, u, wr);
		int close_error = remote_close(m, &f);
		if (!e)
			e = close_error;
		goto done;
	}
	while (u->uio_resid > 0) {
		want = MIN(u->uio_resid, m->chunk);
		if (!wr) {
			if ((uint64_t)u->uio_offset >= f.size)
				break;
			if (m->cached_path[0])
				want = m->chunk;
			want = MIN(want, f.size - u->uio_offset);
		}
		n = x_io(m->body, old, &f, wr, u->uio_offset, want);
		if (n < 0) {
			e = -n;
			break;
		}
		if (wr) {
			/* Advance the original uio only after server
			 * acknowledgement. */
			struct uio *copy = cloneuio(u);
			e = uiomove(m->body + n, want, copy);
			freeuio(copy);
			if (e)
				break;
			n += want;
		}
		e = rpc(m, old ? (wr ? 0x2f : 0x2e) : (wr ? 9 : 8), n, &len);
		if (e)
			break;
		n = x_done(m->body, len, old, wr, want, &start);
		if (n <= 0) {
			e = n < 0 ? -n : (wr ? EIO : 0);
			break;
		}
		if (wr) {
			advance_write(u, n);
			if (held && (uint64_t)u->uio_offset > held->file.size)
				held->file.size = u->uio_offset;
		} else {
			if (m->cached_path[0]) {
				memcpy(m->block, m->body + start, n);
				m->offset = u->uio_offset;
				m->valid = n;
			}
			e = uiomove(m->body + start, MIN(n, u->uio_resid), u);
			if (e)
				break;
		}
	}
	if (m->cached_path[0]) {
		if (e)
			drop_window(m);
		goto done;
	}
	int ce = held ? 0 : remote_close(m, &f);
	if (!e)
		e = ce;
done:
	sx_xunlock(&m->lock);
	return e;
}

static int
x_read(struct vop_read_args *ap)
{
	struct xmount *m = ap->a_vp->v_mount->mnt_data;
	struct uio *u = ap->a_uio;
	ssize_t n = u->uio_resid;
	int e = data_io(ap->a_vp, u, false);
	XD(m, XD_RESULT(XD_IO, e), "read requested=%jd done=%jd errno=%d",
	    (intmax_t)n, (intmax_t)(n - u->uio_resid), e);
	return e;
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
	struct xmount *m = ap->a_vp->v_mount->mnt_data;
	struct uio *u = ap->a_uio;
	int e;
	ssize_t n = u->uio_resid;
	if (m->dirty && u->uio_resid > 0 && u->uio_resid <= m->chunk &&
	    ap->a_vp->v_type == VREG && u->uio_offset >= 0 &&
	    !(ap->a_ioflag & IO_SYNC) &&
	    !(ap->a_vp->v_mount->mnt_flag & MNT_RDONLY))
		e = stage_extent(m, ap->a_vp->v_data, u);
	else
		e = data_io(ap->a_vp, u, true);
	/* The broken pipe is the private TCP transport. Returning EPIPE to
	 * write(2) would deliver SIGPIPE to an ordinary file writer. */
	if (e == EPIPE)
		e = EIO;
	XD(m, XD_RESULT(XD_IO, e), "write requested=%jd done=%jd errno=%d",
	    (intmax_t)n, (intmax_t)(n - u->uio_resid), e);
	return e;
}

#include "pager.inc"
#include "directory.inc"
#include "mutate.inc"

#include "space.inc"

#include "connect.inc"

static int
install_session(struct xmount *old, struct xmount *m)
{
	int e;
		sx_xlock(&old->lock);
		sx_xlock(&old->gate);
		bool failed = old->mux ? mux_failed(old->mux) : old->dead;
		if (!failed || m->dialect != old->dialect ||
		    m->session.seal != old->session.seal ||
		    memcmp(&m->local, &old->local, sizeof(m->local)) ||
		    m->session.mode != old->session.mode ||
		    timingsafe_bcmp(
			m->session.instance, old->session.instance, 16) ||
		    strcmp(m->session.unc, old->session.unc)) {
			e = EPERM;
		} else {
			/* Preserve the mount lock and VFS state. Never reuse a
			 * previous session's FileId, credits, nonce or
			 * unconfirmed write. */
			struct socket *previous = old->so;
			old->so = m->so;
			m->so = previous;
			release_crypto(old);
			old->session = m->session;
			old->seq = m->seq;
			old->nonce = m->nonce;
			old->tree = m->tree;
			old->ca = m->ca;
			old->chunk = m->chunk;
			old->ahead_capable = m->ahead_capable;
			old->leasing = m->leasing;
			old->cached_path[0] = 0;
			old->valid = 0;
			old->generation++;
			e = init_crypto(old);
			if (!e && old->mux)
				e = mux_restart(old);
			old->dead = (e != 0);
			if (!e)
				resume_locks(old);
			if (!e)
				atomic_add_int(&reconnects, 1);
		}
		mount_event(old, e ? "reconnect" : "reconnected", e);
		XD(old, XD_RESULT(XD_MOUNT, e),
		    "reconnect candidate=%u errno=%d", m->trace_id, e);
		sx_xunlock(&old->gate);
		sx_xunlock(&old->lock);
	return e;
}

/* A failed socket is never re-used. The candidate owns only its new
 * connection until the swap, then closes the previous one. */
static int
recover_once(struct xmount *old, bool *retry)
{
	struct xmount *m = malloc(sizeof(*m), M_SMBX, M_WAITOK | M_ZERO);
	m->body = m->packet + 120;
	m->trace_id = old->trace_id;
	int e = establish(m, old->recover, 1u << old->dialect, false, retry);
	if (!e)
		e = install_session(old, m);
	release_crypto(m);
	if (m->so)
		soclose(m->so);
	explicit_bzero(m, sizeof(*m));
	free(m, M_SMBX);
	return e;
}

/* Sleep on a condition variable so unmount interrupts even a long backoff.
 * Connection setup is bounded by the socket timeouts. */
static void
recovery_thread(void *arg)
{
	struct xmount *m = arg;
	struct recover_state *r = m->recover;
	mtx_lock(&r->lock);
	while (!r->stop) {
		if (!r->pending) {
			cv_wait(&r->event, &r->lock);
			continue;
		}
		r->pending = false;
		unsigned attempts = atomic_load_acq_int(&retry_count.value);
		unsigned cap = atomic_load_acq_int(&delay_cap.value);
		unsigned delay = atomic_load_acq_int(&retry_delay.value);
		if (delay > cap)
			delay = cap;
		for (;;) {
			mtx_unlock(&r->lock);
			bool retry;
			int e = recover_once(m, &retry);
			mtx_lock(&r->lock);
			if (!e || r->stop)
				break;
			if (!retry || !attempts) {
				mtx_unlock(&r->lock);
				mount_event(m, "recovery", e);
				mtx_lock(&r->lock);
				break;
			}
			attempts--;
			(void)cv_timedwait(&r->event, &r->lock, delay * hz);
			if (r->stop)
				break;
			delay = MIN(delay * 2, cap);
		}
	}
	r->running = false;
	cv_broadcast(&r->event);
	mtx_unlock(&r->lock);
	kthread_exit();
}

static void
release_mount(struct xmount *m)
{
	/* VFS has drained all vnodes, including any borrowed live handles. */
	for (unsigned i = 0; i < XS_CONNECTIONS - 1; i++)
		if (m->peer[i])
			release_mount(m->peer[i]);
	struct recover_state *r = m->recover;
	mtx_lock(&policy_lock);
	if (m->counted)
		active[m->dialect]--;
	mtx_unlock(&policy_lock);
	mtx_lock(&r->lock);
	r->stop = true;
	cv_broadcast(&r->event);
	while (r->running)
		cv_wait(&r->event, &r->lock);
	mtx_unlock(&r->lock);
	discard_locks(m, NULL);
	if (m->mux)
		mux_stop(m->mux);
	release_crypto(m);
	if (m->dirty)
		free(m->dirty, M_SMBX);
	if (m->so)
		soclose(m->so);
	crfree(r->cred);
	cv_destroy(&r->event);
	mtx_destroy(&r->lock);
	explicit_bzero(r, sizeof(*r));
	free(r, M_SMBX);
	sx_destroy(&m->gate);
	sx_destroy(&m->lock);
	explicit_bzero(m, sizeof(*m));
	free(m, M_SMBX);
}

static struct xmount *
new_lane(void)
{
	struct xmount *m = malloc(sizeof(*m), M_SMBX, M_WAITOK | M_ZERO);
	sx_init(&m->gate, "smbx session");
	sx_init(&m->lock, "smbx transport");
	struct recover_state *r = malloc(sizeof(*r), M_SMBX, M_WAITOK | M_ZERO);
	m->recover = r;
	mtx_init(&r->lock, "smbx recovery", NULL, MTX_DEF);
	cv_init(&r->event, "smbx recover");
	r->cred = crhold(curthread->td_ucred);
	r->fib = curthread->td_proc->p_fibnum;
	arc4random_buf(r->instance, sizeof(r->instance));
	m->body = m->packet + 120;
	return m;
}

static int
start_lane(struct xmount *m)
{
	int e;
	struct recover_state *r = m->recover;
	struct xs_bootstrap *b = &r->config;
	unsigned dialect = m->dialect;
	if (m->mode & XS_RECOVER) {
		r->running = true;
		e = kthread_add(recovery_thread, m, NULL, NULL, 0, 0, "smbxrec");
		if (e) {
			r->running = false;
			return e;
		}
	} else
		explicit_bzero(b, sizeof(*b));
	if (m->session.seal && m->session.gcm)
		atomic_add_int(&gcm_sessions, 1);
	/*
	 * Use one socket reader for the standard and retained-handle SMB2/3
	 * paths. The other modes continue to drive the serial transport
	 * themselves.
	 */
	if (dialect && !m->leasing &&
	    !(m->mode & ~(XS_KEEP | XS_RECOVER | XS_DURABLE))) {
		e = mux_start(m);
		if (e) {

			return e;
		}
	}
	return 0;
}

#include "discovery.inc"

/* Check the private bootstrap before taking any network action. */
static int
x_mount(struct mount *mp)
{
	void *p, *address;
	int size, e = priv_check(curthread, PRIV_VFS_MOUNT);
	if (e)
		return e;
	if (mp->mnt_flag & MNT_UPDATE)
		return EOPNOTSUPP;
	bool capped = vfs_getopt(mp->mnt_optnew, "bootstrap118", &p, &size) == 0;
	if ((!capped && vfs_getopt(mp->mnt_optnew, "bootstrap117", &p, &size)) ||
	    size != sizeof(address))
		return EINVAL;
	memcpy(&address, p, sizeof(address));
	struct xmount *m = new_lane();
	struct recover_state *r = m->recover;
	struct xs_bootstrap *b = &r->config;
	e = copyin(address, b, sizeof(*b));
	if (e)
		goto fail;
	if (capped) {
		e = EINVAL;
		if (vfs_getopt(mp->mnt_optnew, "limits118", &p, &size) ||
		    size != sizeof(r->limits) || (b->offer & 1))
			goto fail;
		memcpy(&r->limits, p, sizeof(r->limits));
		if ((r->limits.read && r->limits.read < 4096) ||
		    (r->limits.write && r->limits.write < 4096) ||
		    (r->limits.transact && r->limits.transact < 4096))
			goto fail;
		e = 0;
	}
	/* Validate even when nmount is called without the helper. */
	if (b->read_depth > 8 || b->read_kib > 1024 || b->read_kib % 64) {
		e = EINVAL;
		goto fail;
	}
	m->read_depth = b->read_depth;
	m->read_kib = b->read_kib;
	if ((b->connections != 1 && b->connections != 2 &&
	    b->connections != XS_CONNECTIONS) || b->protection > XS_SEAL ||
	    (b->connections > 1 && (b->leases ||
	    (b->mode & ~(XS_RECOVER | XS_DURABLE))))) {
		e = EINVAL;
		goto fail;
	}
	if (b->connections > 1 || b->protection)
		b->offer &= b->protection == XS_SEAL ? 0x38 : 0x3e;
	bool ipv4 = b->peer[1] == AF_INET && b->peer[0] == sizeof(struct sockaddr_in);
	bool ipv6 = b->peer[1] == AF_INET6 && b->peer[0] == sizeof(struct sockaddr_in6);
	if ((!ipv4 && !ipv6) || !b->offer || b->offer > 63 ||
	    !b->identity[0] || b->identity[254] || b->identity[255] ||
	    !b->unc[0] || b->unc[sizeof(b->unc)-1] ||
	    b->local.uid == UINT32_MAX || b->local.gid == UINT32_MAX ||
	    ((b->mode & XS_MAP) && (b->mode & XS_DELAY))) {
		e = EINVAL;
		goto fail;
	}
	mtx_lock(&policy_lock);
	unsigned offer = allowed & b->offer;
	mtx_unlock(&policy_lock);
	if (!offer) {
		e = EACCES;
		goto fail;
	}
	save_log_path(m, mp->mnt_stat.f_mntonname);
	m->trace_id = atomic_fetchadd_int(&debug_next, 1) + 1;
	m->body = m->packet + 120;
	bool retry;
	e = establish(m, r, offer, true, &retry);
	if (e)
		goto fail;
	unsigned dialect = m->dialect;
	mtx_lock(&policy_lock);
	if (allowed & (1u << dialect)) {
		active[dialect]++;
		m->counted = true;
	} else
		e = EACCES;
	mtx_unlock(&policy_lock);
	if (e)
		goto fail;
	/* Build the entire pool before publishing it. A partial failure
	 * tears down every socket and worker. Never silently shrink a pool. */
	m->connections = b->connections;
	for (unsigned i = 1; i < m->connections; i++) {
		struct xmount *lane = new_lane();
		m->peer[i - 1] = lane;
		lane->index = i;
		strlcpy(lane->log_path, m->log_path, sizeof(lane->log_path));
		lane->trace_id = atomic_fetchadd_int(&debug_next, 1) + 1;
		lane->recover->config = *b;
		lane->recover->limits = r->limits;
		e = establish(lane, lane->recover, 1u << dialect, false, &retry);
		if (e)
			goto fail;
		if (lane->dialect != dialect || lane->session.seal != m->session.seal ||
		    lane->session.gcm != m->session.gcm) {
			e = EAUTH;
			xs_begin(&lane->diag, "POOL.consistency");
			connection_failure(lane, e);
			goto fail;
		}
		e = start_lane(lane);
		if (e)
			goto fail;
	}
	e = start_lane(m);
	if (e)
		goto fail;
	if (m->session.mode & XS_DELAY)
		m->dirty = malloc(sizeof(*m->dirty), M_SMBX, M_WAITOK | M_ZERO);
	if (m->mode & XS_MAP)
		mp->mnt_flag |= MNT_RDONLY;
	XD(m, XD_MOUNT, "mounted mux=%d chunk=%u", m->mux != NULL,
	    (unsigned)m->chunk);
	mp->mnt_data = m;
	mp->mnt_flag |= MNT_NOSUID | MNT_NOEXEC;
	vfs_getnewfsid(mp);
	vfs_mountedfrom(mp, "smbxfs");
	mount_event(m, "mounted", 0);
	if (atomic_load_acq_int(&log_mounts))
		printf("smbxfs: mount=%u connections=%u protection=%s\n",
		    m->trace_id, m->connections, m->session.seal ? "seal" : "sign");
	return 0;
fail:
	release_mount(m);
	return e;
}

/*
 * An ordinary unmount propagates delayed-write failures. A forced unmount may
 * discard that extent. Keep the mount intact if vflush cannot drain the
 * vnodes.
 */
static int
x_unmount(struct mount *mp, int flags)
{
	struct xmount *m = mp->mnt_data;
	sx_xlock(&m->lock);
	int e = flush_extent(m);
	sx_xunlock(&m->lock);
	XD(m, XD_RESULT(XD_MOUNT, e), "unmount force=%d flush_errno=%d",
	    !!(flags & MNT_FORCE), e);
	if (e)
		mount_event(m, "flush", e);
	if (e && !(flags & MNT_FORCE))
		return e;
	e = vflush(mp, 0, (flags & MNT_FORCE) ? FORCECLOSE : 0, curthread);
	XD(m, XD_RESULT(XD_MOUNT, e), "vflush errno=%d", e);
	mount_event(m,
	    e ? "unmount" :
		((flags & MNT_FORCE) ? "force-unmounted" : "unmounted"),
	    e);
	if (!e) {
		release_mount(mp->mnt_data);
		mp->mnt_data = NULL;
	}
	return e;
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
