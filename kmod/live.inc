/* SPDX-License-Identifier: BSD-2-Clause
 * VOP_READ/WRITE do not identify the opening file descriptor. Use a
 * persistent FileId only while there is one unambiguous open on a vnode.
 * Overlapping opens fall back to per-operation access until last close.
 * The mount sx protects node state; no network I/O under it here.
 */
struct live_file {
	struct xmount *lane;
	struct ahead_window *ahead;
	unsigned ahead_busy;
	bool ahead_disabled;
	struct xhandle file, part[XS_CONNECTIONS];
	unsigned state, extra;
	unsigned rights;
	volatile u_int refs; /* vnode owner plus in-flight VOPs */
};

#include "stripe.inc"

static void ahead_close(struct xmount *, struct live_file *);

static unsigned handover;
XS_STAT(handover, "FileIds passed from lookup or create to VOP_OPEN");
static unsigned live_opens, live_reads, live_writes, live_fallbacks;
XS_STAT(live_opens, "FileIds installed for unambiguous opens");
XS_STAT(live_reads, "Reads on an already open FileId");
XS_STAT(live_writes, "Writes on an already open FileId");
XS_STAT(live_fallbacks, "Overlapping opens using per-operation FileIds");

/*
 * One reference belongs to the vnode and each in-flight I/O takes another.
 * Only the final release sends CLOSE. Drop the mount sx first because the
 * network operation can sleep.
 */
static int
live_drop(struct xmount *m, struct live_file *lf)
{
	if (!lf || !refcount_release(&lf->refs))
		return 0;
	ahead_close(m, lf);
	stripe_close(m, lf);
	int e = private_rpc(lf->lane, &lf->file, NULL, 0, 0);
	free(lf, M_SMBX);
	return e;
}

/* The final component of open(2) is returned locked. Pass its server
 * handle directly to the immediate open, not to an arbitrary later one.
 * An aborted open drops the handle when the vnode becomes inactive. */
static void
live_cancel(struct xmount *m, struct xnode *node)
{
	if (node->staged) {
		struct live_file *lf = node->staged;
		node->staged = NULL;
		(void)live_drop(m, lf);
	}
}

/*
 * An aborted path lookup may leave a prepared open with no matching VOP_CLOSE.
 * Vnode inactivity releases that reference.
 */
static int
x_inactive(struct vop_inactive_args *ap)
{
	struct vnode *vp = ap->a_vp;
	if (vp->v_data)
		live_cancel(vp->v_mount->mnt_data, vp->v_data);
	return 0;
}

/*
 * Consume a lookup handle only on the originating thread with matching access
 * rights. Otherwise perform a fresh open or disable reuse if descriptors
 * overlap. The mount sx protects the open count while the network runs
 * unlocked.
 */
static int
live_begin(struct xmount *m, struct xnode *node, unsigned mode)
{
	unsigned rw = mode & (FREAD | FWRITE);
	if (!rw)
		return 0;

	sx_xlock(&m->lock);
	struct live_file *prepared = node->staged;
	node->staged = NULL;
	if (prepared && !node->opens && node->opener == curthread &&
	    prepared->rights == rw) {
		node->opens = 1;
		node->live = prepared;
		sx_xunlock(&m->lock);
		atomic_add_int(&live_opens, 1);
		atomic_add_int(&handover, 1);
		return 0;
	}
	/*
	 * Detach the old handle before dropping the lock. Existing users retain
	 * references and new I/O now takes the per-operation path.
	 */
	if (node->opens) {
		struct live_file *prev = node->live;
		node->live = NULL;
		node->opens++;
		sx_xunlock(&m->lock);
		atomic_add_int(&live_fallbacks, 1);
		(void)live_drop(m, prepared);
		(void)live_drop(m, prev);
		return 0;
	}
	sx_xunlock(&m->lock);

	(void)live_drop(m, prepared);
	struct live_file *lf = malloc(sizeof(*lf), M_SMBX, M_WAITOK | M_ZERO);
	lf->lane = data_peer(m);
	lf->rights = rw;
	refcount_init(&lf->refs, 1);
	unsigned access =
	    0x80 | ((rw & FREAD) ? 1 : 0) | ((rw & FWRITE) ? 2 : 0);
	int e = private_rpc(lf->lane, &lf->file, node->path, access, 1);
	if (e) {
		free(lf, M_SMBX);
		return e;
	}
	sx_xlock(&m->lock);
	struct live_file *prev = node->live;
	if (++node->opens == 1) {
		node->live = lf;
		lf = NULL;
		atomic_add_int(&live_opens, 1);
	} else {
		/* Another VOP_OPEN finished while the server was responding. */
		node->live = NULL;
		atomic_add_int(&live_fallbacks, 1);
	}
	sx_xunlock(&m->lock);
	(void)live_drop(m, prev);
	(void)live_drop(m, lf);
	return 0;
}

/*
 * Detach the vnode reference under m->lock. After overlapping opens, no handle
 * is installed until the open count returns to zero and a new open succeeds.
 */
static int
live_end(struct xmount *m, struct xnode *node)
{
	sx_xlock(&m->lock);
	struct live_file *lf = node->live;
	node->live = NULL;
	if (node->opens)
		node->opens--;
	sx_xunlock(&m->lock);
	return live_drop(m, lf);
}
