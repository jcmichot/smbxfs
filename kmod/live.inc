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
	/* STRIPE_READY publishes the verified index and all secondary handles.
	 */
	uint64_t server_index;
	unsigned stripe_state, extra_handles;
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
live_drop(struct xmount *mount, struct live_file *live)
{
	if (!live || !refcount_release(&live->refs))
		return 0;
	ahead_close(mount, live);
	stripe_close(mount, live);
	int error = private_rpc(live->lane, &live->file, NULL, 0, 0);
	free(live, M_SMBX);
	return error;
}

/* The final component of open(2) is returned locked. Pass its server
 * handle directly to the immediate open, not to an arbitrary later one.
 * An aborted open drops the handle when the vnode becomes inactive. */
static void
live_cancel(struct xmount *mount, struct xnode *node)
{
	if (node->staged) {
		struct live_file *live = node->staged;
		node->staged = NULL;
		(void)live_drop(mount, live);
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
live_begin(struct xmount *mount, struct xnode *node, unsigned mode)
{
	unsigned rights = mode & (FREAD | FWRITE);
	if (!rights)
		return 0;

	sx_xlock(&mount->lock);
	struct live_file *prepared = node->staged;
	node->staged = NULL;
	if (prepared && !node->opens && node->opener == curthread &&
	    prepared->rights == rights) {
		node->opens = 1;
		node->live = prepared;
		sx_xunlock(&mount->lock);
		atomic_add_int(&live_opens, 1);
		atomic_add_int(&handover, 1);
		return 0;
	}
	/*
	 * Detach the old handle before dropping the lock. Existing users retain
	 * references and new I/O now takes the per-operation path.
	 */
	if (node->opens) {
		struct live_file *previous = node->live;
		node->live = NULL;
		node->opens++;
		sx_xunlock(&mount->lock);
		atomic_add_int(&live_fallbacks, 1);
		(void)live_drop(mount, prepared);
		(void)live_drop(mount, previous);
		return 0;
	}
	sx_xunlock(&mount->lock);

	(void)live_drop(mount, prepared);
	struct live_file *live =
	    malloc(sizeof(*live), M_SMBX, M_WAITOK | M_ZERO);
	live->lane = data_peer(mount);
	live->rights = rights;
	refcount_init(&live->refs, 1);
	unsigned access =
	    0x80 | ((rights & FREAD) ? 1 : 0) | ((rights & FWRITE) ? 2 : 0);
	int error = private_rpc(live->lane, &live->file, node->path, access, 1);
	if (error) {
		free(live, M_SMBX);
		return error;
	}
	sx_xlock(&mount->lock);
	struct live_file *previous = node->live;
	if (++node->opens == 1) {
		node->live = live;
		live = NULL;
		atomic_add_int(&live_opens, 1);
	} else {
		/* Another VOP_OPEN finished while the server was responding. */
		node->live = NULL;
		atomic_add_int(&live_fallbacks, 1);
	}
	sx_xunlock(&mount->lock);
	(void)live_drop(mount, previous);
	(void)live_drop(mount, live);
	return 0;
}

/*
 * Detach the vnode reference under mount->lock. After overlapping opens, no
 * handle is installed until the open count returns to zero and a new open
 * succeeds.
 */
static int
live_end(struct xmount *mount, struct xnode *node)
{
	sx_xlock(&mount->lock);
	struct live_file *live = node->live;
	node->live = NULL;
	if (node->opens)
		node->opens--;
	sx_xunlock(&mount->lock);
	return live_drop(mount, live);
}
