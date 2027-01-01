/* SPDX-License-Identifier: BSD-2-Clause
 * Explicit -H for stable read-mostly trees. The vnode owns its handle.
 * Invalidation defers close until the last outstanding reader retires.
 */
static unsigned kept_hits, attr_hits;
XS_STAT(kept_hits, "Reused read handles");
XS_STAT(attr_hits, "Attribute hits on retained handles");

/*
 * Called with the mount sx held. Mark a busy handle for disposal so no new
 * reader borrows it. The last reader comes back here to perform the CLOSE.
 */
static void
forget_handle(struct xmount *mount, struct xnode *node)
{
	if (!node || !node->keep)
		return;
	if (node->readers) {
		node->discard = true;
		return;
	}
	node->keep = false;
	node->discard = false;
	(void)remote_close(mount, &node->kept);
}

/*
 * Validate only an unexpired handle under the mount sx. Comparing the tick
 * difference as a signed delta tolerates wrap within the short lifetime. An
 * ECHO failure or a changed epoch forces a miss.
 */
static bool
retained_handle_valid(struct xmount *mount, struct xnode *node)
{
	unsigned len;
	if (!node->keep || node->discard ||
	    (int)(node->expires - (unsigned)ticks) <= 0)
		return false;
	/* Drain earlier notifications before reusing a READ lease. A break
	 * invalidates all retained entries on this connection conservatively.
	 */
	return !rpc(mount, X_VALIDATE, 4, &len) &&
	    node->epoch == atomic_load_acq_int(&mount->mux->epoch);
}
