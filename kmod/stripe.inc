/* SPDX-License-Identifier: BSD-2-Clause
 * Independent SMB sessions cannot exchange FileIds. Compare the server's
 * FileInternalInformation index on the same share before mixing ranges.
 * The shared gate pins the session generation for this entire query.
 */
static int
query_file_index(struct xmount *mount, struct xhandle *handle, uint64_t *index)
{
	uint8_t packet[224] = { 0 }, reply[256];
	uint8_t *body = packet + 120;
	struct xs_call request = {
		.cmd = 16, .reply = reply, .capacity = sizeof(reply)
	};

	sx_slock(&mount->gate);
	le16enc(body, 41);
	body[2] = 1; /* SMB2_0_INFO_FILE */
	body[3] = 6; /* FileInternalInformation */
	le32enc(body + 4, 8);
	memcpy(body + 24, handle->id, 16);
	int error = handle->generation != mount->generation ?
	    ESTALE :
	    mux_send(mount, &request, body, 41);
	if (!error)
		error = mux_wait(mount->mux, &request);
	sx_sunlock(&mount->gate);
	if (error)
		return error;
	if (request.len < 16 || le16dec(reply) != 9 ||
	    le16dec(reply + 2) != 72 || le32dec(reply + 4) != 8)
		return EPROTO;
	*index = le64dec(reply + 8);
	return *index && *index != UINT64_MAX ? 0 : EOPNOTSUPP;
}

static struct xmount *
stripe_lane(struct xmount *mount, unsigned lane_index)
{
	return lane_index ? mount->peer[lane_index - 1] : mount;
}

static void
stripe_close(struct xmount *mount, struct live_file *live)
{
	for (unsigned lane_index = 0; lane_index < mount->connections;
	    lane_index++) {
		if (live->extra_handles & (1U << lane_index))
			(void)private_rpc(stripe_lane(mount, lane_index),
			    &live->part[lane_index], NULL, 0, 0);
	}
	live->extra_handles = 0;
}

/* A live reference protects the whole set through the last completion.
 * One reader initializes it. Concurrent readers can still use the original
 * open while the additional CREATEs are in flight. */
enum { STRIPE_NEW, STRIPE_BUSY, STRIPE_READY, STRIPE_SINGLE };

static unsigned stripe_fallback, stripe_batches;
XS_STAT(stripe_fallback, "Opens unable to verify all secondary handles");
XS_STAT(stripe_batches, "Read batches distributed across sessions");

static bool
stripe_ready(struct xmount *mount, struct live_file *live, const char *path)
{
	uint64_t primary_index, peer_index;

	/* A shared load on repeat reads avoids writing a contended cache line.
	 */
	unsigned state = atomic_load_acq_int(&live->stripe_state);
	if (state != STRIPE_NEW)
		return state == STRIPE_READY;
	if (!atomic_cmpset_acq_int(
		&live->stripe_state, STRIPE_NEW, STRIPE_BUSY))
		return atomic_load_acq_int(&live->stripe_state) == STRIPE_READY;
	if (query_file_index(live->lane, &live->file, &primary_index))
		goto fail;
	for (unsigned lane_index = 0; lane_index < mount->connections;
	    lane_index++) {
		struct xmount *lane = stripe_lane(mount, lane_index);
		if (lane == live->lane) {
			live->part[lane_index] = live->file;
			continue;
		}
		if (private_rpc(lane, &live->part[lane_index], path, 0x81, 1))
			goto fail;
		live->extra_handles |= 1U << lane_index;
		if (query_file_index(
			lane, &live->part[lane_index], &peer_index) ||
		    peer_index != primary_index)
			goto fail;
	}
	/* FileInternalInformation is stable for the lifetime of this open.
	 * The lease path can reuse it while the handles keep their generations.
	 */
	live->server_index = primary_index;
	atomic_store_rel_int(&live->stripe_state, STRIPE_READY);
	return true;
fail:
	stripe_close(mount, live);
	atomic_add_int(&stripe_fallback, 1);
	atomic_store_rel_int(&live->stripe_state, STRIPE_SINGLE);
	return false;
}
