/* SPDX-License-Identifier: BSD-2-Clause */
static unsigned lane0_io, lane1_io, lane2_io, lane3_io;
XS_STAT(lane0_io, "Data operations on primary");
XS_STAT(lane1_io, "Data operations on second session");
XS_STAT(lane2_io, "Data operations on third session");
XS_STAT(lane3_io, "Data operations on fourth session");
static unsigned *const lane_io_count[] = { &lane0_io, &lane1_io, &lane2_io,
	&lane3_io };

/* A ring never advances by more than one full turn. This also handles
 * non-power-of-two depths without a division per request. */
static inline unsigned
ring_tail(unsigned head, unsigned distance, unsigned slots)
{
	unsigned index = head + distance;
	return index < slots ? index : index - slots;
}

/* Once detached from the queue, a call owns its receive buffer or mbufs.
 * On a failed send the payload may still contain unsent WRITE data. */
static inline void
release_call_buffers(struct xs_call *call)
{
	if (call->payload)
		m_freem(call->payload);
	if (call->owned)
		io_release(call->source->mux, call->owned, false, call->pooled);
}

/* Read a speculative slice without committing the caller's uio. */
static int
prepare_write_payload(struct xs_call *call, struct uio *original,
    unsigned queued_bytes, bool direct_write, uint8_t *destination)
{
	struct write_cursor local;
	struct uio *copy = copy_write_cursor(&local, original);
	int error;

	if (queued_bytes)
		advance_write(copy, queued_bytes);
	if (direct_write) {
		call->payload = m_uiotombuf(copy, M_WAITOK, call->t.size, 0, 0);
		error = call->payload ? 0 : EFAULT;
	} else
		error = uiomove(destination, call->t.size, copy);
	if (copy != &local.uio)
		freeuio(copy);
	return error;
}

/*
 * Retire the contiguous prefix in offset order. Refill one slot at a time
 * without waiting for the rest of the window. The receiver never touches
 * user pages. Limit in-flight read payload to 2 MiB per VOP.
 */
static int
stream_batch(struct xmount *mount, struct xhandle *handle, struct uio *uio,
    bool writing, struct live_file *live)
{
	struct xs_mux *mux = mount->mux;
	size_t remaining = uio->uio_resid;
	if (!writing) {
		if ((uint64_t)uio->uio_offset >= handle->size)
			return 0;
		remaining = MIN(remaining, handle->size - uio->uio_offset);
	}
	if (!remaining)
		return 0;
	/*
	 * Snapshot concurrent I/O and credits to size this window. This is only
	 * a scheduling hint. mux_send reserves the actual charge under the
	 * queue mutex and can reduce an individual request.
	 */
	mtx_lock(&mux->q);
	unsigned users = ++mux->users;
	unsigned credit_budget = MAX(1, mount->session.credits / MIN(users, 8));
	record_peak(&readers_peak, users);
	mtx_unlock(&mux->q);
	unsigned block_limit = (atomic_load_acq_int(&block_kib) / 64) * X_CHUNK;
	unsigned limit = MIN(session_io_limit(mount, writing), block_limit);
	limit = MIN(limit, remaining);
	/* Split one read syscall into disjoint requests, even when it fits
	 * in one negotiated block. Keep each session within its own limit. */
	if (live) {
		/* A read clipped at INT64_MAX can have fewer bytes than lanes. */
		limit = MIN(limit, MAX(1, remaining / mount->connections));
		for (unsigned i = 0; i < mount->connections; i++) {
			struct xmount *lane = stripe_lane(mount, i);
			limit = MIN(limit, session_io_limit(lane, writing));
		}
		/* Preserve negotiated sub-credit limits on small servers. */
		if (limit >= X_CHUNK)
			limit = (limit / X_CHUNK) * X_CHUNK;
	}
	unsigned slots = atomic_load_acq_int(&depth);
	if (users > 1) {
		slots = MAX(1, slots / users);
		block_limit = MIN(16, MAX(4, credit_budget)) * X_CHUNK;
		/* Bound the time spent signing and sending under the tx lock.
		 * Under contention, use shorter READ replies to rotate senders.
		 */
		if (!mount->session.seal)
			block_limit =
			    MIN(block_limit, (writing ? 8 : 4) * X_CHUNK);
		limit = MIN(limit, block_limit);
		atomic_add_int(&adjusted, 1);
	}
	if (live)
		slots = MAX(slots, mount->connections);
	if (!writing)
		slots = MIN(slots, 2 * XS_MAX_IO / limit);
	slots = MIN(slots, howmany(remaining, limit));
	if (slots == 1)
		atomic_add_int(&small_io, 1);
	/* One allocation. Small replies fit inline, larger reads take
	 * ownership of the authenticated receive buffer. */
	unsigned reply_capacity = writing ? 64 : limit + 256;
	unsigned stride = MIN(reply_capacity, 4096);
	/*
	 * An mbuf WRITE must fit the socket as one record. Allow for the
	 * largest header even on an unsealed session. A smaller socket uses the
	 * streaming copy path. The direct member of xs_call separately controls
	 * READ ownership.
	 */
	bool direct_write = writing &&
	    (mount->dialect < 3 || mount->session.seal) && limit >= 32768 &&
	    mux->sndroom >= limit + 168;
	size_t bytes = slots * (sizeof(struct xs_call) + stride) + 256 +
	    (writing && !direct_write ? limit : 0);
	bool pooled;
	struct xs_call *ring = io_buffer(mux, bytes, true, &pooled);
	uint8_t *replies = (uint8_t *)(ring + slots);
	uint8_t *packet = replies + slots * stride;
	uint8_t *body = packet + 120;
	unsigned head = 0, count = 0, queued_bytes = 0, submitted = 0;
	int error = 0;
	bool stop = false;

	/*
	 * queued_bytes counts submitted bytes beyond the current uio offset.
	 * remaining counts bytes still to submit. After a short reply or error,
	 * stop submitting but drain all earlier reservations before freeing the
	 * ring.
	 */
	while (count || (remaining && !stop)) {
		while (!stop && remaining && count < slots) {
			unsigned slot = ring_tail(head, count, slots);
			struct xs_call *call = ring + slot;
			memset(call, 0, sizeof(*call));
			call->cmd = writing ? 9 : 8;
			call->t.size = MIN(remaining, limit);
			call->reply = replies + slot * stride;
			call->direct = !writing;
			call->capacity = reply_capacity;
			unsigned i = live ? submitted % mount->connections : 0;
			call->source = live ? stripe_lane(mount, i) : mount;
			int n = x_io(body, 0, live ? &live->part[i] : handle,
			    writing, uio->uio_offset + queued_bytes,
			    call->t.size);
			if (n < 0) {
				error = -n;
				stop = true;
				break;
			}
			if (writing) {
				error = prepare_write_payload(call, uio,
				    queued_bytes, direct_write, body + n);
				if (error) {
					stop = true;
					break;
				}
				n += call->t.size;
			}
			error = mux_send(call->source, call, body, n);
			if (error) {
				release_call_buffers(call);
				stop = true;
				break;
			}
			submitted++;
			count++;
			/*
			 * Use the final charge-limited size, even if a larger
			 * amount was copied while preparing this WRITE.
			 */
			queued_bytes += call->t.size;
			remaining -= call->t.size;
		}
		if (!count)
			break;
		struct xs_call *call = ring + head;
		/*
		 * Retire the oldest range even when a later reply arrived
		 * first. A completed suffix after EOF or an error is released
		 * without advancing the user's offset across a gap.
		 */
		int result = mux_wait(call->source->mux, call);
		if (call->eof)
			stop = true;
		if (!stop && result) {
			error = result;
			stop = true;
		}
		if (!stop) {
			unsigned data_offset = 0;
			int n = x_done(call->reply, call->len, 0, writing,
			    call->t.size, &data_offset);
			if (n < 0)
				error = -n;
			else if (writing) {
				advance_write(uio, n);
				if ((unsigned)n != call->t.size)
					error = EIO;
			} else if (call->payload) {
				/* Skip private digest, SMB header, READ body
				 * and padding. m_mbuftouio treats zero as
				 * "all", so guard short EOF. */
				if (n) {
					m_adj(call->payload,
					    32 + 64 + data_offset);
					error =
					    m_mbuftouio(uio, call->payload, n);
					if (!error)
						atomic_add_int(
						    &mbuf_rx_kib, n / 1024);
				}
			} else
				error =
				    uiomove(call->reply + data_offset, n, uio);
			if (error || (unsigned)n != call->t.size)
				stop = true;
		}
		release_call_buffers(call);
		queued_bytes -= call->t.size;
		head = ring_tail(head, 1, slots);
		count--;
	}
	/* Account for slot reuse once per batch, outside the send loop. */
	if (submitted > slots)
		atomic_add_int(&recycled, submitted - slots);
	if (submitted > 1)
		atomic_add_int(&batches, 1);
	mtx_lock(&mux->q);
	mux->users--;
	mtx_unlock(&mux->q);
	io_release(mux, ring, true, pooled);
	return error;
}

/* Keep the ordinary batch on one connection. In particular, never send a
 * later piece of a partially acknowledged write on the next session. */
static int
stream_io(
    struct xmount *mount, struct xhandle *handle, struct uio *uio, bool writing)
{
	atomic_add_int(lane_io_count[mount->index], 1);
	sx_slock(&mount->gate);
	int error = handle->generation == mount->generation ?
	    stream_batch(mount, handle, uio, writing, NULL) :
	    ESTALE;
	sx_sunlock(&mount->gate);
	return error;
}

/* Lock in ascending order, independent of which session owns the original
 * open. Never retry a partially delivered batch after reconnection. */
static int
stripe_read(struct xmount *mount, struct live_file *live, struct uio *uio)
{
	struct xhandle handle = live->file;
	unsigned locked_lanes = 0;
	bool valid = true;

	handle.size = INT64_MAX;
	while (locked_lanes < mount->connections && valid) {
		struct xmount *lane = stripe_lane(mount, locked_lanes);
		sx_slock(&lane->gate);
		valid = live->part[locked_lanes].generation == lane->generation;
		locked_lanes++;
	}
	int error = 0;
	if (valid) {
		atomic_add_int(&stripe_batches, 1);
		for (unsigned i = 0; i < locked_lanes; i++)
			atomic_add_int(lane_io_count[i], 1);
		error = stream_batch(mount, &handle, uio, false, live);
	}
	while (locked_lanes) {
		locked_lanes--;
		sx_sunlock(&stripe_lane(mount, locked_lanes)->gate);
	}
	if (!valid)
		return stream_io(live->lane, &handle, uio, false);
	return error;
}
