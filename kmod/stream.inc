/* SPDX-License-Identifier: BSD-2-Clause */
static unsigned lane0_io, lane1_io, lane2_io, lane3_io;
XS_STAT(lane0_io, "Data operations on primary");
XS_STAT(lane1_io, "Data operations on second session");
XS_STAT(lane2_io, "Data operations on third session");
XS_STAT(lane3_io, "Data operations on fourth session");
/*
 * Retire the contiguous prefix in offset order. Refill one slot at a time
 * without waiting for the rest of the window. The receiver never touches
 * user pages. Limit in-flight read payload to 2 MiB per VOP.
 */
static int
stream_batch(struct xmount *m, struct xhandle *f, struct uio *u, bool wr,
    struct live_file *lf)
{
	struct xs_mux *q = m->mux;
	size_t left = u->uio_resid;
	if (!wr) {
		if ((uint64_t)u->uio_offset >= f->size)
			return 0;
		left = MIN(left, f->size - u->uio_offset);
	}
	if (!left)
		return 0;
	/*
	 * Snapshot concurrent I/O and credits to size this window. This is only
	 * a scheduling hint. mux_send reserves the actual charge under the
	 * queue mutex and can reduce an individual request.
	 */
	mtx_lock(&q->q);
	unsigned users = ++q->users;
	unsigned budget = MAX(1, m->session.credits / MIN(users, 8));
	record_peak(&readers_peak, users);
	mtx_unlock(&q->q);
	unsigned unit = (atomic_load_acq_int(&block_kib) / 64) * X_CHUNK;
	unsigned limit =
	    m->session.multi ? MIN(wr ? m->session.max_write : m->session.max_read, unit) : m->chunk;
	limit = MIN(limit, left);
	/* Split one read syscall into disjoint requests, even when it fits
	 * in one negotiated block. Keep each session within its own limit. */
	if (lf) {
		limit = MIN(limit, left / m->connections);
		for (unsigned i = 0; i < m->connections; i++) {
			struct xmount *lane = stripe_lane(m, i);
			limit = MIN(limit, lane->session.multi ?
			    (wr ? lane->session.max_write : lane->session.max_read) : lane->chunk);
		}
		/* Preserve negotiated sub-credit limits on small servers. */
		if (limit >= X_CHUNK)
			limit = (limit / X_CHUNK) * X_CHUNK;
	}
	unsigned slots = atomic_load_acq_int(&depth);
	if (users > 1) {
		slots = MAX(1, slots / users);
		unit = MIN(16, MAX(4, budget)) * X_CHUNK;
		/* Bound the time spent signing and sending under the tx lock.
		 * Under contention, use shorter READ replies to rotate senders.
		 */
		if (!m->session.seal)
			unit = MIN(unit, (wr ? 8 : 4) * X_CHUNK);
		limit = MIN(limit, unit);
		atomic_add_int(&adjusted, 1);
	}
	if (lf)
		slots = MAX(slots, m->connections);
	if (!wr)
		slots = MIN(slots, 2 * XS_MAX_IO / limit);
	slots = MIN(slots, howmany(left, limit));
	if (slots == 1)
		atomic_add_int(&small_io, 1);
	/* One allocation. Small replies fit inline, larger reads take
	 * ownership of the authenticated receive buffer. */
	unsigned cap = wr ? 64 : limit + 256;
	unsigned stride = MIN(cap, 4096);
	/*
	 * An mbuf WRITE must fit the socket as one record. Allow for the
	 * largest header even on an unsealed session. A smaller socket uses the
	 * streaming copy path. The direct member of xs_call separately controls
	 * READ ownership.
	 */
	bool direct = wr && (m->dialect < 3 || m->session.seal) &&
	    limit >= 32768 && q->sndroom >= limit + 168;
	size_t bytes = slots * (sizeof(struct xs_call) + stride) + 256 +
	    (wr && !direct ? limit : 0);
	bool pooled;
	struct xs_call *ring = io_buffer(q, bytes, true, &pooled);
	uint8_t *answers = (uint8_t *)(ring + slots);
	uint8_t *packet = answers + slots * stride;
	uint8_t *b = packet + 120;
	unsigned head = 0, count = 0, queued = 0, submitted = 0;
	int e = 0;
	bool stop = false;

	/*
	 * queued counts submitted bytes beyond the current uio offset. left
	 * counts bytes still to submit. After a short reply or error, stop
	 * submitting but drain all earlier reservations before freeing the
	 * ring.
	 */
	while (count || (left && !stop)) {
		while (!stop && left && count < slots) {
			unsigned k = (head + count) % slots;
			struct xs_call *c = ring + k;
			memset(c, 0, sizeof(*c));
			c->cmd = wr ? 9 : 8;
			c->t.size = MIN(left, limit);
			c->reply = answers + k * stride;
			c->direct = !wr;
			c->capacity = cap;
			unsigned i = lf ? submitted % m->connections : 0;
			c->source = lf ? stripe_lane(m, i) : m;
			int n = x_io(b, 0, lf ? &lf->part[i] : f, wr,
			    u->uio_offset + queued, c->t.size);
			if (n < 0) {
				e = -n;
				stop = true;
				break;
			}
			if (wr) {
				/*
				 * uiomove changes both the uio and its iovecs.
				 * Duplicate the single vector on the stack or
				 * clone the full list. Only a confirmed WRITE
				 * advances the original cursor.
				 */
				struct uio local, *copy;
				struct iovec vec;
				if (u->uio_iovcnt == 1) {
					local = *u;
					vec = *u->uio_iov;
					local.uio_iov = &vec;
					copy = &local;
				} else
					copy = cloneuio(u);
				if (queued)
					advance_write(copy, queued);
				if (direct) {
					c->payload = m_uiotombuf(
					    copy, M_WAITOK, c->t.size, 0, 0);
					if (!c->payload)
						e = EFAULT;
				} else
					e = uiomove(b + n, c->t.size, copy);
				if (copy != &local)
					freeuio(copy);
				if (e) {
					stop = true;
					break;
				}
				n += c->t.size;
			}
			e = mux_send(c->source, c, b, n);
			if (e) {
				if (c->owned)
					io_release(
					    c->source->mux, c->owned, false, c->pooled);
				if (c->payload)
					m_freem(c->payload);
				stop = true;
				break;
			}
			if (submitted++ >= slots)
				atomic_add_int(&recycled, 1);
			count++;
			/*
			 * Use the final charge-limited size, even if a larger
			 * amount was copied while preparing this WRITE.
			 */
			queued += c->t.size;
			left -= c->t.size;
		}
		if (!count)
			break;
		struct xs_call *c = ring + head;
		/*
		 * Retire the oldest range even when a later reply arrived
		 * first. A completed suffix after EOF or an error is released
		 * without advancing the user's offset across a gap.
		 */
		int result = mux_wait(c->source->mux, c);
		if (c->eof)
			stop = true;
		if (!stop && result) {
			e = result;
			stop = true;
		}
		if (!stop) {
			unsigned start = 0;
			int n =
			    x_done(c->reply, c->len, 0, wr, c->t.size, &start);
			if (n < 0)
				e = -n;
			else if (wr) {
				advance_write(u, n);
				if ((unsigned)n != c->t.size)
					e = EIO;
			} else if (c->payload) {
				/* Skip private digest, SMB header, READ body
				 * and padding. m_mbuftouio treats zero as
				 * "all", so guard short EOF. */
				if (n) {
					m_adj(c->payload, 32 + 64 + start);
					e = m_mbuftouio(u, c->payload, n);
					if (!e)
						atomic_add_int(
						    &mbuf_rx_kib, n / 1024);
				}
			} else
				e = uiomove(c->reply + start, n, u);
			if (e || (unsigned)n != c->t.size)
				stop = true;
		}
		if (c->payload)
			m_freem(c->payload);
		if (c->owned)
			io_release(c->source->mux, c->owned, false, c->pooled);
		queued -= c->t.size;
		head = (head + 1) % slots;
		count--;
	}
	if (submitted > 1)
		atomic_add_int(&batches, 1);
	mtx_lock(&q->q);
	q->users--;
	mtx_unlock(&q->q);
	io_release(q, ring, true, pooled);
	return e;
}

/* Keep the ordinary batch on one connection. In particular, never send a
 * later piece of a partially acknowledged write on the next session. */
static int
stream_io(struct xmount *m, struct xhandle *f, struct uio *u, bool wr)
{
	static unsigned *const counters[] = { &lane0_io, &lane1_io, &lane2_io, &lane3_io };
	atomic_add_int(counters[m->index], 1);
	sx_slock(&m->gate);
	int e =
	    f->generation == m->generation ? stream_batch(m, f, u, wr, NULL) : ESTALE;
	sx_sunlock(&m->gate);
	return e;
}

/* Lock in ascending order, independent of which session owns the original
 * open. Never retry a partially delivered batch after reconnection. */
static int
stripe_read(struct xmount *m, struct live_file *lf, struct uio *u)
{
	static unsigned *const counts[] = { &lane0_io, &lane1_io, &lane2_io, &lane3_io };
	struct xhandle f = lf->file;
	unsigned held = 0;
	bool valid = true;

	f.size = INT64_MAX;
	while (held < m->connections && valid) {
		struct xmount *lane = stripe_lane(m, held);
		sx_slock(&lane->gate);
		valid = lf->part[held].generation == lane->generation;
		held++;
	}
	int e = 0;
	if (valid) {
		atomic_add_int(&stripe_batches, 1);
		for (unsigned i = 0; i < held; i++)
			atomic_add_int(counts[i], 1);
		e = stream_batch(m, &f, u, false, lf);
	}
	while (held) {
		held--;
		sx_sunlock(&stripe_lane(m, held)->gate);
	}
	if (!valid)
		return stream_io(lf->lane, &f, u, false);
	return e;
}
