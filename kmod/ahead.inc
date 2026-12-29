/* SPDX-License-Identifier: BSD-2-Clause
 * Bound the ring by depth and connection count. The existing smbxrx
 * threads receive and authenticate them even between application reads.
 * A ticket belongs to a live open, never to the submitting thread's stack.
 * The queue itself survives reconnection. mux_fail completes all tickets
 * before a new session can replace it.
 */
struct ahead_ticket {
	struct xs_call call;
	uint8_t small[4096];
	unsigned start, used, length;
	bool decoded;
};

struct ahead_window {
	struct xhandle guard;
	unsigned epoch, head, count, turn, slots;
	unsigned depth, unit, budget;
	uint64_t cursor, next;
	struct ahead_ticket ticket[];
};

static unsigned ahead_enabled = 1, ahead_active, ahead_grants, ahead_misses;
static unsigned ahead_requests, ahead_hits, ahead_drops;
/* Size and depth are sampled once per window. Switching the policy
 * affects the next refill without changing allocated ring geometry. */
static unsigned ahead_depth = 4, ahead_kib = 256, ahead_adaptive = 1;
static unsigned ahead_redirects, ahead_refills, ahead_reserved_kib;
XS_STAT(ahead_redirects, "Adaptive choices differing from round robin");
XS_STAT(ahead_refills, "Requests issued before copying the head reply");
XS_STAT(ahead_reserved_kib, "Reserved payload budget across live windows");

static int
ahead_setting(SYSCTL_HANDLER_ARGS)
{
	unsigned *setting = arg1;
	int value = atomic_load_acq_int(setting);
	int e = sysctl_handle_int(oidp, &value, 0, req);
	if (e || !req->newptr)
		return e;
	if (value < 0 || value > arg2 ||
	    (setting == &ahead_depth && !value) ||
	    (setting == &ahead_kib && (!value || value % 64)))
		return EINVAL;
	atomic_store_rel_int(setting, value);
	return 0;
}

#define AHEAD_SETTING(name, var, maxval, desc)                                 \
	SYSCTL_PROC(_vfs_smbxfs, OID_AUTO, name,                              \
	    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, &var, maxval,          \
	    ahead_setting, "I", desc)
AHEAD_SETTING(readahead, ahead_enabled, 1, "Lease-protected sequential reads");
AHEAD_SETTING(readahead_depth, ahead_depth, 8, "Reads per connection (1..8)");
AHEAD_SETTING(readahead_kib, ahead_kib, 1024, "READ size in KiB (64..1024, step 64)");
AHEAD_SETTING(readahead_adaptive, ahead_adaptive, 1, "Adaptive session selection");
#undef AHEAD_SETTING

/* Keep speculation bounded even at the largest configured window. */
static bool
ahead_reserve(unsigned kib)
{
	unsigned used;
	do {
		used = atomic_load_acq_int(&ahead_reserved_kib);
		if (used > 65536 - kib)
			return false;
	} while (!atomic_cmpset_int(&ahead_reserved_kib, used, used + kib));
	return true;
}
XS_STAT(ahead_active, "Current read-ahead windows");
XS_STAT(ahead_grants, "Verified read-ahead leases");
XS_STAT(ahead_misses, "Unavailable read-ahead windows");
XS_STAT(ahead_requests, "Submitted asynchronous READs");
XS_STAT(ahead_hits, "Reads starting with pending or completed data");
XS_STAT(ahead_drops, "Windows discarded on seek, break or error");

/* The extra open on the primary session supplies the coherence lease.
 * Compare its index with the pinned file before publishing the window. */
static bool
ahead_open(struct xmount *m, struct live_file *lf, const char *path, uint64_t off)
{
	struct xs_mux *q = m->mux;
	struct xhandle guard;
	uint64_t original, other;
	uint8_t key[16];
	unsigned per_lane = m->read_depth;
	unsigned kib = m->read_kib;

	/* Snapshot inherited defaults once, before sizing the ring. */
	if (!per_lane)
		per_lane = atomic_load_acq_int(&ahead_depth);
	if (!kib)
		kib = atomic_load_acq_int(&ahead_kib);
	/* One additional slot lets us replace a completed request while
	 * the caller still owns its response for the user copy. */
	unsigned slots = per_lane * m->connections + 1;
	if (!stripe_ready(m, lf, path) ||
	    file_index(m, &lf->part[0], &original))
		return false;
	sx_slock(&m->gate);
	if (!m->ahead_capable || lf->part[0].generation != m->generation) {
		sx_sunlock(&m->gate);
		return false;
	}
	unsigned epoch = atomic_load_acq_int(&q->epoch);
	uint8_t *packet = malloc(2 * MAXPATHLEN + 1024, M_SMBX, M_WAITOK);
	uint8_t *b = packet + 120;
	struct xs_call c = { .cmd = 5, .reply = packet + 2 * MAXPATHLEN + 512,
		.capacity = 512 };
	arc4random_buf(key, sizeof(key));
	int n = x_open(b, 0, path, 0x81, 1);
	if (n > 0)
		n = x_lease(b, n, key);
	int e = n < 0 ? -n : mux_send(m, &c, b, n);
	if (!e)
		e = mux_wait(q, &c);
	if (!e)
		e = x_opened(c.reply, c.len, 0, &guard);
	bool granted = !e && x_granted(c.reply, c.len, key);
	free(packet, M_SMBX);
	guard.generation = m->generation;
	sx_sunlock(&m->gate);
	if (e)
		return false;
	if (!granted || file_index(m, &guard, &other) || other != original ||
	    epoch != atomic_load_acq_int(&q->epoch)) {
		(void)private_rpc(m, &guard, NULL, 0, 0);
		return false;
	}
	/* Bound speculative kernel memory across all mounts. */
	if (atomic_fetchadd_int(&ahead_active, 1) >= 16 ||
	    !ahead_reserve(slots * kib)) {
		atomic_subtract_int(&ahead_active, 1);
		(void)private_rpc(m, &guard, NULL, 0, 0);
		return false;
	}
	struct ahead_window *a = malloc(sizeof(*a) + slots * sizeof(a->ticket[0]),
	    M_SMBX, M_WAITOK | M_ZERO);
	a->guard = guard;
	a->epoch = epoch;
	a->cursor = a->next = off;
	a->slots = slots;
	a->depth = per_lane;
	a->unit = kib * 1024;
	a->budget = slots * kib;
	lf->ahead = a;
	mtx_lock(&q->q);
	q->watchers++;
	cv_signal(&q->event);
	mtx_unlock(&q->q);
	atomic_add_int(&ahead_grants, 1);
	return true;
}

static void
ahead_retire(struct ahead_window *a)
{
	struct xs_call *c = &a->ticket[a->head].call;
	if (c->payload)
		m_freem(c->payload);
	if (c->owned)
		io_release(c->source->mux, c->owned, false, c->pooled);
	a->head = (a->head + 1) % a->slots;
	a->count--;
}

/* Drain before releasing the addresses registered in the receive queues. */
static void
ahead_close(struct xmount *m, struct live_file *lf)
{
	struct ahead_window *a = lf->ahead;
	if (!a)
		return;
	while (a->count) {
		struct xs_call *c = &a->ticket[a->head].call;
		(void)mux_wait(c->source->mux, c);
		ahead_retire(a);
	}
	mtx_lock(&m->mux->q);
	m->mux->watchers--;
	mtx_unlock(&m->mux->q);
	(void)private_rpc(m, &a->guard, NULL, 0, 0);
	atomic_subtract_int(&ahead_reserved_kib, a->budget);
	free(a, M_SMBX);
	lf->ahead = NULL;
	atomic_subtract_int(&ahead_active, 1);
}

/* Forecast completion using queue occupancy and a smoothed round-trip
 * time. Only one queue is locked at a time. Credits are a hint here:
 * mux_send always performs the actual reservation. Rotate ties. */
static unsigned
ahead_pick(struct xmount *m, struct ahead_window *a)
{
	unsigned first = a->turn % m->connections;
	if (m->connections == 1 || !atomic_load_acq_int(&ahead_adaptive))
		return first;
	unsigned chosen = m->connections;
	uint64_t best = UINT64_MAX;
	for (unsigned j = 0; j < m->connections; j++) {
		unsigned i = (first + j) % m->connections;
		struct xmount *lane = stripe_lane(m, i);
		struct xs_mux *q = lane->mux;
		mtx_lock(&q->q);
		unsigned active = q->active, latency = q->latency_us;
		unsigned credits = lane->session.credits;
		bool failed = q->error != 0;
		mtx_unlock(&q->q);
		if (failed || !credits || active >= a->depth ||
		    active >= atomic_load_acq_int(&depth))
			continue;
		/* Give every idle, unmeasured connection an initial request. */
		uint64_t score = latency ? (uint64_t)(active + 1) * latency :
		    (active ? UINT32_MAX : 0);
		if (credits < xs_cost(a->unit))
			score += 1000000;
		if (score < best) {
			chosen = i;
			best = score;
		}
	}
	/* Only demand I/O may wait for a slot. */
	if (chosen == m->connections && !a->count)
		return first;
	if (chosen < m->connections && chosen != first)
		atomic_add_int(&ahead_redirects, 1);
	return chosen;
}

/* Pin all generations while sending. Use the actual size after credit
 * reservation so a shortened request never creates an offset gap. */
static int
ahead_fill(struct xmount *m, struct live_file *lf, bool early)
{
	static unsigned *const lanes[] = { &lane0_io, &lane1_io, &lane2_io, &lane3_io };
	struct ahead_window *a = lf->ahead;
	uint8_t packet[224];
	unsigned target = a->slots - (early ? 0 : 1);
	while (a->count < target && a->next < a->guard.size) {
		unsigned i = ahead_pick(m, a);
		if (i == m->connections)
			break;
		struct xmount *lane = stripe_lane(m, i);
		struct ahead_ticket *t = &a->ticket[(a->head + a->count) % a->slots];
		struct xs_call *c = &t->call;
		/* The receive path overwrites every byte it publishes. */
		memset(c, 0, sizeof(*c));
		t->decoded = false;
		t->used = 0;
		c->cmd = 8;
		c->direct = true;
		c->source = lane;
		c->reply = t->small;
		unsigned unit = lane->session.multi ?
		    MIN(lane->session.max_read, a->unit) : lane->chunk;
		c->t.size = MIN(unit, a->guard.size - a->next);
		c->capacity = c->t.size + 256;
		int n = x_io(packet + 120, 0, &lf->part[i], 0, a->next, c->t.size);
		int e = n < 0 ? -n : mux_send(lane, c, packet + 120, n);
		if (e)
			return e;
		a->next += c->t.size;
		a->turn = i + 1;
		if (early)
			atomic_add_int(&ahead_refills, 1);
		a->count++;
		atomic_add_int(lanes[i], 1);
		atomic_add_int(&ahead_requests, 1);
	}
	return 0;
}

/* Only the VOP thread accesses user memory. A seek or lost lease drops
 * this window. A partially delivered prefix must never be copied twice. */
static bool
ahead_read(struct xmount *m, struct live_file *lf, const char *path,
    struct uio *u, int *error)
{
	if (m->dialect < 2 || !u->uio_resid ||
	    !atomic_cmpset_acq_int(&lf->ahead_busy, 0, 1))
		return false;
	struct ahead_window *a = lf->ahead;
	ssize_t before = u->uio_resid;
	unsigned held = 0;
	bool discard = false;
	int e = 0;

	if (!atomic_load_acq_int(&ahead_enabled) || lf->ahead_disabled ||
	    lf->file.size < XS_MAX_IO) {
		discard = a != NULL;
		goto out;
	}
	if (!a) {
		if (u->uio_offset || before < 4096)
			goto out;
		if (!ahead_open(m, lf, path, u->uio_offset)) {
			atomic_add_int(&ahead_misses, 1);
			lf->ahead_disabled = true;
			goto out;
		}
		a = lf->ahead;
	}
	if (a->cursor != (uint64_t)u->uio_offset) {
		discard = true;
		goto out;
	}
	for (unsigned i = 0; i < m->connections; i++) {
		struct xmount *lane = stripe_lane(m, i);
		sx_slock(&lane->gate);
		held++;
		if (lane->generation != lf->part[i].generation) {
			discard = true;
			goto out;
		}
	}
	if (a->count)
		atomic_add_int(&ahead_hits, 1);
	while (u->uio_resid && a->cursor < a->guard.size) {
		if (a->epoch != atomic_load_acq_int(&m->mux->epoch) ||
		    ahead_fill(m, lf, false)) {
			discard = true;
			break;
		}
		struct ahead_ticket *t = &a->ticket[a->head];
		struct xs_call *c = &t->call;
		if (!t->decoded) {
			if (mux_wait(c->source->mux, c) || c->eof) {
				discard = true;
				break;
			}
			int n = x_done(c->reply, c->len, 0, 0, c->t.size, &t->start);
			if (n <= 0 || (unsigned)n != c->t.size) {
				discard = true;
				break;
			}
			t->length = n;
			t->decoded = true;
			/* Refill before uiomove, including partial application
			 * reads that leave this reply pinned for the next VOP. */
			if (a->epoch != atomic_load_acq_int(&m->mux->epoch) ||
			    ahead_fill(m, lf, true)) {
				discard = true;
				break;
			}
			if (c->payload)
				m_adj(c->payload, 32 + 64 + t->start);
		}
		if (a->epoch != atomic_load_acq_int(&m->mux->epoch)) {
			discard = true;
			break;
		}
		unsigned take = MIN(t->length - t->used, u->uio_resid);
		if (c->payload) {
			e = m_mbuftouio(u, c->payload, take);
			if (!e)
				m_adj(c->payload, take);
		} else
			e = uiomove(c->reply + t->start + t->used, take, u);
		if (e) {
			discard = true;
			break;
		}
		a->cursor += take;
		t->used += take;
		if (t->used == t->length)
			ahead_retire(a);
	}
	/* Keep requests in flight while the application processes this block. */
	if (!discard && a->cursor < a->guard.size && ahead_fill(m, lf, false))
		discard = true;
out:
	while (held) {
		held--;
		sx_sunlock(&stripe_lane(m, held)->gate);
	}
	if (discard) {
		atomic_add_int(&ahead_drops, 1);
		ahead_close(m, lf);
		lf->ahead_disabled = true;
	}
	atomic_store_rel_int(&lf->ahead_busy, 0);
	*error = e;
	return e || before != u->uio_resid;
}
