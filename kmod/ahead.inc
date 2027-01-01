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
	unsigned epoch; /* Lease epoch at CREATE. */
	unsigned write_epoch;
	uint32_t path_hash;
	unsigned head, count, turn, slots;
	unsigned depth, unit,
	    budget; /* Per-lane depth, bytes per READ, total KiB. */
	uint64_t cursor; /* Next byte to deliver to VFS. */
	uint64_t next; /* First byte not yet submitted. */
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
	int error = sysctl_handle_int(oidp, &value, 0, req);
	if (error || !req->newptr)
		return error;
	if (value < 0 || value > arg2 || (setting == &ahead_depth && !value) ||
	    (setting == &ahead_kib && (!value || value % 64)))
		return EINVAL;
	atomic_store_rel_int(setting, value);
	return 0;
}

#define AHEAD_SETTING(name, var, maxval, desc)                                 \
	SYSCTL_PROC(_vfs_smbxfs, OID_AUTO, name,                               \
	    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, &var, maxval,           \
	    ahead_setting, "I", desc)
AHEAD_SETTING(readahead, ahead_enabled, 1, "Lease-protected sequential reads");
AHEAD_SETTING(readahead_depth, ahead_depth, 8, "Reads per connection (1..8)");
AHEAD_SETTING(
    readahead_kib, ahead_kib, 1024, "READ size in KiB (64..1024, step 64)");
AHEAD_SETTING(
    readahead_adaptive, ahead_adaptive, 1, "Adaptive session selection");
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
open_ahead_window(struct xmount *mount, struct live_file *live,
    const struct xnode *node, uint64_t off)
{
	const char *path = node->path;
	unsigned write_epoch = local_write_epoch(node->hash);
	struct xs_mux *mux = mount->mux;
	struct xhandle guard;
	uint64_t guard_index;
	uint8_t key[16];
	unsigned per_lane = mount->read_depth;
	unsigned kib = mount->read_kib;

	/* Snapshot inherited defaults once, before sizing the ring. */
	if (!per_lane)
		per_lane = atomic_load_acq_int(&ahead_depth);
	if (!kib)
		kib = atomic_load_acq_int(&ahead_kib);
	/* One additional slot lets us replace a completed request while
	 * the caller still owns its response for the user copy. */
	unsigned slots = per_lane * mount->connections + 1;
	/* Skip the extra opens and QUERY_INFO on servers without leases.
	 * Ordinary striped I/O still prepares its own handles on demand. */
	sx_slock(&mount->gate);
	bool supports_leases = mount->ahead_capable;
	sx_sunlock(&mount->gate);
	if (!supports_leases || !stripe_ready(mount, live, path))
		return false;
	sx_slock(&mount->gate);
	if (!mount->ahead_capable ||
	    live->part[0].generation != mount->generation) {
		sx_sunlock(&mount->gate);
		return false;
	}
	unsigned epoch = atomic_load_acq_int(&mux->epoch);
	uint8_t *packet = malloc(2 * MAXPATHLEN + 1024, M_SMBX, M_WAITOK);
	uint8_t *body = packet + 120;
	struct xs_call call = { .cmd = 5,
		.reply = packet + 2 * MAXPATHLEN + 512,
		.capacity = 512 };
	arc4random_buf(key, sizeof(key));
	int n = x_open(body, 0, path, 0x81, 1);
	if (n > 0)
		n = x_lease(body, n, key);
	int error = n < 0 ? -n : mux_send(mount, &call, body, n);
	if (!error)
		error = mux_wait(mux, &call);
	if (!error)
		error = x_opened(call.reply, call.len, 0, &guard);
	bool granted = !error && x_granted(call.reply, call.len, key);
	free(packet, M_SMBX);
	guard.generation = mount->generation;
	sx_sunlock(&mount->gate);
	if (error)
		return false;
	if (!granted || query_file_index(mount, &guard, &guard_index) ||
	    guard_index != live->server_index ||
	    epoch != atomic_load_acq_int(&mux->epoch)) {
		(void)private_rpc(mount, &guard, NULL, 0, 0);
		return false;
	}
	/* Bound speculative kernel memory across all mounts. */
	if (atomic_fetchadd_int(&ahead_active, 1) >= 16 ||
	    !ahead_reserve(slots * kib)) {
		atomic_subtract_int(&ahead_active, 1);
		(void)private_rpc(mount, &guard, NULL, 0, 0);
		return false;
	}
	struct ahead_window *window =
	    malloc(sizeof(*window) + slots * sizeof(window->ticket[0]), M_SMBX,
		M_WAITOK | M_ZERO);
	window->guard = guard;
	window->epoch = epoch;
	window->path_hash = node->hash;
	window->write_epoch = write_epoch;
	window->cursor = window->next = off;
	window->slots = slots;
	window->depth = per_lane;
	window->unit = kib * 1024;
	window->budget = slots * kib;
	live->ahead = window;
	mtx_lock(&mux->q);
	mux->watchers++;
	cv_signal(&mux->event);
	mtx_unlock(&mux->q);
	atomic_add_int(&ahead_grants, 1);
	return true;
}

static void
retire_ahead_ticket(struct ahead_window *window)
{
	struct xs_call *call = &window->ticket[window->head].call;
	release_call_buffers(call);
	window->head = ring_tail(window->head, 1, window->slots);
	window->count--;
}

/* Drain before releasing the addresses registered in the receive queues. */
static void
ahead_close(struct xmount *mount, struct live_file *live)
{
	struct ahead_window *window = live->ahead;
	if (!window)
		return;
	while (window->count) {
		struct xs_call *call = &window->ticket[window->head].call;
		(void)mux_wait(call->source->mux, call);
		retire_ahead_ticket(window);
	}
	mtx_lock(&mount->mux->q);
	mount->mux->watchers--;
	mtx_unlock(&mount->mux->q);
	(void)private_rpc(mount, &window->guard, NULL, 0, 0);
	atomic_subtract_int(&ahead_reserved_kib, window->budget);
	free(window, M_SMBX);
	live->ahead = NULL;
	atomic_subtract_int(&ahead_active, 1);
}

/* Forecast completion using queue occupancy and a smoothed round-trip
 * time. Only one queue is locked at a time. Credits are a hint here:
 * mux_send always performs the actual reservation. Rotate ties. */
static unsigned
choose_read_lane(struct xmount *mount, struct ahead_window *window)
{
	unsigned first_lane = window->turn;
	if (mount->connections == 1 || !atomic_load_acq_int(&ahead_adaptive))
		return first_lane;
	unsigned chosen_lane = mount->connections;
	const unsigned max_active =
	    MIN(window->depth, atomic_load_acq_int(&depth));
	const unsigned required_credits = xs_cost(window->unit);
	uint64_t best_score = UINT64_MAX;
	for (unsigned j = 0; j < mount->connections; j++) {
		unsigned i = ring_tail(first_lane, j, mount->connections);
		struct xmount *lane = stripe_lane(mount, i);
		struct xs_mux *mux = lane->mux;
		mtx_lock(&mux->q);
		unsigned active = mux->active, latency = mux->latency_us;
		unsigned credits = lane->session.credits;
		bool failed = mux->error != 0;
		mtx_unlock(&mux->q);
		if (failed || !credits || active >= max_active)
			continue;
		/* Give every idle, unmeasured connection an initial request. */
		uint64_t score = latency ? (uint64_t)(active + 1) * latency :
					   (active ? UINT32_MAX : 0);
		if (credits < required_credits)
			score += 1000000;
		if (score < best_score) {
			chosen_lane = i;
			best_score = score;
			/* Zero is the minimum and the first equal score wins.
			 */
			if (!score)
				break;
		}
	}
	/* Only demand I/O may wait for a slot. */
	if (chosen_lane == mount->connections && !window->count)
		return first_lane;
	if (chosen_lane < mount->connections && chosen_lane != first_lane)
		atomic_add_int(&ahead_redirects, 1);
	return chosen_lane;
}

/* Pin all generations while sending. Use the actual size after credit
 * reservation so a shortened request never creates an offset gap. */
static int
fill_ahead_window(struct xmount *mount, struct live_file *live, bool early)
{
	struct ahead_window *window = live->ahead;
	uint8_t packet[224];
	unsigned target = window->slots - (early ? 0 : 1);
	while (window->count < target && window->next < window->guard.size) {
		unsigned i = choose_read_lane(mount, window);
		if (i == mount->connections)
			break;
		struct xmount *lane = stripe_lane(mount, i);
		struct ahead_ticket *ticket = &window->ticket[ring_tail(
		    window->head, window->count, window->slots)];
		struct xs_call *call = &ticket->call;
		/* The receive path overwrites every byte it publishes. */
		memset(call, 0, sizeof(*call));
		ticket->decoded = false;
		ticket->used = 0;
		call->cmd = 8;
		call->direct = true;
		call->source = lane;
		call->reply = ticket->small;
		unsigned unit =
		    MIN(session_io_limit(lane, false), window->unit);
		call->t.size = MIN(unit, window->guard.size - window->next);
		call->capacity = call->t.size + 256;
		int n = x_io(packet + 120, 0, &live->part[i], 0, window->next,
		    call->t.size);
		int error = n < 0 ? -n : mux_send(lane, call, packet + 120, n);
		if (error) {
			/* A failed submission is outside the ring's drain
			 * count. */
			release_call_buffers(call);
			return error;
		}
		window->next += call->t.size;
		window->turn = ring_tail(i, 1, mount->connections);
		if (early)
			atomic_add_int(&ahead_refills, 1);
		window->count++;
		atomic_add_int(lane_io_count[i], 1);
		atomic_add_int(&ahead_requests, 1);
	}
	return 0;
}

/* Validate before reusing a partial reply and after any blocking wait. */
static bool
ahead_stale(struct xmount *mount, const struct ahead_window *window)
{
	return window->epoch != atomic_load_acq_int(&mount->mux->epoch) ||
	    window->write_epoch != local_write_epoch(window->path_hash);
}

/* Only the VOP thread accesses user memory. A seek or lost lease drops
 * this window. A partially delivered prefix must never be copied twice. */
static bool
ahead_read(struct xmount *mount, struct live_file *live,
    const struct xnode *node, struct uio *uio, int *read_error)
{
	/* File size at CREATE cannot change for this live handle. Avoid
	 * taking the window interlock when the file will never qualify. */
	if (mount->dialect < 2 || !uio->uio_resid ||
	    live->file.size < XS_MAX_IO ||
	    !atomic_cmpset_acq_int(&live->ahead_busy, 0, 1))
		return false;
	struct ahead_window *window = live->ahead;
	ssize_t initial_resid = uio->uio_resid;
	unsigned locked_lanes = 0;
	bool discard = false;
	int error = 0;

	if (!atomic_load_acq_int(&ahead_enabled) || live->ahead_disabled) {
		discard = window != NULL;
		goto out;
	}
	if (!window) {
		if (uio->uio_offset || initial_resid < 4096)
			goto out;
		if (!open_ahead_window(mount, live, node, uio->uio_offset)) {
			atomic_add_int(&ahead_misses, 1);
			live->ahead_disabled = true;
			goto out;
		}
		window = live->ahead;
	}
	if (window->cursor != (uint64_t)uio->uio_offset ||
	    ahead_stale(mount, window)) {
		discard = true;
		goto out;
	}
	for (unsigned i = 0; i < mount->connections; i++) {
		struct xmount *lane = stripe_lane(mount, i);
		sx_slock(&lane->gate);
		locked_lanes++;
		if (lane->generation != live->part[i].generation) {
			discard = true;
			goto out;
		}
	}
	if (window->count)
		atomic_add_int(&ahead_hits, 1);
	while (uio->uio_resid && window->cursor < window->guard.size) {
		if (ahead_stale(mount, window) ||
		    fill_ahead_window(mount, live, false)) {
			discard = true;
			break;
		}
		struct ahead_ticket *ticket = &window->ticket[window->head];
		struct xs_call *call = &ticket->call;
		if (!ticket->decoded) {
			if (mux_wait(call->source->mux, call) || call->eof) {
				discard = true;
				break;
			}
			int n = x_done(call->reply, call->len, 0, 0,
			    call->t.size, &ticket->start);
			if (n <= 0 || (unsigned)n != call->t.size) {
				discard = true;
				break;
			}
			ticket->length = n;
			ticket->decoded = true;
			/* Refill before uiomove, including partial application
			 * reads that leave this reply pinned for the next VOP.
			 */
			if (ahead_stale(mount, window) ||
			    fill_ahead_window(mount, live, true)) {
				discard = true;
				break;
			}
			if (call->payload)
				m_adj(call->payload, 32 + 64 + ticket->start);
		}
		if (ahead_stale(mount, window)) {
			discard = true;
			break;
		}
		unsigned take =
		    MIN(ticket->length - ticket->used, uio->uio_resid);
		if (call->payload) {
			error = m_mbuftouio(uio, call->payload, take);
			/* A full reply will be freed immediately. For partial
			 * reads, drop consumed mbufs before the next VOP. */
			if (!error && take < ticket->length - ticket->used) {
				m_adj(call->payload, take);
				while (call->payload && !call->payload->m_len)
					call->payload = m_free(call->payload);
			}
		} else
			error =
			    uiomove(call->reply + ticket->start + ticket->used,
				take, uio);
		if (error) {
			discard = true;
			break;
		}
		window->cursor += take;
		ticket->used += take;
		if (ticket->used == ticket->length)
			retire_ahead_ticket(window);
	}
	/* Keep requests in flight while the application processes this block.
	 */
	if (!discard && window->cursor < window->guard.size &&
	    fill_ahead_window(mount, live, false))
		discard = true;
out:
	while (locked_lanes) {
		locked_lanes--;
		sx_sunlock(&stripe_lane(mount, locked_lanes)->gate);
	}
	if (discard) {
		atomic_add_int(&ahead_drops, 1);
		ahead_close(mount, live);
		live->ahead_disabled = true;
	}
	atomic_store_rel_int(&live->ahead_busy, 0);
	*read_error = error;
	return error || initial_resid != uio->uio_resid;
}
