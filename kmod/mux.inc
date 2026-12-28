/* SPDX-License-Identifier: BSD-2-Clause
 * The send path takes txlock before q. The reader needs only q and can return
 * credits while a sender sleeps with txlock held. Never hold the queue mutex
 * during socket I/O, crypto dispatch or a user copy.
 */
#include <sys/sockopt.h>
#include "compound.h"
#define XS_SLOTS 32
#define XS_RX (XS_MAX_IO + 4096)

/*
 * A slot borrows this caller-owned object from submission through completion.
 * Keep its address stable because the waiter sleeps on it. A READ can return
 * inline bytes, an owned linear allocation, or a detached mbuf chain. A WRITE
 * hands its payload chain to send_payload before waiting.
 */
struct xs_call {
	struct xmount *source; /* Owns the ticket and its reply buffer. */
	struct ticket t;
	sbintime_t sent_at;
	struct mbuf *payload;
	uint64_t group;
	bool related;
	unsigned cmd, len, capacity;
	uint8_t *reply;
	int error;
	bool complete, direct, waiting, eof, pooled;
	uint8_t *owned;
};

/*
 * Connection state. The mutex q protects slot membership, credits, counters of
 * active users, and the spare buffers. The reader alone consumes inbox. A
 * lease break increments epoch atomically for readers outside q.
 */
struct xs_mux {
	struct sx txlock;
	struct mtx q;
	struct cv event;
	struct xs_call *slot[XS_SLOTS];
	unsigned latency_us; /* Smoothed READ completion time for this session. */
	unsigned watchers; /* Readers with an outstanding read lease. */
	unsigned active, users, meta, epoch, sndroom;
	uint8_t *spare[2];
	struct mbuf *inbox; /* accessed by the receive thread alone */
	bool stop, exited;
	int error;
};

#include "lane_stats.inc"

static unsigned depth = 8, block_kib = 1024, readers_peak, recycled,
		gcm_sessions;
static unsigned tx_busy, wait_switches, io_allocs, small_io, meta_peak;
static unsigned breaks_seen, adjusted, handoffs, rx_chains;
XS_STAT(tx_busy, "Contended transmit locks");
XS_STAT(wait_switches, "Voluntary context switches while waiting for replies");
XS_STAT(io_allocs, "Stream and receive buffer allocations");
XS_STAT(small_io, "Single-slot stream calls");
XS_STAT(meta_peak, "Concurrent private metadata requests");
XS_STAT(breaks_seen, "Read lease revocations");
XS_STAT(adjusted, "Windows scaled down under contention");
XS_STAT(handoffs, "Read buffers transferred to waiting VOPs");
XS_STAT(rx_chains, "Socket mbuf chains consumed");

#include "pool.inc"

/*
 * Validate a temporary sysctl value before publishing it. A reduced depth
 * limits future submissions while already reserved calls drain normally.
 */
static int
mux_setting(SYSCTL_HANDLER_ARGS)
{
	unsigned *setting = arg1;
	int value = atomic_load_acq_int(setting);
	int e = sysctl_handle_int(oidp, &value, 0, req);
	if (e || !req->newptr)
		return e;
	if (value < 1 || value > arg2 || (setting == &block_kib && value % 64))
		return EINVAL;
	atomic_store_rel_int(setting, value);
	return 0;
}

SYSCTL_PROC(_vfs_smbxfs, OID_AUTO, depth,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, &depth, XS_SLOTS, mux_setting,
    "I", "Outstanding limit (1..32)");
SYSCTL_PROC(_vfs_smbxfs, OID_AUTO, block_kib,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, &block_kib, 1024, mux_setting,
    "I", "Request KiB (64..1024, step 64)");
XS_STAT(readers_peak, "Maximum concurrent data operations per mount");
XS_STAT(recycled, "Submissions after reusing a window slot");
XS_STAT(gcm_sessions, "AES-128-GCM mounts");

/*
 * Different mounts contribute to the same global maximum. Retry only while the
 * observed peak remains below the candidate.
 */
static void
record_peak(unsigned *p, unsigned value)
{
	unsigned v = atomic_load_acq_int(p);
	while (v < value && !atomic_cmpset_int(p, v, value))
		v = atomic_load_acq_int(p);
}

/*
 * Hold q while detaching all tickets. Preserve the first failure for later
 * submissions, wake individual reply waiters and unblock senders waiting for
 * space. The caller still owns each reply and any attached payload.
 */
static void
mux_fail(struct xs_mux *q, int e)
{
	mtx_assert(&q->q, MA_OWNED);
	if (!q->error) {
		atomic_add_int(&q->epoch, 1);
		q->error = e;
	}
	for (unsigned i = 0; i < XS_SLOTS; i++) {
		struct xs_call *c = q->slot[i];
		if (!c)
			continue;
		c->error = q->error;
		c->complete = true;
		q->slot[i] = NULL;
		if (c->waiting)
			wakeup_one(c);
	}
	q->active = 0;
	cv_broadcast(&q->event);
}

/*
 * Request a chain from the socket only when inbox is empty. The socket may
 * return part of one TCP record or bytes from several. An empty successful
 * receive indicates connection shutdown.
 */
static int
mux_fill(struct xmount *m)
{
	struct uio u = { .uio_resid = 128 * 1024,
		.uio_rw = UIO_READ,
		.uio_segflg = UIO_SYSSPACE,
		.uio_td = curthread };
	int flags = 0;
	int e = soreceive(
	    m->so, NULL, &u, &m->mux->inbox, NULL, &flags);
	if (e || !m->mux->inbox)
		return e ? e : ENOTCONN;
	atomic_add_int(&rx_chains, 1);
	return 0;
}

#include "mbuf.inc"

/*
 * Consume an exact byte count from the reader's inbox. Release exhausted mbufs
 * and retain any suffix for the next field or TCP record.
 */
static int
mux_take(struct xmount *m, uint8_t *dst, unsigned left)
{
	struct xs_mux *q = m->mux;
	while (left) {
		int e;
		if (!q->inbox && (e = mux_fill(m)))
			return e;
		struct mbuf *b = q->inbox;
		unsigned n = MIN((unsigned)b->m_len, left);
		memcpy(dst, mtod(b, uint8_t *), n);
		dst += n;
		left -= n;
		b->m_data += n;
		b->m_len -= n;
		if (!b->m_len)
			q->inbox = m_free(b);
	}
	return 0;
}

/*
 * Read a single direct TCP record. Lengths include each SMB2 header and any
 * inter-command padding. A count of zero consumes an invalidation hint without
 * retiring a ticket. The caller owns any replacement buffer or detached chain,
 * including on an error path.
 */
static int
mux_frame(struct xmount *m, uint8_t **buf, unsigned lengths[XS_PARTS],
    unsigned *count, bool *pooled, struct mbuf **chain)
{
	unsigned tr = m->session.seal ? 52 : 0;
	uint8_t prefix[4];
	int e = mux_take(m, prefix, 4);
	if (e)
		return e;
	unsigned n = be32dec(prefix);
	if ((n < tr + 64 && n != 108) || n > XS_RX + tr + 64)
		return EPROTO;
	uint8_t *p = *buf + 56;
	unsigned have = 0;
	/*
	 * For a large signed READ, inspect the fixed header only to choose the
	 * representation. signed_read verifies the whole record before the
	 * receiver can publish it. Other replies retain the bytes already
	 * consumed.
	 */
	if (n > 4096) {
		if (!tr && m->dialect < 3) {
			if ((e = mux_take(m, p, 80)))
				return e;
			have = 80;
			if (!memcmp(p, "\xfeSMB", 4) && le16dec(p + 4) == 64 &&
			    !le32dec(p + 8) && le16dec(p + 12) == 8 &&
			    (p[16] & 9) == 9 && !le32dec(p + 20) &&
			    le64dec(p + 40) == m->session.sid) {
				lengths[0] = n;
				*count = 1;
				return signed_read(m, p, n, chain);
			}
		}
		*buf = io_buffer(m->mux, n + 152, false, pooled);
		if (have)
			memcpy(*buf + 56, p, have);
		p = *buf + 56;
	}
	uint8_t *frame = p - tr - 4;
	if ((e = mux_take(m, frame + 4 + have, n - have)))
		return e;
	if (discard_hint(frame + 4, n)) {
		atomic_add_int(&m->mux->epoch, 1);
		XD(m, XD_CACHE, "lease_break");
		atomic_add_int(&breaks_seen, 1);
		*count = 0; /* consumed notification, no pending call */
		return 0;
	}
	if (n < tr + 64)
		return EPROTO;
	if (tr &&
	    (memcmp(frame + 4, "\xfdSMB", 4) || le32dec(frame + 40) != n - tr ||
		le16dec(frame + 46) != 1 ||
		le64dec(frame + 48) != m->session.sid))
		return EPROTO;
	if (tr && (e = protect(m, p, n - tr, false)))
		return e;
	/*
	 * An encrypted record authenticates all members together. For
	 * cleartext, validate the framing first, then verify each member using
	 * its padded length.
	 */
	int parts = xs_parts(p, n - tr, lengths);
	if (parts < 0)
		return -parts;
	*count = parts;
	for (unsigned i = 0; i < *count; i++) {
		unsigned len = lengths[i];
		bool pending = !tr && *count == 1 && le32dec(p + 8) == 0x103 &&
		    (p[16] & 2);
		if (!tr && !pending) {
			/* The digest scratch overlaps the next header. Restore
			 * it before inspecting any subsequent member of the
			 * chain. */
			uint8_t save[32];
			if (i + 1 < *count)
				memcpy(save, p + len, sizeof(save));
			if (!(p[16] & 8) || (e = protect(m, p, len, false)))
				return e ? e : EAUTH;
			if (i + 1 < *count)
				memcpy(p + len, save, sizeof(save));
		}
		if (le64dec(p + 40) != m->session.sid &&
		    !(i && (p[16] & 4) && le64dec(p + 40) == UINT64_MAX))
			return EPROTO;
		p += len;
	}
	return 0;
}

/*
 * Check every member against the same submitted group under q before retiring
 * any ticket. These metadata commands cost one credit each, so their IDs are
 * consecutive. Separate replies use ordinary MessageId lookup.
 */
static int
mux_group(
    struct xs_mux *q, const uint8_t *p, const unsigned *lengths, unsigned count)
{
	uint64_t first = le64dec(p + 24), group = 0;
	for (unsigned i = 0; i < count; i++) {
		if (first > UINT64_MAX - i || le64dec(p + 24) != first + i)
			return EPROTO;
		struct xs_call *c = NULL;
		for (unsigned j = 0; j < XS_SLOTS; j++)
			if (q->slot[j] && q->slot[j]->t.mid == first + i) {
				c = q->slot[j];
				break;
			}
		if (!c || !c->related || le16dec(p + 12) != c->cmd ||
		    (i && c->group != group))
			return EPROTO;
		group = c->group;
		p += lengths[i];
	}
	return 0;
}

/*
 * Process one response with q held. A notification or interim reply leaves the
 * ticket table intact. A server status is local to one ticket. A header or
 * accounting error returns to the reader to fail the connection.
 */
static int
mux_complete(struct xmount *m, uint8_t *p, unsigned length, uint8_t **owner,
    bool pooled, struct mbuf **chain)
{
	struct xs_mux *q = m->mux;
	uint64_t id = le64dec(p + 24), first = UINT64_MAX;
	/* Only R leases are requested. An ACK-required break is unsupported. */
	if (id == UINT64_MAX && le16dec(p + 12) == 18 && !le32dec(p + 8)) {
		if (length < 44 || le16dec(p + 64) != 44 ||
		    (le32dec(p + 68) & 1))
			return EPROTO;
		XD(m, XD_CACHE, "lease_break");
		atomic_add_int(&q->epoch, 1);
		atomic_add_int(&breaks_seen, 1);
		return 0;
	}
	unsigned slot = XS_SLOTS;
	for (unsigned i = 0; i < XS_SLOTS; i++) {
		if (!q->slot[i])
			continue;
		first = MIN(first, q->slot[i]->t.mid);
		if (q->slot[i]->t.mid == id)
			slot = i;
	}
	if (slot == XS_SLOTS)
		return EPROTO;
	struct xs_call *c = q->slot[slot];
	if (le16dec(p + 12) != c->cmd)
		return EPROTO;
	uint32_t status = le32dec(p + 8);
	XD_REPLY(m, c->cmd, id, status);
	int e = xs_response(&m->session, &c->t, le16dec(p + 14),
	    status == 0x103, p[16] & 2, le64dec(p + 32));
	if (e)
		return e;
	XD(m, XD_CREDIT, "grant mid=%ju grant=%u balance=%u active=%u",
	    (uintmax_t)id, (unsigned)le16dec(p + 14),
	    (unsigned)m->session.credits, q->active);
	if (status == 0x103) {
		atomic_add_int(&pending_count, 1);
		return 0;
	}
	if (id != first)
		atomic_add_int(&reordered, 1);
	if (status == 0xc0000011 && c->cmd == 8 && c->direct) {
		/* EOF is a normal short read after verification and credit
		 * accounting. Do not parse the SMB error as data. */
		c->eof = true;
		atomic_add_int(&read_eof, 1);
	} else
		c->error = nt_error(status);
	if (!c->error && !c->eof) {
		if (length > c->capacity)
			return EPROTO;
		/*
		 * Clear the source pointer on transfer so only the waiter
		 * releases the payload. A compound record cannot be donated to
		 * an individual ticket.
		 */
		if (*chain) {
			if (length < 16)
				return EPROTO;
			/* Only the stream path parses a detached READ header.
			 * The locked RPC path linearises once, in its own
			 * thread. */
			if (c->direct)
				memcpy(c->reply, p + 64, 16);
			c->payload = *chain;
			*chain = NULL;
		} else if (c->direct && owner) {
			c->owned = *owner;
			c->pooled = pooled;
			*owner = NULL;
			c->reply = p + 64;
			atomic_add_int(&handoffs, 1);
		} else
			memcpy(c->reply, p + 64, length);
		c->len = length;
		if (c->cmd == 8)
			lane_complete(m, c, p + 64, length);
	}
	q->slot[slot] = NULL;
	q->active--;
	c->complete = true;
	if (c->waiting) {
		atomic_add_int(&targeted, 1);
		wakeup_one(c);
	}
	/* Only the serialized sender can be waiting here while active. */
	cv_signal(&q->event);
	return 0;
}

/*
 * The connection owns one reader thread. Socket reads and verification can
 * block. After reacquiring q, discard a result if a concurrent send failure
 * has already detached the tickets. No caller buffer is touched before this
 * check.
 */
static void
mux_reader(void *arg)
{
	struct xmount *m = arg;
	struct xs_mux *q = m->mux;
	uint8_t *scratch = malloc(4096 + 152, M_SMBX, M_WAITOK);
	mtx_lock(&q->q);
	while (!q->stop && !q->error) {
		if (!q->active && !q->watchers) {
			cv_wait(&q->event, &q->q);
			continue;
		}
		mtx_unlock(&q->q);
		unsigned lengths[XS_PARTS], count = 0;
		uint8_t *buf = scratch;
		bool pooled = false;
		struct mbuf *chain = NULL;
		/* Only an idle timeout before the first byte is harmless.
		 * Never restart the parser in the middle of a frame. */
		int e = q->inbox ? 0 : mux_fill(m);
		if (e == EWOULDBLOCK && !q->inbox) {
			mtx_lock(&q->q);
			if (!q->active)
				continue;
			mtx_unlock(&q->q);
		}
		if (!e)
			e = mux_frame(m, &buf, lengths, &count, &pooled, &chain);
		mtx_lock(&q->q);
		uint8_t *p = buf + 56;
		if (!e && !q->error && count > 1)
			e = mux_group(q, p, lengths, count);
		for (unsigned i = 0; !e && !q->error && i < count; i++) {
			e = mux_complete(m, p, lengths[i] - 64,
			    count > 1 || buf == scratch ? NULL : &buf, pooled,
			    &chain);
			if (i + 1 < count)
				p += lengths[i];
		}
		if (e)
			XD(m, XD_ERROR, "reader errno=%d active=%u", e,
			    q->active);
		if (chain)
			m_freem(chain);
		if (buf && buf != scratch)
			free(buf, M_SMBX);
		if (e)
			mux_fail(q, e);
	}
	/* Exactly one reader reports a failed queue, including send errors.
	 * Never take the mount lock here: a synchronous RPC may own it. */
	bool notify = q->error && !q->stop;
	mtx_unlock(&q->q);
	if (notify)
		request_session(m);
	free(scratch, M_SMBX);
	m_freem(q->inbox);
	q->inbox = NULL;
	mtx_lock(&q->q);
	/* The stop waiter may release q as soon as the mutex is dropped. */
	q->exited = true;
	cv_broadcast(&q->event);
	mtx_unlock(&q->q);
	kthread_exit();
}

/*
 * Publish the queue before creating the thread. Mark a failed start as already
 * exited so the same mount teardown path can unwind it.
 */
static int
mux_start(struct xmount *m)
{
	struct xs_mux *q = malloc(sizeof(*q), M_SMBX, M_WAITOK | M_ZERO);
	m->mux = q;
	q->sndroom = send_room(m->so);
	sx_init(&q->txlock, "smbx send");
	mtx_init(&q->q, "smbx queue", NULL, MTX_DEF);
	cv_init(&q->event, "smbxrx");
	int e = kthread_add(mux_reader, m, NULL, NULL, 0, 0, "smbxrx");
	if (e)
		q->exited = true;
	return e;
}

/* The queue address stays stable for the lifetime of the mount.
 * The caller owns the mount lock and the exclusive session gate. */
static bool
mux_failed(struct xs_mux *q)
{
	mtx_lock(&q->q);
	bool failed = q->error != 0;
	if (failed)
		while (!q->exited)
			cv_wait(&q->event, &q->q);
	mtx_unlock(&q->q);
	return failed;
}

static int
mux_restart(struct xmount *m)
{
	struct xs_mux *q = m->mux;
	KASSERT(q->exited && !q->active && !q->users && !q->meta,
	    ("smbxfs queue still in use"));
	q->sndroom = send_room(m->so);
	q->epoch++;
	q->latency_us = 0;
	q->error = 0;
	q->exited = false;
	int e = kthread_add(mux_reader, m, NULL, NULL, 0, 0, "smbxrx");
	if (e) {
		q->error = e;
		q->exited = true;
	}
	return e;
}

/*
 * Unmount drains vnode users first. Wait for the reader to release its private
 * scratch area and inbox before destroying synchronization objects or dropping
 * the socket reference.
 */
static void
mux_stop(struct xs_mux *q)
{
	mtx_lock(&q->q);
	q->stop = true;
	cv_broadcast(&q->event);
	while (!q->exited)
		cv_wait(&q->event, &q->q);
	mtx_unlock(&q->q);
	for (unsigned i = 0; i < 2; i++)
		if (q->spare[i])
			free(q->spare[i], M_SMBX);
	cv_destroy(&q->event);
	mtx_destroy(&q->q);
	sx_destroy(&q->txlock);
	free(q, M_SMBX);
}

/*
 * Serialize ID allocation, signing and the complete TCP write. A linear body
 * reserves 120 bytes before it for framing and up to 32 bytes after it for the
 * digest. The sender registers the ticket before the peer can reply. Failures
 * after publication terminate the queue.
 */
static int
mux_send(struct xmount *m, struct xs_call *c, uint8_t *body, unsigned len)
{
	struct xs_mux *q = m->mux;
	unsigned tr = m->session.seal ? 52 : 0;
	uint8_t *p = body - 64, *frame = p - tr - 4;
	int e = 0;
	if (!sx_try_xlock(&q->txlock)) {
		atomic_add_int(&tx_busy, 1);
		sx_xlock(&q->txlock);
	}
	mtx_lock(&q->q);
	/*
	 * Only outstanding calls can return more credits. If the balance is
	 * zero with no active calls, waiting here would never make progress.
	 */
	while (!q->error && q->active &&
	    (!m->session.credits || q->active >= atomic_load_acq_int(&depth))) {
		XD(m, XD_CREDIT, "wait balance=%u active=%u",
		    (unsigned)m->session.credits, q->active);
		cv_wait(&q->event, &q->q);
	}
	if (q->error || !m->session.credits || m->nonce == UINT64_MAX) {
		e = q->error ? q->error : ENOTCONN;
		goto out;
	}
	unsigned cost = xs_cost(c->t.size);
	/*
	 * Another caller may have consumed credits since stream_io chose its
	 * block size. Shorten both the wire request and any attached mbufs. The
	 * caller advances its submission cursor by the revised size.
	 */
	if (cost > m->session.credits) {
		cost = m->session.credits;
		if (c->payload)
			m_adj(c->payload, -(int)(c->t.size - cost * X_CHUNK));
		c->t.size = cost * X_CHUNK;
		le32enc(body + 4, c->t.size);
		if (c->cmd == 9)
			len = 48 + c->t.size;
		atomic_add_int(&throttled, 1);
	}
	e = xs_reserve(&m->session, cost, &c->t);
	if (e)
		goto out;
	if (cost > 1)
		atomic_add_int(&multi_requests, 1);
	unsigned i = 0;
	while (i < XS_SLOTS && q->slot[i])
		i++;
	KASSERT(i < XS_SLOTS, ("smbx queue full"));
	if (c->cmd == 8)
		c->sent_at = sbinuptime();
	q->slot[i] = c;
	record_peak(&peak, ++q->active);
	unsigned goal = m->session.multi ? 128 : XS_GOAL;
	unsigned want =
	    m->session.credits < goal ? goal - m->session.credits : 1;
	XD(m, XD_RPC, "dispatch cmd=%u mid=%ju bytes=%u", (unsigned)c->cmd,
	    (uintmax_t)c->t.mid, len);
	XD(m, XD_CREDIT, "reserve mid=%ju cost=%u want=%u balance=%u active=%u",
	    (uintmax_t)c->t.mid, cost, want, (unsigned)m->session.credits,
	    q->active);
	if (q->active == 1)
		cv_signal(&q->event);
	mtx_unlock(&q->q);

	memset(p, 0, 64);
	memcpy(p, "\xfeSMB", 4);
	le16enc(p + 4, 64);
	le16enc(p + 6, m->session.multi ? cost : 0);
	le16enc(p + 12, c->cmd);
	le16enc(p + 14, want);
	le32enc(p + 16, tr ? 0 : 8);
	le64enc(p + 24, c->t.mid);
	le32enc(p + 32, 0xfeff);
	le32enc(p + 36, m->tree);
	le64enc(p + 40, m->session.sid);
	if (c->payload)
		e = send_payload(m, c, p);
	else if (!(e = protect(m, p, len + 64, true))) {
		be32enc(frame, tr + 64 + len);
		e = transfer(m, frame, tr + 68 + len, UIO_WRITE);
	}
	mtx_lock(&q->q);
	if (e)
		mux_fail(q, e);
out:
	if (e)
		XD(m, XD_ERROR, "send errno=%d balance=%u active=%u", e,
		    (unsigned)m->session.credits, q->active);
	mtx_unlock(&q->q);
	sx_xunlock(&q->txlock);
	return e;
}

/*
 * The completion flag handles replies that arrived before the caller slept.
 * After the wait the slot no longer refers to this call, so the owner can
 * consume the reply and recycle the ticket.
 */
static int
mux_wait(struct xs_mux *q, struct xs_call *c)
{
	mtx_lock(&q->q);
	unsigned before = curthread->td_ru.ru_nvcsw;
	/* Stable wait channel until completion, including transport failure.
	 * All transitions and wakeups are serialized by the queue mutex. */
	while (!c->complete) {
		c->waiting = true;
		msleep(c, &q->q, 0, "smbreply", 0);
		c->waiting = false;
	}
	atomic_add_int(
	    &wait_switches, (unsigned)curthread->td_ru.ru_nvcsw - before);
	int e = c->error;
	mtx_unlock(&q->q);
	return e;
}
