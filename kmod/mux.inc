/* SPDX-License-Identifier: BSD-2-Clause
 * The send path takes txlock before q. The reader needs only q and can return
 * credits while a sender sleeps with txlock held. Never hold the queue mutex
 * during socket I/O, crypto dispatch or a user copy.
 */
#include <sys/sockopt.h>
#include "compound.h"
#define XS_SLOTS 32
#define XS_RX (XS_MAX_IO + 4096)
#define XS_SMALL_FRAME 4096

/*
 * A slot borrows this caller-owned object from submission through completion.
 * Keep its address stable because the waiter sleeps on it. A READ can return
 * inline bytes, an owned linear allocation, or a detached mbuf chain. A WRITE
 * hands its payload chain to send_write_chain before waiting.
 */
struct xs_call {
	struct xmount *source; /* Owns the ticket and its reply buffer. */
	struct ticket t;
	sbintime_t sent_at;
	struct mbuf *payload;
	uint64_t group;
	bool related;
	bool capture; /* Synchronous RPC may take a large linear reply. */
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
	unsigned latency_us; /* Smoothed READ completion time. */
	unsigned watchers; /* Readers with an outstanding read lease. */
	unsigned active, users, meta, epoch, sndroom;
	uint8_t *spare[2];
	struct mbuf *inbox; /* accessed by the receive thread alone */
	bool stop, exited;
	int error;

	/* The caller of rpc() already serializes access to the mount packet.
	 * A distinct reply area prevents an early reply from overwriting the
	 * packet while the socket still consumes it. */
	uint8_t rpc_reply[XS_SMALL_FRAME];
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
	int error = sysctl_handle_int(oidp, &value, 0, req);
	if (error || !req->newptr)
		return error;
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
record_peak(unsigned *counter, unsigned value)
{
	unsigned observed = atomic_load_acq_int(counter);
	while (observed < value && !atomic_cmpset_int(counter, observed, value))
		observed = atomic_load_acq_int(counter);
}

/*
 * Hold q while detaching all tickets. Preserve the first failure for later
 * submissions, wake individual reply waiters and unblock senders waiting for
 * space. The caller still owns each reply and any attached payload.
 */
static void
mux_fail(struct xs_mux *queue, int error)
{
	mtx_assert(&queue->q, MA_OWNED);
	if (!queue->error) {
		atomic_add_int(&queue->epoch, 1);
		queue->error = error;
	}
	for (unsigned i = 0; i < XS_SLOTS; i++) {
		struct xs_call *call = queue->slot[i];
		if (!call)
			continue;
		call->error = queue->error;
		call->complete = true;
		queue->slot[i] = NULL;
		if (call->waiting)
			wakeup_one(call);
	}
	queue->active = 0;
	cv_broadcast(&queue->event);
}

/*
 * Request a chain from the socket only when inbox is empty. The socket may
 * return part of one TCP record or bytes from several. An empty successful
 * receive indicates connection shutdown.
 */
static int
mux_fill(struct xmount *mount)
{
	struct uio receive_uio = { .uio_resid = 128 * 1024,
		.uio_rw = UIO_READ,
		.uio_segflg = UIO_SYSSPACE,
		.uio_td = curthread };
	int flags = 0;
	int error = soreceive(
	    mount->so, NULL, &receive_uio, &mount->mux->inbox, NULL, &flags);
	if (error || !mount->mux->inbox)
		return error ? error : ENOTCONN;
	atomic_add_int(&rx_chains, 1);
	return 0;
}

#include "mbuf.inc"

/*
 * Consume an exact byte count from the reader's inbox. Release exhausted mbufs
 * and retain any suffix for the next field or TCP record.
 */
static int
mux_read_exact(struct xmount *mount, uint8_t *destination, unsigned remaining)
{
	struct xs_mux *queue = mount->mux;
	while (remaining) {
		int error;
		if (!queue->inbox && (error = mux_fill(mount)))
			return error;
		struct mbuf *segment = queue->inbox;
		unsigned copied = MIN((unsigned)segment->m_len, remaining);
		memcpy(destination, mtod(segment, uint8_t *), copied);
		destination += copied;
		remaining -= copied;
		if (copied == (unsigned)segment->m_len)
			queue->inbox = m_free(segment);
		else {
			segment->m_data += copied;
			segment->m_len -= copied;
		}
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
mux_receive_frame(struct xmount *mount, uint8_t **buffer,
    unsigned lengths[XS_PARTS], unsigned *count, bool *pooled,
    struct mbuf **chain)
{
	unsigned transform_size = mount->session.seal ? 52 : 0;
	uint8_t prefix[4];
	int error = mux_read_exact(mount, prefix, 4);
	if (error)
		return error;
	unsigned record_size = be32dec(prefix);
	if ((record_size < transform_size + 64 && record_size != 108) ||
	    record_size > XS_RX + transform_size + 64)
		return EPROTO;
	uint8_t *message = *buffer + 56;
	unsigned consumed = 0;
	/*
	 * For a large signed READ, inspect the fixed header only to choose the
	 * representation. receive_signed_read verifies the whole record before
	 * the receiver can publish it. Other replies retain the bytes already
	 * consumed.
	 */
	if (record_size > XS_SMALL_FRAME) {
		if (!transform_size && mount->dialect < 3) {
			if ((error = mux_read_exact(mount, message, 80)))
				return error;
			consumed = 80;
			if (!memcmp(message, "\xfeSMB", 4) &&
			    le16dec(message + 4) == 64 &&
			    !le32dec(message + 8) &&
			    le16dec(message + 12) == 8 &&
			    (message[16] & 9) == 9 && !le32dec(message + 20) &&
			    le64dec(message + 40) == mount->session.sid) {
				lengths[0] = record_size;
				*count = 1;
				return receive_signed_read(
				    mount, message, record_size, chain);
			}
		}
		*buffer =
		    io_buffer(mount->mux, record_size + 152, false, pooled);
		if (consumed)
			memcpy(*buffer + 56, message, consumed);
		message = *buffer + 56;
	}
	uint8_t *frame = message - transform_size - 4;
	if ((error = mux_read_exact(
		 mount, frame + 4 + consumed, record_size - consumed)))
		return error;
	if (discard_hint(frame + 4, record_size)) {
		atomic_add_int(&mount->mux->epoch, 1);
		XD(mount, XD_CACHE, "lease_break");
		atomic_add_int(&breaks_seen, 1);
		*count = 0; /* consumed notification, no pending call */
		return 0;
	}
	if (record_size < transform_size + 64)
		return EPROTO;
	if (transform_size &&
	    !valid_transform(mount, frame + 4, record_size - transform_size))
		return EPROTO;
	if (transform_size &&
	    (error = protect(
		 mount, message, record_size - transform_size, false)))
		return error;
	/*
	 * An encrypted record authenticates all members together. For
	 * cleartext, validate the framing first, then verify each member using
	 * its padded length.
	 */
	int parts = xs_parts(message, record_size - transform_size, lengths);
	if (parts < 0)
		return -parts;
	*count = parts;
	for (unsigned i = 0; i < *count; i++) {
		unsigned part_size = lengths[i];
		bool pending = !transform_size && *count == 1 &&
		    le32dec(message + 8) == 0x103 && (message[16] & 2);
		if (!transform_size && !pending) {
			/* The digest scratch overlaps the next header. Restore
			 * it before inspecting any subsequent member of the
			 * chain. */
			uint8_t next_header[32];
			if (i + 1 < *count)
				memcpy(next_header, message + part_size,
				    sizeof(next_header));
			if (!(message[16] & 8) ||
			    (error = protect(mount, message, part_size, false)))
				return error ? error : EAUTH;
			if (i + 1 < *count)
				memcpy(message + part_size, next_header,
				    sizeof(next_header));
		}
		if (le64dec(message + 40) != mount->session.sid &&
		    !(i && (message[16] & 4) &&
			le64dec(message + 40) == UINT64_MAX))
			return EPROTO;
		message += part_size;
	}
	return 0;
}

/*
 * Check every member against the same submitted group under q before retiring
 * any ticket. These metadata commands cost one credit each, so their IDs are
 * consecutive. Separate replies use ordinary MessageId lookup.
 */
static int
mux_check_group(struct xs_mux *queue, const uint8_t *message,
    const unsigned *lengths, unsigned count)
{
	uint64_t first_mid = le64dec(message + 24), group = 0;
	for (unsigned i = 0; i < count; i++) {
		if (first_mid > UINT64_MAX - i ||
		    le64dec(message + 24) != first_mid + i)
			return EPROTO;
		struct xs_call *call = NULL;
		for (unsigned j = 0; j < XS_SLOTS; j++)
			if (queue->slot[j] &&
			    queue->slot[j]->t.mid == first_mid + i) {
				call = queue->slot[j];
				break;
			}
		if (!call || !call->related ||
		    le16dec(message + 12) != call->cmd ||
		    (i && call->group != group))
			return EPROTO;
		group = call->group;
		message += lengths[i];
	}
	return 0;
}

/*
 * Process one response with q held. A notification or interim reply leaves the
 * ticket table intact. A server status is local to one ticket. A header or
 * accounting error returns to the reader to fail the connection.
 */
static int
mux_complete(struct xmount *mount, uint8_t *message, unsigned length,
    uint8_t **owner, bool pooled, struct mbuf **chain)
{
	struct xs_mux *queue = mount->mux;
	uint64_t message_id = le64dec(message + 24), oldest_mid = UINT64_MAX;
	/* Only R leases are requested. An ACK-required break is unsupported. */
	if (message_id == UINT64_MAX && le16dec(message + 12) == 18 &&
	    !le32dec(message + 8)) {
		if (length < 44 || le16dec(message + 64) != 44 ||
		    (le32dec(message + 68) & 1))
			return EPROTO;
		XD(mount, XD_CACHE, "lease_break");
		atomic_add_int(&queue->epoch, 1);
		atomic_add_int(&breaks_seen, 1);
		return 0;
	}
	/*
	 * Slots are reused from the low end and can contain holes. Stop once
	 * every live ticket has been examined. The minimum ID still matters
	 * for the out-of-order counter even after we have found a match.
	 */
	unsigned slot = XS_SLOTS, remaining = queue->active;
	for (unsigned i = 0; i < XS_SLOTS && remaining; i++) {
		struct xs_call *candidate = queue->slot[i];
		if (!candidate)
			continue;
		remaining--;
		oldest_mid = MIN(oldest_mid, candidate->t.mid);
		if (candidate->t.mid == message_id)
			slot = i;
	}
	if (slot == XS_SLOTS)
		return EPROTO;
	struct xs_call *call = queue->slot[slot];
	if (le16dec(message + 12) != call->cmd)
		return EPROTO;
	uint32_t status = le32dec(message + 8);
	XD_REPLY(mount, call->cmd, message_id, status);
	int error =
	    xs_response(&mount->session, &call->t, le16dec(message + 14),
		status == 0x103, message[16] & 2, le64dec(message + 32));
	if (error)
		return error;
	XD(mount, XD_CREDIT, "grant mid=%ju grant=%u balance=%u active=%u",
	    (uintmax_t)message_id, (unsigned)le16dec(message + 14),
	    (unsigned)mount->session.credits, queue->active);
	if (status == 0x103) {
		atomic_add_int(&pending_count, 1);
		return 0;
	}
	if (message_id != oldest_mid)
		atomic_add_int(&reordered, 1);
	if (status == 0xc0000011 && call->cmd == 8 && call->direct) {
		/* EOF is a normal short read after verification and credit
		 * accounting. Do not parse the SMB error as data. */
		call->eof = true;
		atomic_add_int(&read_eof, 1);
	} else
		call->error = nt_error(status);
	if (!call->error && !call->eof) {
		if (length > call->capacity)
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
			if (call->direct)
				memcpy(call->reply, message + 64, 16);
			call->payload = *chain;
			*chain = NULL;
		} else if ((call->direct || call->capture) && owner) {
			call->owned = *owner;
			call->pooled = pooled;
			*owner = NULL;
			call->reply = message + 64;
			if (call->direct)
				atomic_add_int(&handoffs, 1);
		} else {
			/* A large standalone RPC must have transferred its
			 * allocation above. Never overflow the inline area. */
			if (call->capture && length > sizeof(queue->rpc_reply))
				return EPROTO;
			memcpy(call->reply, message + 64, length);
		}
		call->len = length;
		if (call->cmd == 8)
			lane_complete(mount, call, message + 64, length);
	}
	queue->slot[slot] = NULL;
	queue->active--;
	call->complete = true;
	if (call->waiting) {
		atomic_add_int(&targeted, 1);
		wakeup_one(call);
	}
	/* Only the serialized sender can be waiting here while active. */
	cv_signal(&queue->event);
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
	struct xmount *mount = arg;
	struct xs_mux *queue = mount->mux;
	uint8_t *scratch = malloc(XS_SMALL_FRAME + 152, M_SMBX, M_WAITOK);
	mtx_lock(&queue->q);
	while (!queue->stop && !queue->error) {
		if (!queue->active && !queue->watchers) {
			cv_wait(&queue->event, &queue->q);
			continue;
		}
		mtx_unlock(&queue->q);
		unsigned lengths[XS_PARTS], count = 0;
		uint8_t *buffer = scratch;
		bool pooled = false;
		struct mbuf *chain = NULL;
		/* Only an idle timeout before the first byte is harmless.
		 * Never restart the parser in the middle of a frame. */
		int error = queue->inbox ? 0 : mux_fill(mount);
		if (error == EWOULDBLOCK && !queue->inbox) {
			mtx_lock(&queue->q);
			if (!queue->active)
				continue;
			mtx_unlock(&queue->q);
		}
		if (!error)
			error = mux_receive_frame(
			    mount, &buffer, lengths, &count, &pooled, &chain);
		mtx_lock(&queue->q);
		uint8_t *message = buffer + 56;
		if (!error && !queue->error && count > 1)
			error = mux_check_group(queue, message, lengths, count);
		for (unsigned i = 0; !error && !queue->error && i < count;
		    i++) {
			error = mux_complete(mount, message, lengths[i] - 64,
			    count > 1 || buffer == scratch ? NULL : &buffer,
			    pooled, &chain);
			if (i + 1 < count)
				message += lengths[i];
		}
		if (error)
			XD(mount, XD_ERROR, "reader errno=%d active=%u", error,
			    queue->active);
		if (chain)
			m_freem(chain);
		if (buffer && buffer != scratch)
			free(buffer, M_SMBX);
		if (error)
			mux_fail(queue, error);
	}
	/* Exactly one reader reports a failed queue, including send errors.
	 * Never take the mount lock here: a synchronous RPC may own it. */
	bool notify = queue->error && !queue->stop;
	mtx_unlock(&queue->q);
	if (notify)
		request_session(mount);
	free(scratch, M_SMBX);
	m_freem(queue->inbox);
	queue->inbox = NULL;
	mtx_lock(&queue->q);
	/* The stop waiter may release q as soon as the mutex is dropped. */
	queue->exited = true;
	cv_broadcast(&queue->event);
	mtx_unlock(&queue->q);
	kthread_exit();
}

/*
 * Publish the queue before creating the thread. Mark a failed start as already
 * exited so the same mount teardown path can unwind it.
 */
static int
mux_start(struct xmount *mount)
{
	struct xs_mux *queue =
	    malloc(sizeof(*queue), M_SMBX, M_WAITOK | M_ZERO);
	mount->mux = queue;
	queue->sndroom = send_room(mount->so);
	sx_init(&queue->txlock, "smbx send");
	mtx_init(&queue->q, "smbx queue", NULL, MTX_DEF);
	cv_init(&queue->event, "smbxrx");
	int error = kthread_add(mux_reader, mount, NULL, NULL, 0, 0, "smbxrx");
	if (error)
		queue->exited = true;
	return error;
}

/* The queue address stays stable for the lifetime of the mount.
 * The caller owns the mount lock and the exclusive session gate. */
static bool
mux_failed(struct xs_mux *queue)
{
	mtx_lock(&queue->q);
	bool failed = queue->error != 0;
	if (failed)
		while (!queue->exited)
			cv_wait(&queue->event, &queue->q);
	mtx_unlock(&queue->q);
	return failed;
}

static int
mux_restart(struct xmount *mount)
{
	struct xs_mux *queue = mount->mux;
	KASSERT(
	    queue->exited && !queue->active && !queue->users && !queue->meta,
	    ("smbxfs queue still in use"));
	queue->sndroom = send_room(mount->so);
	atomic_add_rel_int(&queue->epoch, 1);
	queue->latency_us = 0;
	queue->error = 0;
	queue->exited = false;
	int error = kthread_add(mux_reader, mount, NULL, NULL, 0, 0, "smbxrx");
	if (error) {
		queue->error = error;
		queue->exited = true;
	}
	return error;
}

/*
 * Unmount drains vnode users first. Wait for the reader to release its private
 * scratch area and inbox before destroying synchronization objects or dropping
 * the socket reference.
 */
static void
mux_stop(struct xs_mux *queue)
{
	mtx_lock(&queue->q);
	queue->stop = true;
	cv_broadcast(&queue->event);
	while (!queue->exited)
		cv_wait(&queue->event, &queue->q);
	mtx_unlock(&queue->q);
	for (unsigned i = 0; i < 2; i++)
		if (queue->spare[i])
			free(queue->spare[i], M_SMBX);
	cv_destroy(&queue->event);
	mtx_destroy(&queue->q);
	sx_destroy(&queue->txlock);
	free(queue, M_SMBX);
}

/*
 * Serialize ID allocation, signing and the complete TCP write. A linear body
 * reserves 120 bytes before it for framing and up to 32 bytes after it for the
 * digest. The sender registers the ticket before the peer can reply. Failures
 * after publication terminate the queue.
 */
static int
mux_send(struct xmount *mount, struct xs_call *call, uint8_t *body,
    unsigned body_size)
{
	struct xs_mux *queue = mount->mux;
	unsigned transform_size = mount->session.seal ? 52 : 0;
	uint8_t *header = body - 64, *frame = header - transform_size - 4;
	int error = 0;
	if (!sx_try_xlock(&queue->txlock)) {
		atomic_add_int(&tx_busy, 1);
		sx_xlock(&queue->txlock);
	}
	mtx_lock(&queue->q);
	/*
	 * Only outstanding calls can return more credits. If the balance is
	 * zero with no active calls, waiting here would never make progress.
	 */
	while (!queue->error && queue->active &&
	    (!mount->session.credits ||
		queue->active >= atomic_load_acq_int(&depth))) {
		XD(mount, XD_CREDIT, "wait balance=%u active=%u",
		    (unsigned)mount->session.credits, queue->active);
		cv_wait(&queue->event, &queue->q);
	}
	if (queue->error || !mount->session.credits ||
	    mount->nonce == UINT64_MAX) {
		error = queue->error ? queue->error : ENOTCONN;
		goto out;
	}
	unsigned charge = xs_cost(call->t.size);
	/*
	 * Another caller may have consumed credits since stream_io chose its
	 * block size. Shorten both the wire request and any attached mbufs. The
	 * caller advances its submission cursor by the revised size.
	 */
	if (charge > mount->session.credits) {
		charge = mount->session.credits;
		if (call->payload)
			m_adj(call->payload,
			    -(int)(call->t.size - charge * X_CHUNK));
		call->t.size = charge * X_CHUNK;
		le32enc(body + 4, call->t.size);
		if (call->cmd == 9)
			body_size = 48 + call->t.size;
		atomic_add_int(&throttled, 1);
	}
	error = xs_reserve(&mount->session, charge, &call->t);
	if (error)
		goto out;
	if (charge > 1)
		atomic_add_int(&multi_requests, 1);
	unsigned i = 0;
	while (i < XS_SLOTS && queue->slot[i])
		i++;
	KASSERT(i < XS_SLOTS, ("smbx queue full"));
	if (call->cmd == 8)
		call->sent_at = sbinuptime();
	queue->slot[i] = call;
	record_peak(&peak, ++queue->active);
	unsigned credit_target = mount->session.multi ? 128 : XS_GOAL;
	unsigned requested = mount->session.credits < credit_target ?
	    credit_target - mount->session.credits :
	    1;
	XD(mount, XD_RPC, "dispatch cmd=%u mid=%ju bytes=%u",
	    (unsigned)call->cmd, (uintmax_t)call->t.mid, body_size);
	XD(mount, XD_CREDIT,
	    "reserve mid=%ju cost=%u want=%u balance=%u active=%u",
	    (uintmax_t)call->t.mid, charge, requested,
	    (unsigned)mount->session.credits, queue->active);
	if (queue->active == 1)
		cv_signal(&queue->event);
	mtx_unlock(&queue->q);

	smb2_request_header(
	    mount, header, call->cmd, charge, requested, call->t.mid);
	if (call->payload)
		error = send_write_chain(mount, call, header);
	else if (!(error = protect(mount, header, body_size + 64, true))) {
		be32enc(frame, transform_size + 64 + body_size);
		error = transfer(
		    mount, frame, transform_size + 68 + body_size, UIO_WRITE);
	}
	/* On success the ticket is already published. No queue state
	 * remains to update until the caller collects the response. */
	if (!error) {
		sx_xunlock(&queue->txlock);
		return 0;
	}
	mtx_lock(&queue->q);
	mux_fail(queue, error);
out:
	if (error)
		XD(mount, XD_ERROR, "send errno=%d balance=%u active=%u", error,
		    (unsigned)mount->session.credits, queue->active);
	mtx_unlock(&queue->q);
	sx_xunlock(&queue->txlock);
	return error;
}

/*
 * The completion flag handles replies that arrived before the caller slept.
 * After the wait the slot no longer refers to this call, so the owner can
 * consume the reply and recycle the ticket.
 */
static int
mux_wait(struct xs_mux *queue, struct xs_call *call)
{
	mtx_lock(&queue->q);
	/* A pipelined reply can already be ready. Only sample context
	 * switches and touch the global counter when a wait is needed. */
	if (!call->complete) {
		unsigned before = curthread->td_ru.ru_nvcsw;
		call->waiting = true;
		while (!call->complete)
			msleep(call, &queue->q, 0, "smbreply", 0);
		call->waiting = false;
		atomic_add_int(&wait_switches,
		    (unsigned)curthread->td_ru.ru_nvcsw - before);
	}
	int error = call->error;
	mtx_unlock(&queue->q);
	return error;
}
