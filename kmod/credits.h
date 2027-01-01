/* SPDX-License-Identifier: BSD-2-Clause
 * The serial transport updates the session under the mount sx, or before
 * publication during TREE_CONNECT. The multiplexed transport uses the queue
 * mutex. Do not return an ID range after a send error because TCP may have
 * accepted a prefix.
 */
#pragma once
#define XS_DEPTH 8
#define XS_GOAL 32

/*
 * One ticket survives from reservation to final reply. A pending response
 * supplies the AsyncId and a provisional grant. The burst path also uses
 * offset and transferred to reconstruct the contiguous completed prefix.
 */
struct ticket {
	uint64_t mid, async_id;
	unsigned offset, size, transferred;
	int error;
	unsigned pending, grant, done;
};

/*
 * Round a nonempty payload up to 64 KiB units without overflowing the
 * addition. A control command with no payload still consumes one credit.
 */
static inline unsigned
xs_cost(unsigned payload)
{
	return payload ? 1 + (payload - 1) / 65536 : 1;
}

/*
 * A request charged k credits owns k consecutive IDs but uses only its first
 * ID on the wire. Reject unsupported charges, exhaustion and wrap before
 * changing either counter.
 */
static inline int
xs_reserve(struct xs_session *session, unsigned cost, struct ticket *ticket)
{
	if (!cost || (cost > 1 && !session->multi))
		return EINVAL;
	if (cost > session->credits)
		return EAGAIN;
	if (session->mid > UINT64_MAX - cost)
		return EOVERFLOW;
	ticket->mid = session->mid;
	session->mid += cost;
	session->credits -= cost;
	return 0;
}

/* Match exactly one live request. A secondary ID within a charge is invalid. */
static inline int
xs_match(struct ticket *jobs, unsigned count, uint64_t message_id)
{
	for (unsigned i = 0; i < count; i++)
		if (!jobs[i].done && jobs[i].mid == message_id)
			return (int)i;
	return -1;
}

/*
 * STATUS_PENDING may arrive without a signature. Store its grant on the ticket
 * and wait for an authenticated final response with the same AsyncId before
 * adding it to the shared balance. Count the grant once and reject duplicates
 * or arithmetic overflow.
 */
static inline int
xs_response(struct xs_session *session, struct ticket *ticket, unsigned grant,
    int pending, int async, uint64_t async_id)
{
	if (ticket->done || (pending && (!async || ticket->pending)))
		return EPROTO;
	if (pending) {
		ticket->pending = 1;
		ticket->async_id = async_id;
		ticket->grant = grant;
		return 0;
	}
	if (ticket->pending) {
		if (!async || async_id != ticket->async_id)
			return EPROTO;
		grant = ticket->grant;
	}
	if (grant > UINT32_MAX - session->credits)
		return EOVERFLOW;
	session->credits += grant;
	ticket->done = 1;
	return 0;
}
