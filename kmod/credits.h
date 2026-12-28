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
xs_reserve(struct xs_session *s, unsigned cost, struct ticket *t)
{
	if (!cost || (cost > 1 && !s->multi))
		return EINVAL;
	if (cost > s->credits)
		return EAGAIN;
	if (s->mid > UINT64_MAX - cost)
		return EOVERFLOW;
	t->mid = s->mid;
	s->mid += cost;
	s->credits -= cost;
	return 0;
}

/* Match exactly one live request. A secondary ID within a charge is invalid. */
static inline int
xs_match(struct ticket *jobs, unsigned count, uint64_t mid)
{
	for (unsigned i = 0; i < count; i++)
		if (!jobs[i].done && jobs[i].mid == mid)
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
xs_response(struct xs_session *s, struct ticket *t, unsigned grant, int pending,
    int async, uint64_t async_id)
{
	if (t->done || (pending && (!async || t->pending)))
		return EPROTO;
	if (pending) {
		t->pending = 1;
		t->async_id = async_id;
		t->grant = grant;
		return 0;
	}
	if (t->pending) {
		if (!async || async_id != t->async_id)
			return EPROTO;
		grant = t->grant;
	}
	if (grant > UINT32_MAX - s->credits)
		return EOVERFLOW;
	s->credits += grant;
	t->done = 1;
	return 0;
}
