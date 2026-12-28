/* SPDX-License-Identifier: BSD-2-Clause
 * Shared framing checks for the two related chains emitted by this client.
 * No segment may escape the current direct TCP record.
 */
#pragma once
#define XS_PARTS 3

/*
 * Walk one TCP record after removing any transform header. NextCommand is
 * relative to the current SMB2 header. Require room for the next header and
 * include alignment padding in the length passed to signature verification.
 */
static inline int
xs_parts(const uint8_t *p, unsigned total, unsigned lengths[XS_PARTS])
{
	unsigned count = 0;
	for (;;) {
		if (total < 64 || count == XS_PARTS ||
		    memcmp(p, "\xfeSMB", 4) || le16dec(p + 4) != 64 ||
		    !(p[16] & 1))
			return -EPROTO;
		unsigned next = le32dec(p + 20);
		if (!next) {
			lengths[count++] = total;
			return (int)count;
		}
		if (next < 64 || (next & 7) || next > total - 64)
			return -EPROTO;
		lengths[count++] = next;
		p += next;
		total -= next;
	}
}

/*
 * Reserve a contiguous ID range under the queue mutex. Each metadata command
 * costs one credit, including on dialects with a zero wire CreditCharge.
 * EAGAIN leaves the balance and next ID intact.
 */
static inline int
xs_range(struct xs_session *s, unsigned n, uint64_t *first)
{
	if (n < 2 || n > XS_PARTS)
		return EINVAL;
	if (s->credits < n)
		return EAGAIN;
	if (s->mid > UINT64_MAX - n)
		return EOVERFLOW;
	*first = s->mid;
	s->mid += n;
	s->credits -= n;
	return 0;
}
