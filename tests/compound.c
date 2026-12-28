/* SPDX-License-Identifier: BSD-2-Clause
 * Unit tests for related metadata boundaries and atomic reservation. */
#include <assert.h>
#include <stdio.h>
#include "x.h"
#include "session.h"
#include "compound.h"

/*
 * Build just the fields inspected by the SMB2 command splitter.
 * NextCommand is a byte displacement from the current header.
 */
static void
header(uint8_t *p, unsigned next)
{
	memset(p, 0, 64);
	memcpy(p, "\xfeSMB", 4);
	le16enc(p + 4, 64);
	p[16] = 1;
	le32enc(p + 20, next);
}

int
main(void)
{
	unsigned parts[XS_PARTS];
	uint8_t bytes[400] = { 0 };
	uint8_t *p = bytes + 1; /* not naturally aligned, including on ARMv7 */
	/*
	 * The first two offsets include padding. The final zero offset
	 * makes the final part consume the remaining frame bytes.
	 */
	header(p, 152);
	header(p + 152, 72);
	header(p + 224, 0);
	assert(xs_parts(p, 348, parts) == 3);
	assert(parts[0] == 152 && parts[1] == 72 && parts[2] == 124);
	/*
	 * Reject truncated headers, unaligned or overlapping offsets and
	 * large displacements that would run past the frame.
	 */
	assert(xs_parts(p, 287, parts) == -EPROTO);
	assert(xs_parts(p, 63, parts) == -EPROTO);
	le32enc(p + 20, 153);
	assert(xs_parts(p, 348, parts) == -EPROTO);
	le32enc(p + 20, 8);
	assert(xs_parts(p, 348, parts) == -EPROTO);
	le32enc(p + 20, UINT32_MAX - 7);
	assert(xs_parts(p, 348, parts) == -EPROTO);
	header(p, 152);
	/* A fourth part exceeds this client's bounded compound array. */
	header(p + 224, 64);
	header(p + 288, 0);
	assert(xs_parts(p, 352, parts) == -EPROTO);
	header(p + 152, 0);
	assert(xs_parts(p, 280, parts) == 2);
	p[152 + 16] = 0;
	assert(xs_parts(p, 280, parts) == -EPROTO);
	header(p, 0);
	assert(xs_parts(p, 124, parts) == 1 && parts[0] == 124);
	puts(
	    "PASS compound, unaligned buffers, invalid offsets, limits and flags");

	/*
	 * A failed all-or-nothing reservation must preserve both session
	 * counters and the caller's output slot. Use a distinct sentinel.
	 */
	uint64_t first = 99;
	struct xs_session s = { .mid = 20, .credits = 2 };
	assert(xs_range(&s, 3, &first) == EAGAIN);
	assert(s.mid == 20 && s.credits == 2 && first == 99);
	assert(!xs_range(&s, 2, &first));
	assert(s.mid == 22 && s.credits == 0 && first == 20);
	s.credits = 3;
	s.mid = UINT64_MAX - 2;
	assert(xs_range(&s, 3, &first) == EOVERFLOW);
	assert(s.mid == UINT64_MAX - 2 && s.credits == 3 && first == 20);
	assert(xs_range(&s, 4, &first) == EINVAL);
	s.mid = 42;
	assert(!xs_range(&s, 3, &first));
	assert(s.mid == 45 && s.credits == 0 && first == 42);
	puts("PASS compound credits, overflow and atomic reservation");
	return 0;
}
