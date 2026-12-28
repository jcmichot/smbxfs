/* SPDX-License-Identifier: BSD-2-Clause
 * Test the kernel's credit and completion logic without a server. */
#include <assert.h>
#include <stdio.h>
#include "x.h"
#include "session.h"
#include "credits.h"

int
main(void)
{
	struct xs_session s = { .credits = 3, .mid = 55 };
	struct ticket jobs[XS_DEPTH] = { 0 };
	/*
	 * One credit covers up to 64 KiB. Large requests require the
	 * negotiated multi-credit capability even with credits in hand.
	 */
	assert(xs_cost(0) == 1 && xs_cost(65536) == 1 && xs_cost(65537) == 2);
	assert(xs_cost(131072) == 2 && xs_cost(1048576) == 16);
	assert(xs_reserve(&s, 2, jobs) == EINVAL);
	s.multi = 1;
	assert(!xs_reserve(&s, 2, jobs));
	assert(xs_reserve(&s, 2, jobs + 1) == EAGAIN);
	assert(s.credits == 1 && s.mid == 57);
	assert(!xs_reserve(&s, 1, jobs + 1));
	assert(xs_reserve(&s, 1, jobs + 2) == EAGAIN);
	/*
	 * The two-credit request consumes IDs 55 and 56 but only its
	 * first ID identifies the request. The next one uses 57.
	 */
	assert(xs_match(jobs, 2, 56) < 0 && xs_match(jobs, 2, 57) == 1);
	/*
	 * Hold an interim grant until a matching final AsyncId arrives.
	 * A duplicate interim or a mismatched final must leave it pending.
	 */
	assert(!xs_response(&s, jobs + 1, 2, 1, 1, 345));
	assert(s.credits == 0);
	assert(xs_response(&s, jobs + 1, 2, 1, 1, 345) == EPROTO);
	assert(xs_response(&s, jobs + 1, 0, 0, 1, 346) == EPROTO);
	assert(!xs_response(&s, jobs + 1, 0, 0, 1, 345));
	assert(s.credits == 2 && xs_match(jobs, 2, 57) < 0);
	assert(!xs_response(&s, jobs, 1, 0, 0, 0));
	assert(xs_response(&s, jobs, 1, 0, 0, 0) == EPROTO);
	assert(s.credits == 3);
	s.mid = UINT64_MAX - 1;
	assert(xs_reserve(&s, 2, jobs) == EOVERFLOW);
	puts("PASS reserve, exhaustion, pending, async id, duplicate, wrap");
	/*
	 * Try each starting slot while retiring the window in reverse
	 * circular order. Each ticket must return its credits exactly once.
	 */
	for (unsigned depth = 1; depth <= XS_DEPTH; depth++) {
		for (unsigned first = 0; first < depth; first++) {
			memset(jobs, 0, sizeof(jobs));
			s.mid = 10;
			s.credits = depth * 2;
			for (unsigned i = 0; i < depth; i++)
				assert(!xs_reserve(&s, 2, jobs + i));
			for (unsigned i = 0; i < depth; i++) {
				unsigned pos = (first + depth - i) % depth;
				assert(xs_match(jobs, depth, 10 + pos * 2) ==
				    (int)pos);
				assert(
				    !xs_response(&s, jobs + pos, 2, 0, 0, 0));
			}
			assert(s.credits == depth * 2);
		}
	}
	puts("PASS 36 completion orders with windows of 1 to 8 requests");
	return 0;
}
