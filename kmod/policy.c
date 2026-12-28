/* SPDX-License-Identifier: BSD-2-Clause */
#include "x.h"

/*
 * Index zero is SMB1. The index is also the helper's dialect selector and the
 * bit position used by the sysctl and active mount counters.
 */
static const char *const names[] = { "1.0", "2.0.2", "2.1", "3.0", "3.0.2",
	"3.1.1" };

/*
 * Parse the complete comma-separated list before publishing any result.
 * Exact-length matching distinguishes 3.0 from 3.0.2 and rejects empty
 * elements, whitespace and duplicate dialects.
 */
int
x_parse(const char *s, unsigned *out)
{
	unsigned mask = 0, i;
	const char *end;
	size_t n;

	do {
		end = strchr(s, ',');
		n = end ? (size_t)(end - s) : strlen(s);
		for (i = 0; i < 6; i++)
			if (strlen(names[i]) == n && !memcmp(s, names[i], n))
				break;
		if (i == 6 || (mask & (1u << i)))
			return EINVAL;
		mask |= 1u << i;
		if (!end)
			break;
		s = end + 1;
	} while (1);
	*out = mask;
	return 0;
}

/*
 * The caller supplies X_NAMES bytes. Canonical dialect order makes a sysctl
 * read independent of the order used to set it.
 */
void
x_format(unsigned mask, char *out)
{
	char *start = out;
	for (unsigned i = 0; i < 6; i++) {
		if (!(mask & (1u << i)))
			continue;
		if (out != start)
			*out++ = ',';
		size_t len = strlen(names[i]);
		memcpy(out, names[i], len);
		out += len;
	}
	*out = 0;
}

/*
 * Under policy_lock, check the candidate against all active dialects before
 * replacing the mask. A mount reserves its dialect before contacting the
 * server, so EBUSY also protects a mount still being established.
 */
int
x_change(unsigned *current, unsigned requested, const unsigned *active)
{
	if (!requested || requested & ~X_ALL)
		return EINVAL;
	for (unsigned i = 0; i < 6; i++)
		if (active[i] && !(requested & (1u << i)))
			return EBUSY;
	*current = requested;
	return 0;
}
