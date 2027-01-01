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
x_parse(const char *input, unsigned *output)
{
	unsigned mask = 0, dialect;
	const char *end;
	size_t token_size;

	do {
		end = strchr(input, ',');
		token_size = end ? (size_t)(end - input) : strlen(input);
		for (dialect = 0; dialect < 6; dialect++)
			if (strlen(names[dialect]) == token_size &&
			    !memcmp(input, names[dialect], token_size))
				break;
		if (dialect == 6 || (mask & (1u << dialect)))
			return EINVAL;
		mask |= 1u << dialect;
		if (!end)
			break;
		input = end + 1;
	} while (1);
	*output = mask;
	return 0;
}

/*
 * The caller supplies X_NAMES bytes. Canonical dialect order makes a sysctl
 * read independent of the order used to set it.
 */
void
x_format(unsigned mask, char *output)
{
	char *start = output;
	for (unsigned dialect = 0; dialect < 6; dialect++) {
		if (!(mask & (1u << dialect)))
			continue;
		if (output != start)
			*output++ = ',';
		size_t len = strlen(names[dialect]);
		memcpy(output, names[dialect], len);
		output += len;
	}
	*output = 0;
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
	for (unsigned dialect = 0; dialect < 6; dialect++)
		if (active[dialect] && !(requested & (1u << dialect)))
			return EBUSY;
	*current = requested;
	return 0;
}
