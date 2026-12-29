/* SPDX-License-Identifier: BSD-2-Clause */
#pragma once

/* Login names are ASCII. Never change the domain or repeat a spelling.
 * The NTLMv2 response key already uses the uppercase account component.
 * No password needs to survive the first key derivation. */
static int
next_login(char *identity, const char *original, unsigned *attempt)
{
	char *name = strchr(identity, '\\');
	name = name ? name + 1 : identity;
	while (*attempt < 2) {
		unsigned upper = (*attempt)++;
		for (char *p = name; *p; p++) {
			if (upper && *p >= 'a' && *p <= 'z')
				*p -= 'a' - 'A';
			else if (!upper && *p >= 'A' && *p <= 'Z')
				*p += 'a' - 'A';
		}
		if (strcmp(identity, original))
			return 1;
	}
	return 0;
}

static int
login_rejected(const struct xs_result *r)
{
	if (r->unverified || !r->present)
		return 0;
	if (!strcmp(r->stage, "SESSION_SETUP.guest_or_null"))
		return r->status == 0;
	return !strcmp(r->stage, "SESSION_SETUP.authenticate") &&
	    (r->status == 0xc000006dU || r->status == 0xc0000064U);
}
