/* SPDX-License-Identifier: BSD-2-Clause
 * Replay the two diagnostic replies reported by the Freebox client.
 * No server, password or privileged syscall is needed.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "session.h"
#include "discovery.h"
#include "../tools/login_case.h"

static struct xs_result reply;

static void
variants(const char *original, const char *first, const char *second)
{
	char login[256];
	unsigned attempt = 0;
	strcpy(login, original);
	if (first)
		assert(next_login(login, original, &attempt) && !strcmp(login, first));
	if (second)
		assert(next_login(login, original, &attempt) && !strcmp(login, second));
	assert(!next_login(login, original, &attempt));
}

int
main(void)
{
	variants("FREEBOX", "freebox", NULL);
	variants("freebox", "FREEBOX", NULL);
	variants("WorkGroup\\FreeBox", "WorkGroup\\freebox", "WorkGroup\\FREEBOX");
	variants("1234", NULL, NULL);
	strcpy(reply.stage, "SESSION_SETUP.authenticate");
	reply.present = 1;
	reply.status = 0xc000006d;
	assert(login_rejected(&reply));
	reply.status = 0xc0000234; /* account locked */
	assert(!login_rejected(&reply));
	reply.status = 0xc0000022; /* access denied */
	assert(!login_rejected(&reply));
	strcpy(reply.stage, "SESSION_SETUP.guest_or_null");
	reply.status = 0;
	assert(login_rejected(&reply));
	reply.unverified = 1;
	assert(!login_rejected(&reply));
	reply.unverified = 0;
	reply.status = 0xc000006d;
	strcpy(reply.stage, "TREE_CONNECT");
	assert(!login_rejected(&reply));
	puts("PASS login spelling, domain preservation and retry conditions");
}
