/* SPDX-License-Identifier: BSD-2-Clause
 * Test-only linker wrapper for a disposable FreeBSD VM. The first LAB
 * query gets a synthetic Freebox-style rejection. Lowercase requests
 * go to the unmodified kernel and Samba. Never install this binary.
 */
#include <sys/types.h>
#include <sys/sysctl.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "../kmod/session.h"
#include "../kmod/discovery.h"

int __real_sysctlbyname(const char *, void *, size_t *, const void *, size_t);

int
__wrap_sysctlbyname(const char *oid, void *out, size_t *len,
    const void *input, size_t size)
{
	const struct xs_query *q = input;
	struct xs_result *r = out;
	size_t header = offsetof(struct xs_result, data);
	if (strcmp(oid, XS_DISCOVERY) || !q || size != sizeof(*q) ||
	    !out || !len || *len < header || strcmp(q->config.identity, "LAB"))
		return __real_sysctlbyname(oid, out, len, input, size);
	memset(r, 0, header);
	r->error = EAUTH;
	r->present = 1;
	if (getenv("TEST_GUEST"))
		strcpy(r->stage, "SESSION_SETUP.guest_or_null");
	else {
		strcpy(r->stage, "SESSION_SETUP.authenticate");
		r->status = 0xc000006d;
	}
	*len = header;
	return 0;
}
