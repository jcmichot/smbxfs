/* SPDX-License-Identifier: BSD-2-Clause */
#include <assert.h>
#include <stdio.h>
#include "x.h"
#include "diagnostic.h"

static void
expect(const struct xs_diagnostic *d, const char *text, unsigned unverified)
{
	char out[11];
	xs_status_text(d, out);
	assert(!strcmp(out, text));
	assert(d->unverified == unverified);
}

int
main(void)
{
	struct xs_diagnostic d;
	uint8_t p[64] = { 0 };

	/* A challenge status must not leak into a failed second exchange. */
	xs_begin(&d, "SESSION_SETUP.challenge");
	le32enc(p + 8, 0xc0000016);
	xs_record_status(&d, p, 1);
	expect(&d, "0xc0000016", 0);
	xs_begin(&d, "SESSION_SETUP.authenticate");
	expect(&d, "none", 0);
	le32enc(p + 8, 0xc000006d);
	xs_record_status(&d, p, 1);
	expect(&d, "0xc000006d", 0);
	le32enc(p + 8, 0);
	xs_record_status(&d, p, 1);
	expect(&d, "0x00000000", 0);

	/* Never interpret an unrelated reply as a rejected tree response. */
	memcpy(p, "\xfeSMB", 4);
	le16enc(p + 4, 64);
	le32enc(p + 8, 0xc0000022);
	le16enc(p + 12, 3);
	p[16] = 1;
	le64enc(p + 24, 42);
	le64enc(p + 40, 17);
	xs_begin(&d, "TREE_CONNECT");
	xs_rejected_tree(&d, p, 63, 1, 42, 17);
	expect(&d, "none", 1);
	xs_rejected_tree(&d, p, 64, 1, 43, 17);
	expect(&d, "none", 1);
	xs_rejected_tree(&d, p, 64, 1, 42, 18);
	expect(&d, "none", 1);
	xs_rejected_tree(&d, p, 64, 1, 42, 17);
	assert(!strcmp(d.stage, "TREE_CONNECT.signature"));
	expect(&d, "0xc0000022", 1);

	/* SMB1 Flags2 distinguishes DOS errors from NTSTATUS. */
	memset(p, 0, sizeof(p));
	memcpy(p, "\xffSMB", 4);
	p[4] = 0x75;
	p[9] = 0x80;
	le32enc(p + 5, 0xc00000cc);
	xs_begin(&d, "TREE_CONNECT");
	xs_record_status(&d, p, 0);
	expect(&d, "none", 0);
	le16enc(p + 10, 0x4000);
	xs_rejected_tree(&d, p, 32, 0, 0, 0);
	expect(&d, "0xc00000cc", 1);
	puts("PASS stage reset, NTSTATUS, rejected signatures, SMB1 and SMB2/3");
	return 0;
}
