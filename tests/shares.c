/* SPDX-License-Identifier: BSD-2-Clause */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "../kmod/x.h"
#include "../tools/shares.inc"
#include "../tools/rap.inc"

static unsigned seen;

/* Offsets include the 32-byte SMB header. The comment pointer is
 * relative to the converter returned in the parameter block. */
static void
check_rap(const struct share *s)
{
	assert(!strcmp(s->name, "Files") && !strcmp(s->comment, "Data"));
	assert(s->type == 0);
	seen++;
}

static void
rap_tests(void)
{
	uint8_t b[57] = { 10 };
	le16enc(b + 1, 8);
	le16enc(b + 3, 25);
	le16enc(b + 7, 8);
	le16enc(b + 9, 56);
	le16enc(b + 13, 25);
	le16enc(b + 15, 64);
	le16enc(b + 21, 34);
	le16enc(b + 26, 1000);
	le16enc(b + 28, 1);
	le16enc(b + 30, 1);
	memcpy(b + 32, "Files", 6);
	le32enc(b + 48, 1020);
	memcpy(b + 52, "Data", 5);
	seen = 0;
	for (size_t n = 0; n < sizeof(b); n++)
		assert(decode_rap(b, n, check_rap));
	assert(!seen && !decode_rap(b, sizeof(b), check_rap));
	le16enc(b + 24, 234);
	assert(decode_rap(b, sizeof(b), check_rap) == EOVERFLOW);
	le16enc(b + 24, 5);
	assert(decode_rap(b, sizeof(b), check_rap) == EACCES);
	le16enc(b + 24, 0);
	le16enc(b + 48, 1019);
	assert(decode_rap(b, sizeof(b), check_rap) == EPROTO);
	le16enc(b + 48, 1020);
	b[56] = 'x';
	assert(decode_rap(b, sizeof(b), check_rap) == EPROTO);
	b[56] = 0;
	memset(b + 32, 'z', 13);
	assert(decode_rap(b, sizeof(b), check_rap) == EPROTO);
	le16enc(b + 17, 1);
	assert(decode_rap(b, sizeof(b), check_rap) == EOVERFLOW);
	assert(seen == 1);
	puts(
	    "PASS RAP level 1, offsets, converter, truncation and access errors");
}

static void
check(const struct share *s)
{
	assert(!strcmp(s->name, "Docs") && !s->comment && !s->type);
	seen++;
}

int
main(void)
{
	/* A single disk with a deferred Unicode name and no comment. */
	uint8_t page[76] = { 0 };
	uint32_t resume = 0;
	for (unsigned i = 0; i <= 24; i += 4)
		le32enc(page + i, 1);
	le32enc(page + 36, 5);
	le32enc(page + 44, 5);
	for (unsigned i = 0; i < 4; i++)
		page[48 + 2 * i] = "Docs"[i];
	le32enc(page + 60, 2);
	le32enc(page + 64, 1);
	le32enc(page + 68, 42);
	le32enc(page + 72, 234);
	for (size_t i = 0; i < sizeof(page); i++)
		assert(decode_page(page, i, &resume, check) == EPROTO);
	assert(!seen && !decode_page(page, sizeof(page), &resume, check));
	assert(seen == 1 && resume == 42);
	assert(decode_page(page, sizeof(page), &resume, check) == EPROTO);
	le32enc(page + 72, 0);
	assert(!decode_page(page, sizeof(page), &resume, check));
	assert(!resume && seen == 2);
	le16enc(page + 48, 0xd800);
	assert(decode_page(page, sizeof(page), &resume, check) == EPROTO);
	le32enc(page + 44, UINT32_MAX);
	assert(decode_page(page, sizeof(page), &resume, check) == EPROTO);
	assert(seen == 2);
	puts("PASS share enumeration, pagination and invalid NDR");
	rap_tests();
}
