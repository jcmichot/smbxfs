/* SPDX-License-Identifier: BSD-2-Clause */
#include <assert.h>
#include <stdio.h>
#include "x.h"

int
main(void)
{
	char text[X_NAMES];
	unsigned busy[6] = { 0 }, out = 0, old = 62;
	/*
	 * Round-trip each nonempty policy and simulate one active mount
	 * at a time. A rejected update must preserve the previous mask.
	 */
	for (unsigned mask = 1; mask <= X_ALL; ++mask) {
		x_format(mask, text);
		assert(x_parse(text, &out) == 0 && out == mask);
		for (int i = 0; i < 6; ++i) {
			unsigned before = old;
			busy[i] = 1;
			int e = x_change(&old, mask, busy);
			if (mask & (1u << i))
				assert(!e && old == mask);
			else
				assert(e == EBUSY && old == before);
			busy[i] = 0;
		}
	}
	const char *invalid[] = { "", "0", "1.0,", ",1.0", "3.1.1,3.1.1", "2.0",
		"3.1.1 ", "3.0,,1.0" };
	for (unsigned i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
		assert(x_parse(invalid[i], &out) == EINVAL);
	assert(x_change(&old, 0, busy) == EINVAL);
	assert(x_change(&old, 64, busy) == EINVAL);
	puts("PASS 63 masks, 378 active-mount cases, 10 invalid policies");
	uint8_t b[X_MAX], key[16] = { 1 };
	unsigned start;
	struct xhandle f = { 0 };
	/*
	 * The filename uses one BMP character and one surrogate pair.
	 * The invalid cases cover an overlong sequence, a surrogate code
	 * point and a value above the Unicode range.
	 */
	for (int legacy = 0; legacy < 2; ++legacy) {
		int n = x_open(b, legacy, "é🌲", 0x81, 1);
		assert(n == (legacy ? 60 : 62));
		assert(x_open(b, legacy, "\xc0\x80", 1, 1) == -EILSEQ);
		assert(x_open(b, legacy, "\xed\xa0\x80", 1, 1) == -EILSEQ);
		assert(x_open(b, legacy, "\xf4\x90\x80\x80", 1, 1) == -EILSEQ);
		/* Exercise a position above 4 GiB. SMB1 splits the offset. */
		assert(x_io(b, legacy, &f, 0, UINT64_C(0x100000002), 32) > 0);
		if (legacy)
			assert(le32dec(b + 21) == 1 && le32dec(b + 7) == 2);
		else
			assert(le64dec(b + 8) == UINT64_C(0x100000002));
		assert(x_io(b, legacy, &f, 1, 0,
			   (legacy ? X_CHUNK : XS_MAX_IO) + 1) == -EINVAL);
		for (unsigned i = 0; i < 16; ++i)
			assert(x_done(b, i, legacy, 0, 10, &start) == -EPROTO);
	}
	memset(b, 0, sizeof(b));
	/*
	 * DataOffset is relative to the 64-byte SMB2 header. The parser
	 * receives only the body, so 80 means index 16. Test a one-byte
	 * truncation and a reply that exceeds the requested count.
	 */
	le16enc(b, 17);
	b[2] = 80;
	le32enc(b + 4, 17);
	assert(x_done(b, 32, 0, 0, 17, &start) == -EPROTO);
	assert(x_done(b, 33, 0, 0, 17, &start) == 17 && start == 16);
	assert(x_done(b, 33, 0, 0, 16, &start) == -EPROTO);
	/*
	 * Reuse the encoded lease context in a synthetic CREATE response.
	 * A truncated region or an invalid next offset must deny the grant.
	 */
	assert(x_lease(b, 88, key) == 144);
	b[2] = 255;
	le32enc(b + 80, 152);
	le32enc(b + 84, 56);
	assert(x_granted(b, 144, key));
	assert(!x_granted(b, 143, key));
	le32enc(b + 88, 8);
	assert(!x_granted(b, 144, key));
	puts("PASS UTF-16, 64-bit offsets, short replies and lease bounds");
	return 0;
}
