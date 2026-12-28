/* SPDX-License-Identifier: BSD-2-Clause */
#include <assert.h>
#include <stdio.h>
#include "x.h"
#include "ntlm_time.h"

int
main(void)
{
	uint8_t av[28] = { 0 };
	uint64_t stamp = 0;

	assert(xs_ntlm_filetime(0, 0) == 116444736000000000ULL);
	assert(xs_ntlm_filetime(1, 999999999) == 116444736019999999ULL);
	assert(xs_ntlm_time(av, 4, &stamp) == XS_TIME_LOCAL);
	av[0] = 2;
	av[2] = 8;
	assert(xs_ntlm_time(av, 16, &stamp) == XS_TIME_LOCAL);
	av[0] = 7;
	assert(xs_ntlm_time(av, 16, &stamp) == XS_TIME_SERVER && stamp == 0);
	le64enc(av + 4, 133000000000000000ULL);
	assert(xs_ntlm_time(av, 16, &stamp) == XS_TIME_SERVER);
	assert(stamp == 133000000000000000ULL);
	for (unsigned n = 0; n < 16; ++n)
		assert(xs_ntlm_time(av, n, &stamp) == XS_TIME_INVALID);
	assert(xs_ntlm_time(av, 17, &stamp) == XS_TIME_INVALID);
	memcpy(av + 12, av, 12);
	assert(xs_ntlm_time(av, 28, &stamp) == XS_TIME_INVALID);
	av[2] = 6;
	assert(xs_ntlm_time(av, 14, &stamp) == XS_TIME_INVALID);
	puts("PASS NTLMv2 time source, FILETIME, bounds and duplicates");
	return 0;
}
