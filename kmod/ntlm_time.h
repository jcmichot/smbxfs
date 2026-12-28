/* SPDX-License-Identifier: BSD-2-Clause */
#pragma once

/* MS-NLMP 3.1.5.1.2.2. The caller bounds TargetInfo to 4096 bytes.
 * Distinguish an omitted AV pair from a malformed one. */
enum xs_time_source {
	XS_TIME_INVALID,
	XS_TIME_LOCAL,
	XS_TIME_SERVER
};

static inline enum xs_time_source
xs_ntlm_time(const uint8_t *av, unsigned size, uint64_t *stamp)
{
	enum xs_time_source source = XS_TIME_LOCAL;

	while (size >= 4) {
		unsigned tag = le16dec(av), len = le16dec(av + 2);
		av += 4;
		size -= 4;
		if (len > size)
			return XS_TIME_INVALID;
		if (tag == 0) /* MsvAvEOL must terminate the list. */
			return size == 0 ? source : XS_TIME_INVALID;
		if (tag == 7) { /* MsvAvTimestamp */
			if (len != 8 || source == XS_TIME_SERVER)
				return XS_TIME_INVALID;
			*stamp = le64dec(av);
			source = XS_TIME_SERVER;
		}
		av += len;
		size -= len;
	}
	return XS_TIME_INVALID;
}

/* Convert Unix wall clock time to 100 ns units since 1601-01-01 UTC. */
static inline uint64_t
xs_ntlm_filetime(int64_t seconds, long nanoseconds)
{
	return (seconds + 11644473600ULL) * 10000000ULL + nanoseconds / 100;
}
