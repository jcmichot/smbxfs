/* SPDX-License-Identifier: BSD-2-Clause
 * CPU-only path encoding benchmark. Both builds use the same test driver.
 * Link the codec as a separate compilation unit. */
#include "x.h"
#include <stdio.h>
#include <time.h>

int
main(void)
{
	static const char *names[] = {
		"Work\\Documents\\2026\\Projects\\FreeBSD\\smbxfs\\kmod\\transport.inc",
		"Photos\\2025\\Été à la montagne\\Famille\\été-資料-🌲.jpeg",
		"src\\sys\\amd64\\include\\machine\\frame.h",
		"Backups\\daily\\2026-12-31\\server\\configs\\network.conf"
	};
	const unsigned iterations = 2000000;
	uint64_t total = 0;
	uint8_t target[1024];

	clock_t start = clock();
	for (unsigned i = 0; i < iterations; ++i) {
		const char *path = names[i % (sizeof(names) / sizeof(*names))];
		int size = x_utf16(target, (const unsigned char *)path);
		if (size <= 0)
			return 1;
		total += size;
	}
	double ms = (clock() - start) * 1000.0 / CLOCKS_PER_SEC;
	printf("%.3f %llu\n", ms, (unsigned long long)total);
	return 0;
}
