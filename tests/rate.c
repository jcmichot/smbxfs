/* SPDX-License-Identifier: BSD-2-Clause
 * Whole-file transfers. Compare bytes after timing, on a separate reader. */
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <err.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* Convert monotonic timestamps to integer microseconds for compare.py. */
static long long
now(void)
{
	struct timespec t;
	if (clock_gettime(CLOCK_MONOTONIC, &t))
		err(1, "clock");
	return t.tv_sec * 1000000LL + t.tv_nsec / 1000;
}

int
main(int argc, char **argv)
{
	const size_t mib = 1048576,
		     sizes[] = { 65536, mib, 10 * mib, 100 * mib };
	unsigned char *src = malloc(100 * mib), *dst = malloc(100 * mib);
	if (!src || !dst || argc != 2)
		errx(1, "need new pathname and 200 MiB");
	/*
	 * Build one repeatable, nonuniform payload outside both timers.
	 * Each size takes a prefix of this same allocation.
	 */
	uint32_t seed = 1234567;
	for (size_t i = 0; i < 100 * mib; i++) {
		seed = seed * 1664525u + 1013904223u;
		src[i] = seed >> 24;
		dst[i] = 0;
	}
	/*
	 * The initial negative index runs the smallest file as a warm-up.
	 * Only RATE lines contribute to the comparison. Each line contains
	 * file bytes, write plus fsync time, then read time in microseconds.
	 */
	for (int j = -1; j < 4; j++) {
		size_t size = sizes[j < 0 ? 0 : j];
		int fd = open(argv[1], O_CREAT | O_EXCL | O_RDWR, 0600);
		if (fd < 0)
			err(1, "create");
		long long start = now();
		for (size_t p = 0; p < size; p += mib) {
			size_t n = size - p < mib ? size - p : mib;
			if (write(fd, src + p, n) != (ssize_t)n)
				err(1, "write");
		}
		if (fsync(fd))
			err(1, "fsync");
		long long w = now() - start;
		/*
		 * Reopen between phases. Both timers exclude open, close and
		 * cleanup. cycle.c measures the cost of the full file
		 * lifecycle.
		 */
		if (close(fd) || (fd = open(argv[1], O_RDONLY)) < 0)
			err(1, "reopen");
		memset(dst, 0, size);
		start = now();
		for (size_t p = 0; p < size; p += mib) {
			size_t n = size - p < mib ? size - p : mib;
			if (read(fd, dst + p, n) != (ssize_t)n)
				err(1, "read");
		}
		long long r = now() - start;
		struct stat st;
		if (fstat(fd, &st) || st.st_size != (off_t)size ||
		    memcmp(src, dst, size))
			errx(1, "verification failed");
		if (close(fd) || unlink(argv[1]))
			err(1, "cleanup");
		printf(
		    "%s %zu %lld %lld\n", j < 0 ? "WARM" : "RATE", size, w, r);
	}
	return 0;
}
