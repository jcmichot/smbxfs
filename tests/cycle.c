/* SPDX-License-Identifier: BSD-2-Clause
 * Include pathname resolution, open and close, not only read/write time.
 * Check every byte after stopping the clock for each cycle. */
#include <sys/types.h>
#include <err.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int64_t
micros(void)
{
	struct timespec t;
	if (clock_gettime(CLOCK_MONOTONIC, &t))
		err(1, "clock");
	return t.tv_sec * 1000000LL + t.tv_nsec / 1000;
}

int
main(int argc, char **argv)
{
	enum { bytes = 65536, iterations = 10 };

	static unsigned char src[bytes], dst[bytes];
	long long elapsed = 0;
	if (argc != 2)
		errx(1, "new pathname required");
	/*
	 * Vary the payload on each reuse of the pathname. Generate it
	 * outside the timed interval so each sample covers filesystem work.
	 */
	for (int j = 0; j < iterations; j++) {
		for (int i = 0; i < bytes; i++)
			src[i] = (unsigned char)(i * 19 + (i >> 7) + j);
		memset(dst, 0, bytes);
		int64_t start = micros();
		int fd = open(argv[1], O_CREAT | O_EXCL | O_RDWR, 0600);
		if (fd < 0 || write(fd, src, bytes) != bytes || fsync(fd) ||
		    close(fd))
			err(1, "create/write");
		fd = open(argv[1], O_RDONLY);
		if (fd < 0 || read(fd, dst, bytes) != bytes || close(fd) ||
		    unlink(argv[1]))
			err(1, "read/remove");
		elapsed += micros() - start;
		if (memcmp(src, dst, bytes))
			errx(1, "mismatch at cycle %d", j);
	}
	/*
	 * CYCLE reports bytes per file, file count and total microseconds.
	 * Consumers divide by the count to obtain the per-file duration.
	 */
	printf("CYCLE %d %d %lld\n", bytes, iterations, elapsed);
	return 0;
}
