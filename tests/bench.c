/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/types.h>
#include <sys/stat.h>
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define SIZE 131072
static unsigned char in[SIZE], out[SIZE];

/*
 * All three BENCH intervals use monotonic microseconds. The final
 * interval includes the data comparison as well as fstat.
 */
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
	if (argc != 2)
		errx(1, "new file required");
	for (unsigned i = 0; i < SIZE; ++i)
		in[i] = (i * 13 + i / 1024) & 255;
	int fd = open(argv[1], O_RDWR | O_CREAT | O_EXCL, 0600);
	if (fd < 0)
		err(1, "create");
	/*
	 * Keep one descriptor open across the four passes. Change the
	 * first byte so the next read cannot pass with the previous payload.
	 */
	for (int rep = 0; rep < 4; ++rep) {
		struct stat sb;
		in[0] = rep;
		long long start = now();
		if (pwrite(fd, in, SIZE, 0) != SIZE || fsync(fd))
			err(1, "write");
		long long w = now();
		if (pread(fd, out, SIZE, 0) != SIZE)
			err(1, "read");
		long long r = now();
		if (memcmp(in, out, SIZE))
			errx(1, "mismatch");
		if (fstat(fd, &sb) || sb.st_size != SIZE)
			err(1, "stat");
		printf("BENCH %d %lld %lld %lld\n", rep, w - start, r - w,
		    now() - r);
	}
	return close(fd);
}
