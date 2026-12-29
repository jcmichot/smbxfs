/* SPDX-License-Identifier: BSD-2-Clause
 * Time complete, uncontended POSIX acquire/release pairs. */
#include <sys/types.h>
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static void
cycle(int fd, short origin, off_t start)
{
	struct flock f = { .l_type = F_WRLCK, .l_start = start,
	    .l_len = 8, .l_whence = origin };
	if (fcntl(fd, F_SETLK, &f))
		err(1, "lock");
	f.l_type = F_UNLCK;
	if (fcntl(fd, F_SETLK, &f))
		err(1, "unlock");
}

int
main(int argc, char **argv)
{
	struct timespec a, b;
	if (argc != 3)
		return 2;
	int fd = open(argv[1], O_RDWR | O_CREAT, 0600);
	if (fd < 0 || pwrite(fd, "L", 1, 7) != 1)
		err(1, "prepare");
	short origin = argv[2][0] == 'E' ? SEEK_END : SEEK_SET;
	off_t offset = origin == SEEK_END ? -8 : 0;
	cycle(fd, origin, offset);
	clock_gettime(CLOCK_MONOTONIC, &a);
	for (int i = 0; i < 32; i++)
		cycle(fd, origin, offset);
	clock_gettime(CLOCK_MONOTONIC, &b);
	double elapsed = b.tv_sec - a.tv_sec + (b.tv_nsec - a.tv_nsec) / 1e9;
	printf("LOCKRATE %s %.3f\n", argv[2], 32.0 / elapsed);
	return close(fd);
}
