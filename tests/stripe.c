/* SPDX-License-Identifier: BSD-2-Clause
 * Create a unique file, reopen read-only and compare every returned byte.
 * Exercise out-of-order ranges, unaligned reads and several EOF positions.
 */
#include <sys/types.h>
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static unsigned char expected[3 * 1048576 + 37], data[1048576];

int
main(int argc, char **argv)
{
	if (argc != 2)
		errx(2, "usage: stripe new_path");
	int fd = open(argv[1], O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (fd < 0)
		err(1, "create");
	for (size_t i = 0; i < sizeof(expected); i++)
		expected[i] = (i * 13 + (i >> 8) * 7 + (i >> 16)) & 255;
	if (write(fd, expected, sizeof(expected)) != (ssize_t)sizeof(expected) ||
	    fsync(fd) || close(fd))
		err(1, "write");
	fd = open(argv[1], O_RDONLY);
	if (fd < 0)
		err(1, "open");
	const size_t starts[] = { 0, 1048576, 2097152, 3145728, 37,
	    2097152 + 37, 2450000, 3000000, sizeof(expected), sizeof(expected) + 1 };
	for (size_t i = 0; i < sizeof(starts) / sizeof(starts[0]); i++) {
		size_t off = starts[i];
		size_t n = off >= sizeof(expected) ? 0 : sizeof(expected) - off;
		if (n > sizeof(data))
			n = sizeof(data);
		memset(data, 0, sizeof(data));
		if (pread(fd, data, sizeof(data), off) != (ssize_t)n ||
		    (n && memcmp(data, expected + off, n)))
			errx(1, "bad range at offset %zu", off);
	}
	if (close(fd) || unlink(argv[1]))
		err(1, "cleanup");
	puts("PASS stripe");
	return 0;
}
