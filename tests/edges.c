/* SPDX-License-Identifier: BSD-2-Clause
 * Verify nonzero offsets and boundary tails when the server restricts credits.
 */
#include <sys/types.h>
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static unsigned char in[2097171], out[sizeof(in)];

int
main(int argc, char **argv)
{
	/*
	 * Exercise both sides of the 128 KiB boundary and a tail beyond
	 * the 2 MiB read window. Offset 37 keeps block and file boundaries
	 * distinct. Each pass overwrites the preceding, shorter payload.
	 */
	size_t sizes[] = { 65537, 131071, 131072, 131073, 262153, 1048576,
		2097171 };
	if (argc != 2)
		errx(1, "new pathname required");
	int fd = open(argv[1], O_CREAT | O_EXCL | O_RDWR, 0600);
	if (fd < 0)
		err(1, "create");
	for (unsigned j = 0; j < sizeof(sizes) / sizeof(*sizes); j++) {
		size_t n = sizes[j];
		/* Encode both the 64 KiB chunk number and the pass in each
		 * byte. */
		for (size_t i = 0; i < n; i++)
			in[i] = (i * 23 + (i >> 16) + j) & 255;
		memset(out, 0, n);
		if (pwrite(fd, in, n, 37) != (ssize_t)n || fsync(fd))
			err(1, "write");
		if (pread(fd, out, n, 37) != (ssize_t)n || memcmp(in, out, n))
			errx(1, "mismatch at %zu", n);
	}
	if (close(fd) || unlink(argv[1]))
		err(1, "close/unlink");
	puts("PASS edges");
	return 0;
}
