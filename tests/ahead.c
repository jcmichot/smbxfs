/* SPDX-License-Identifier: BSD-2-Clause
 * Integration test. Supply two independent mounts of the same share.
 * The first must be read-only. The second must allow a new scratch file.
 */
#include <sys/types.h>
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static unsigned char expected[2 * 1048576 + 37], block[1048576];

static int
open_reader(const char *path)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		err(1, "open reader");
	return fd;
}

/* Compare every byte, including the tail and EOF. */
static void
verify(int fd, size_t off, size_t count)
{
	size_t remaining = off < sizeof(expected) ? sizeof(expected) - off : 0;
	size_t n = count < remaining ? count : remaining;
	ssize_t got = pread(fd, block, count, off);
	if (got < 0)
		err(1, "pread");
	if ((size_t)got != n || (n && memcmp(expected + off, block, n)))
		errx(1, "mismatch at %zu, expected %zu, received %zd", off, n,
		    got);
}

int
main(int argc, char **argv)
{
	if (argc != 3)
		errx(1, "usage: ahead readonly_path writable_path");
	for (size_t i = 0; i < sizeof(expected); i++)
		expected[i] = (i * 13 + (i >> 8) * 7 + (i >> 16)) & 255;
	int fd = open(argv[2], O_CREAT | O_EXCL | O_WRONLY, 0600);
	if (fd < 0 ||
	    write(fd, expected, sizeof(expected)) !=
		(ssize_t)sizeof(expected) ||
	    fsync(fd) || close(fd))
		err(1, "create scratch file");

	const size_t sizes[] = { 4096, 65536, 65537, sizeof(block) };
	for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		fd = open_reader(argv[1]);
		for (size_t off = 0; off < sizeof(expected); off += sizes[i])
			verify(fd, off, sizes[i]);
		verify(fd, sizeof(expected), 4096);
		if (close(fd))
			err(1, "close after EOF");
	}
	puts("PASS sequential and EOF");
	fd = open_reader(argv[1]);
	verify(fd, 0, 65536);
	verify(fd, 900001, 65536);
	verify(fd, 77, 65536);
	if (close(fd))
		err(1, "close after seek");
	for (int i = 0; i < 4; i++) {
		fd = open_reader(argv[1]);
		verify(fd, 0, 16384);
		if (close(fd))
			err(1, "early close");
	}
	puts("PASS seek and early close");

	/* Change a range already queued on the read-only mount. */
	fd = open_reader(argv[1]);
	verify(fd, 0, 65536);
	int writer = open(argv[2], O_WRONLY);
	memset(expected + 65536, 0xf3, 65536);
	if (writer < 0 ||
	    pwrite(writer, expected + 65536, 65536, 65536) != 65536 ||
	    fsync(writer) || close(writer))
		err(1, "remote overwrite");
	verify(fd, 65536, 65536);
	if (close(fd))
		err(1, "close after overwrite");
	puts("PASS remote overwrite");

	/* A shorter file must not expose bytes queued before a truncate. */
	fd = open_reader(argv[1]);
	verify(fd, 0, 65536);
	writer = open(argv[2], O_WRONLY);
	if (writer < 0 || ftruncate(writer, 65536) || fsync(writer) ||
	    close(writer))
		err(1, "remote truncate");
	if (pread(fd, block, 65536, 65536) != 0)
		errx(1, "prefetched data survived truncate");
	if (close(fd) || unlink(argv[2]))
		err(1, "cleanup");
	puts("PASS remote truncate");
	return 0;
}
