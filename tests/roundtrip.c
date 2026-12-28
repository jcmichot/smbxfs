/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/types.h>
#include <sys/stat.h>
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Exercise unaligned and multiple 16 KiB requests and file offsets. */
int
main(int argc, char **argv)
{
	static unsigned char payload[34567], readback[34567];
	if (argc != 2 && argc != 3)
		errx(1, "one new pathname required");
	for (size_t i = 0; i < sizeof(payload); i++)
		payload[i] = (i * 13 + i / 256) & 255;
	int fd = open(argv[1], O_RDWR | O_CREAT | O_EXCL, 0600);
	if (fd < 0)
		err(1, "create");
	if (write(fd, payload, sizeof(payload)) != sizeof(payload))
		err(1, "write");
	/*
	 * The reads overlap. Position them explicitly so neither depends
	 * on the descriptor offset left at the end of the original write.
	 */
	if (pread(fd, readback, 32, 0) != 32 || memcmp(payload, readback, 32))
		errx(1, "first read");
	if (pread(fd, readback, 63, 16) != 63 ||
	    memcmp(payload + 16, readback, 63))
		errx(1, "second read");
	if (argc == 3) {
		/* Lab peer writes Z via another signed SMB session, then drops
		 * TCP. */
		payload[0] = 'Z';
		if (pread(fd, readback, 8, 0) != 8 ||
		    memcmp(payload, readback, 8))
			errx(1, "lease break failed");
		puts("PASS lease break");
		if (pread(fd, readback, 8, 0) != 8 ||
		    memcmp(payload, readback, 8))
			errx(1, "reconnect failed");
		puts("PASS reconnect");
	}
	/*
	 * Verify the full payload after the small reads, then distinguish
	 * a successful zero-length result at EOF from an I/O error.
	 */
	if (pread(fd, readback, sizeof(readback), 0) != sizeof(readback) ||
	    memcmp(payload, readback, sizeof(payload)))
		errx(1, "roundtrip mismatch");
	if (pread(fd, readback, 1, sizeof(payload)) != 0)
		errx(1, "EOF");
	if (close(fd))
		err(1, "close");
	puts("PASS 34567");
	return 0;
}
