/* SPDX-License-Identifier: BSD-2-Clause
 * Validate a stale CREATE size, vectored I/O, short reads and EOF while
 * an independent session changes the same file. Use a disposable share. */
#include <sys/types.h>
#include <sys/uio.h>
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static unsigned char in[524319], out[sizeof(in)];

int
main(int argc, char **argv)
{
	if (argc != 3)
		errx(1,
		    "need a new file path and the same path via a second mount");
	int first = open(argv[1], O_CREAT | O_EXCL | O_RDWR, 0600);
	if (first < 0)
		err(1, "first");
	int peer = open(argv[2], O_RDWR);
	if (peer < 0)
		err(1, "peer");
	for (size_t i = 0; i < sizeof(in); i++)
		in[i] = (i * 103 + (i >> 10)) & 255;
	/*
	 * Split the write at byte 7 and again 64 KiB later so a protocol
	 * chunk can span vector elements. The first descriptor still carries
	 * the initial open-time metadata for an empty file.
	 */
	struct iovec vec[3] = { { in, 7 }, { in + 7, 65536 },
		{ in + 65543, sizeof(in) - 65543 } };
	if (writev(peer, vec, 3) != sizeof(in) || fsync(peer))
		err(1, "writev");
	if (pread(first, out, sizeof(out), 0) != sizeof(in) ||
	    memcmp(out, in, sizeof(in)))
		errx(1, "stale length after extension");
	/*
	 * Observe a short read at the new length, then EOF exactly there.
	 * The final extension must become visible without reopening first.
	 */
	if (ftruncate(peer, 17) || fsync(peer))
		err(1, "truncate");
	memset(out, 0, sizeof(out));
	if (pread(first, out, sizeof(out), 0) != 17 || memcmp(out, in, 17) ||
	    pread(first, out, 1, 17) != 0)
		errx(1, "short read or EOF");
	if (pwrite(peer, in + 17, 65536, 17) != 65536 || fsync(peer))
		err(1, "extend");
	if (pread(first, out, sizeof(out), 0) != 65553 ||
	    memcmp(out, in, 65553))
		errx(1, "stale EOF");
	if (close(peer) || close(first) || unlink(argv[1]))
		err(1, "cleanup");
	puts("PASS refresh writev growth truncate EOF growth");
	return 0;
}
