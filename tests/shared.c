/* SPDX-License-Identifier: BSD-2-Clause
 * Disjoint stripes in one file. Each worker opens its own descriptor. */
#include <sys/wait.h>
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

enum { workers = 4, rounds = 16, stripe = 8192 };

/*
 * Each worker owns one byte range. Its pattern identifies both the
 * owner and the round, allowing a final read-only check by the parent.
 */
static void
verify(int fd, int worker, int round, int writing)
{
	char expected[stripe], actual[stripe];
	off_t pos = worker * stripe;
	memset(expected, 1 + worker * rounds + round, stripe);
	if (writing && pwrite(fd, expected, stripe, pos) != stripe)
		err(1, "pwrite");
	if (pread(fd, actual, stripe, pos) != stripe ||
	    memcmp(actual, expected, stripe))
		errx(1, "stripe %d round %d", worker, round);
}

int
main(int argc, char **argv)
{
	if (argc < 2 || argc > 3)
		errx(1, "new path [same path via second mount]");
	int fd = open(argv[1], O_CREAT | O_EXCL | O_RDWR, 0600);
	if (fd < 0)
		err(1, "open");
	/* Touch the last stripe to size the file before concurrent I/O. */
	verify(fd, workers - 1, 0, 1);
	/*
	 * With a second mount, change the same stripe through an independent
	 * session and require the first descriptor to observe the new bytes.
	 */
	if (argc == 3) {
		int peer = open(argv[2], O_RDWR);
		if (peer < 0)
			err(1, "peer");
		verify(peer, workers - 1, 1, 1);
		verify(fd, workers - 1, 1, 0);
		puts("PASS peer update");
		return close(peer) || close(fd);
	}
	for (int i = 0; i < workers; i++) {
		pid_t pid = fork();
		if (pid < 0)
			err(1, "fork");
		if (!pid) {
			/* Open a new file description instead of sharing the
			 * parent's. */
			close(fd);
			int child = open(argv[1], O_RDWR);
			if (child < 0)
				err(1, "child open");
			for (int j = 0; j < rounds; j++)
				verify(child, i, j, 1);
			_exit(fsync(child) || close(child));
		}
	}
	for (int i = 0; i < workers; i++) {
		int status;
		if (wait(&status) < 0 || !WIFEXITED(status) ||
		    WEXITSTATUS(status))
			errx(1, "child failed");
	}
	for (int i = 0; i < workers; i++)
		verify(fd, i, rounds - 1, 0);
	if (close(fd))
		err(1, "close");
	puts("PASS shared 4x16");
	return 0;
}
