/* SPDX-License-Identifier: BSD-2-Clause
 * Use only with the isolated QEMU fault injector. */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/wait.h>

int
main(int argc, char **argv)
{
	if (argc != 4 ||
	    (strcmp(argv[3], "cut") && strcmp(argv[3], "restart") &&
		strcmp(argv[3], "legacy")))
		return 2;
	int fd = open(argv[1], O_CREAT | O_EXCL | O_RDWR, 0600);
	if (fd < 0)
		err(1, "open");
	/*
	 * Lock the first 16 bytes without waiting. The subsequent transfer
	 * crosses the end of that range while the descriptor remains locked.
	 */
	struct flock range = { .l_type = F_WRLCK,
		.l_whence = SEEK_SET,
		.l_start = 0,
		.l_len = 16 };
	if (fcntl(fd, F_SETLK, &range))
		err(1, "lock");
	if (pwrite(fd, "L", 1, 0) != 1)
		err(1, "locked write");
	/* Trigger a fault while the byte-range lock is held. */
	char *end;
	long port = strtol(argv[2], &end, 10);
	if (*end || port < 1 || port > 65535)
		errx(2, "invalid trigger port");
	struct sockaddr_in addr = { .sin_family = AF_INET,
		.sin_port = htons(port) };
	inet_pton(AF_INET, "10.0.2.2", &addr.sin_addr);
	int s = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(s, (struct sockaddr *)&addr, sizeof(addr)))
		err(1, "fault server");
	close(s);
	sleep(1);
	char b;
	if (pread(fd, &b, 1, 0) != -1)
		errx(1, "fault not observed");
	for (int attempt = 0; attempt < 100; attempt++) {
		usleep(300000);
		ssize_t n = pread(fd, &b, 1, 0);
		if (n >= 0 && (n != 1 || b != 'L'))
			errx(1, "wrong marker");
		if (n == 1) {
			puts("PASS durable");
			break;
		}
		if (attempt == 99)
			errx(1, "durable timeout");
		if (errno == ESTALE &&
		    (!strcmp(argv[3], "restart") ||
			!strcmp(argv[3], "legacy"))) {
			if (pwrite(fd, "X", 1, 0) != -1 || errno != ESTALE)
				errx(1, "stale write not blocked");
			puts("STALE read and write blocked");
			close(fd);
			fd = open(argv[1], O_RDONLY);
			if (fd < 0 || read(fd, &b, 1) != 1 || b != 'L')
				errx(1, "data lost");
			puts("PASS retained data");
			return close(fd);
		}
		if (errno == ESTALE)
			err(1, "durable unavailable");
	}
	range.l_type = F_UNLCK;
	if (fcntl(fd, F_SETLK, &range))
		err(1, "unlock");
	puts("PASS lock");
	return close(fd);
}
