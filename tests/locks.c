/* SPDX-License-Identifier: BSD-2-Clause
 * Optional second argument is only for the isolated QEMU fault injector. */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/wait.h>

int
main(int argc, char **argv)
{
	if (argc < 2)
		return 2;
	int fd = open(argv[1], O_CREAT | O_RDWR, 0600);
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
	if (argc == 2) {
		/* Large signed READ goes through the locked synchronous RPC. */
		static unsigned char written[65536], received[sizeof(written)];
		for (size_t i = 0; i < sizeof(written); i++)
			written[i] = (i * 17 + (i >> 8)) & 255;
		if (pwrite(fd, written, sizeof(written), 0) !=
			sizeof(written) ||
		    pread(fd, received, sizeof(received), 0) !=
			sizeof(received) ||
		    memcmp(received, written, sizeof(written)))
			errx(1, "64 KiB locked I/O");
		puts("PASS 64 KiB under lock");
	}
	/*
	 * The optional test uses a separate host-side control endpoint.
	 * Require an interrupted read first, then retry on the same descriptor.
	 * An ESTALE response means the original lock could not be recovered.
	 */
	if (argc > 2) {
		struct sockaddr_in addr = { .sin_family = AF_INET,
			.sin_port = htons(1447) };
		inet_pton(AF_INET, "10.0.2.2", &addr.sin_addr);
		int s = socket(AF_INET, SOCK_STREAM, 0);
		if (connect(s, (struct sockaddr *)&addr, sizeof(addr)))
			err(1, "fault server");
		close(s);
		sleep(1);
		char b;
		if (pread(fd, &b, 1, 0) > 0)
			errx(1, "fault not observed");
		for (int attempt = 0; attempt < 15; attempt++) {
			usleep(300000);
			if (pread(fd, &b, 1, 0) == 1 && b == 'L') {
				puts("PASS durable");
				break;
			}
			if (attempt == 14)
				errx(1, "durable timeout");
			if (errno == ESTALE)
				err(1, "durable unavailable");
		}
	}
	range.l_type = F_UNLCK;
	if (fcntl(fd, F_SETLK, &range))
		err(1, "unlock");
	puts("PASS lock");
	return close(fd);
}
