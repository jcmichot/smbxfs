/* SPDX-License-Identifier: BSD-2-Clause
 * Disposable VM only. The control socket interrupts one SMB transport.
 * Verify the contents of both files and independent durable lock handles.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	if (argc != 4)
		return 2;
	alarm(75);
	int fd[2];
	struct flock lock = {
		.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 8
	};
	for (int i = 0; i < 2; i++) {
		fd[i] = open(argv[i + 1], O_CREAT | O_EXCL | O_RDWR, 0600);
		if (fd[i] < 0 || fcntl(fd[i], F_SETLK, &lock) ||
		    pwrite(fd[i], &"AB"[i], 1, 0) != 1)
			err(1, "prepare file %d", i);
	}
	struct sockaddr_in addr = { .sin_family = AF_INET,
		.sin_port = htons(atoi(argv[3])) };
	inet_pton(AF_INET, "10.0.2.2", &addr.sin_addr);
	int control = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(control, (struct sockaddr *)&addr, sizeof(addr)))
		err(1, "cut connection");
	close(control);
	char c;
	usleep(250000);
	(void)pread(fd[0], &c, 1, 0);
	for (int i = 0; i < 2; i++) {
		int tries = 0;
		c = 0;
		while (pread(fd[i], &c, 1, 0) < 0) {
			if (errno == ESTALE || ++tries > 80)
				err(1, "resume file %d", i);
			usleep(250000);
		}
		if (c != 'A' + i)
			errx(1, "wrong marker");
		lock.l_type = F_UNLCK;
		if (fcntl(fd[i], F_SETLK, &lock) || close(fd[i]))
			err(1, "release file %d", i);
	}
	puts("PASS two durable handles after transport loss");
	return 0;
}
