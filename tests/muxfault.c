/* SPDX-License-Identifier: BSD-2-Clause
 * Disposable share. Interrupt four writes with a controlled relay. Keep
 * each descriptor open until the session changes, then check stale I/O. */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static unsigned
reconnects(void)
{
	unsigned n;
	size_t len = sizeof(n);
	if (sysctlbyname("vfs.smbxfs.reconnects", &n, &len, NULL, 0))
		err(1, "reconnect counter");
	return n;
}

static void
barrier(int fd, int send)
{
	char byte = 0;
	if ((send ? write(fd, &byte, 1) : read(fd, &byte, 1)) != 1)
		err(1, "barrier");
}

static void
worker(const char *prefix, int id, int ready, int go, unsigned before)
{
	static char data[1024 * 1024];
	char name[256];
	snprintf(name, sizeof(name), "%s-%d", prefix, id);
	int fd = open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
	if (fd < 0)
		err(1, "create");
	barrier(ready, 1);
	barrier(go, 0);
	ssize_t n = write(fd, data, sizeof(data));
	if (n == sizeof(data))
		errx(1, "write unexpectedly completed");
	for (int i = 0; i < 300 && reconnects() == before; i++)
		usleep(100000);
	if (reconnects() != before + 1)
		errx(1, "missing or duplicate recovery");
	if (pread(fd, data, 1, 0) != -1 || errno != ESTALE)
		errx(1, "stale read");
	if (pwrite(fd, "X", 1, 0) != -1 || errno != ESTALE)
		errx(1, "stale write");
	close(fd);
	_exit(0);
}

int
main(int argc, char **argv)
{
	int ready[2], go[2], status;
	if (argc != 3 || pipe(ready) || pipe(go))
		return 2;
	alarm(60);
	unsigned before = reconnects();
	for (int i = 0; i < 4; i++) {
		pid_t child = fork();
		if (child < 0)
			err(1, "fork");
		if (!child)
			worker(argv[1], i, ready[1], go[0], before);
	}
	close(ready[1]);
	for (int i = 0; i < 4; i++)
		barrier(ready[0], 0);
	/* Arm the fault for the next large outgoing SMB frame. */
	struct sockaddr_in a = { .sin_family = AF_INET,
		.sin_port = htons(atoi(argv[2])) };
	inet_pton(AF_INET, "10.0.2.2", &a.sin_addr);
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(fd, (struct sockaddr *)&a, sizeof(a)))
		err(1, "arm");
	barrier(fd, 0);
	close(fd);
	for (int i = 0; i < 4; i++)
		barrier(go[1], 1);
	int failed = 0;
	for (int i = 0; i < 4; i++) {
		if (wait(&status) < 0)
			err(1, "wait");
		if (status) {
			warnx("worker status=%d", status);
			failed++;
		}
	}
	if (failed)
		errx(1, "worker");
	puts("PASS four interrupted writes, one reconnect, four stale handles");
	return 0;
}
