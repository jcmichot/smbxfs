/* SPDX-License-Identifier: BSD-2-Clause
 * Run with a new path and its alias on a second writable mount. */
#include <sys/types.h>
#include <sys/wait.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) err(1, "line %d: %s", __LINE__, #x); } while (0)

static int
range(int fd, int cmd, int whence, off_t start, off_t len, short type)
{
	struct flock f = { .l_type = type, .l_start = start, .l_len = len,
	    .l_whence = whence };
	return fcntl(fd, cmd, &f);
}

int
main(int argc, char **argv)
{
	if (argc != 3)
		return 2;
	alarm(60);
	int a = open(argv[1], O_CREAT | O_EXCL | O_RDWR, 0600);
	CHECK(a >= 0);
	int b = open(argv[2], O_RDWR);
	CHECK(b >= 0);
	CHECK(pwrite(b, "x", 1, 99) == 1);
	CHECK(range(a, F_SETLK, SEEK_END, -20, 10, F_WRLCK) == 0);
	CHECK(range(b, F_SETLK, SEEK_SET, 80, 1, F_WRLCK) == -1 && errno == EAGAIN);
	CHECK(range(a, F_SETLK, SEEK_END, -10, -10, F_UNLCK) == 0);
	CHECK(range(b, F_SETLK, SEEK_SET, 80, 1, F_WRLCK) == 0);
	CHECK(range(b, F_SETLK, SEEK_SET, 0, 0, F_UNLCK) == 0);
	CHECK(range(a, F_SETLK, SEEK_END, -101, 1, F_WRLCK) == -1 && errno == EINVAL);
	CHECK(range(a, F_SETLK, SEEK_END, INT64_MAX, 1, F_WRLCK) == -1 && errno == EOVERFLOW);
	CHECK(range(a, F_SETLK, SEEK_END, 5, 0, F_WRLCK) == 0);
	struct flock q = { .l_type = F_WRLCK, .l_whence = SEEK_END, .l_start = 10, .l_len = 2 };
	CHECK(fcntl(b, F_GETLK, &q) == 0 && q.l_type == F_WRLCK);
	CHECK(range(a, F_SETLK, SEEK_END, 5, 0, F_UNLCK) == 0);
	CHECK(range(a, F_SETLK, SEEK_SET, 80, 10, F_WRLCK) == 0);
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		CHECK(range(b, F_SETLKW, SEEK_END, -20, 10, F_WRLCK) == 0);
		CHECK(range(b, F_SETLK, SEEK_SET, 80, 10, F_UNLCK) == 0);
		_exit(0);
	}
	usleep(500000);
	CHECK(pwrite(a, "y", 1, 199) == 1);
	CHECK(waitpid(pid, NULL, WNOHANG) == 0);
	CHECK(range(a, F_SETLK, SEEK_SET, 0, 0, F_UNLCK) == 0);
	int status;
	CHECK(waitpid(pid, &status, 0) == pid && status == 0);
	CHECK(range(a, F_SETLK, SEEK_END, -10, 10, F_WRLCK) == 0);
	CHECK(range(b, F_SETLK, SEEK_SET, 190, 1, F_WRLCK) == -1 && errno == EAGAIN);
	CHECK(close(a) == 0 && close(b) == 0);
	puts("PASS SEEK_END signed offsets, overflow, GETLK, waiting and growth");
	return 0;
}
