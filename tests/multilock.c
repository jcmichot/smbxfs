/* SPDX-License-Identifier: BSD-2-Clause
 * Usage: multilock pathA pathB aliasA
 * aliasA must refer to pathA via an independent mount of the same share.
 * Use disposable files. The test writes to both the share and its alias.
 */
#include <sys/types.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#define CHECK(expr)                                                            \
	do {                                                                   \
		if (!(expr))                                                   \
			err(1, "line %d: %s", __LINE__, #expr);                \
	} while (0)

static int
set(int fd, short type, off_t start, off_t length)
{
	struct flock f = { .l_type = type,
		.l_whence = SEEK_SET,
		.l_start = start,
		.l_len = length };
	return fcntl(fd, F_SETLK, &f);
}

static void
join_child(pid_t pid)
{
	int status;
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int
main(int argc, char **argv)
{
	if (argc != 4 && argc != 5)
		return 2;
	alarm(60);
	int a = open(argv[1], O_CREAT | O_RDWR, 0600);
	int b = open(argv[2], O_CREAT | O_RDWR, 0600);
	int remote = open(argv[3], O_RDWR);
	CHECK(a >= 0 && b >= 0 && remote >= 0);
	if (argc == 5) {
		/* Guest harness sets max_locks to one before this test. */
		CHECK(set(a, F_WRLCK, 0, 100) == 0);
		CHECK(set(b, F_WRLCK, 0, 10) == -1 && errno == ENOLCK);
		CHECK(set(a, F_UNLCK, 10, 5) == -1 && errno == ENOLCK);
		CHECK(set(a, F_UNLCK, 0, 0) == 0);
		CHECK(set(b, F_WRLCK, 0, 10) == 0);
		puts("PASS admission limit and release");
		return 0;
	}
	CHECK(set(a, F_WRLCK, 0, 100) == 0);
	CHECK(set(a, F_WRLCK, 200, 10) == 0);
	CHECK(set(b, F_WRLCK, 0, 0) == 0);
	CHECK(pwrite(a, "a", 1, 0) == 1);
	CHECK(pwrite(b, "b", 1, 0) == 1);
	CHECK(set(a, F_UNLCK, 30, 40) == 0);
	CHECK(set(remote, F_WRLCK, 30, 40) == 0);
	CHECK(set(remote, F_WRLCK, 70, 1) == -1 && errno == EAGAIN);
	CHECK(set(remote, F_UNLCK, 0, 0) == 0);
	struct flock f = {
		.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 10
	};
	CHECK(fcntl(remote, F_GETLK, &f) == 0 && f.l_pid == -1 &&
	    f.l_type == F_WRLCK);
	puts("PASS independent files, ranges, split and server conflicts");

	int ready[2];
	CHECK(pipe(ready) == 0);
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		CHECK(fcntl(a, F_GETLK, &f) == 0 && f.l_pid == getppid() &&
		    f.l_start == 0 && f.l_len == 30);
		CHECK(set(a, F_WRLCK, 0, 1) == -1 && errno == EAGAIN);
		CHECK(write(ready[1], "x", 1) == 1);
		CHECK(fcntl(a, F_SETLKW, &f) == 0);
		_exit(0); /* Exit must release the acquired lock. */
	}
	char ch;
	close(ready[1]);
	CHECK(read(ready[0], &ch, 1) == 1);
	close(ready[0]);
	usleep(400000);
	CHECK(waitpid(child, NULL, WNOHANG) == 0);
	CHECK(set(a, F_UNLCK, 0, 0) == 0);
	join_child(child);
	CHECK(set(a, F_RDLCK, 0, 30) == 0);
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		CHECK(set(a, F_RDLCK, 0, 30) == 0);
		CHECK(set(a, F_WRLCK, 0, 1) == -1 && errno == EAGAIN);
		_exit(0);
	}
	join_child(child);
	CHECK(set(a, F_WRLCK, 0, 30) == 0);
	CHECK(close(a) == 0);
	CHECK(close(b) == 0);
	puts(
	    "PASS local GETLK, blocking wait, shared readers, conversion and exit");

	a = open(argv[1], O_RDWR);
	int dupfd = dup(a);
	int other = open(argv[1], O_RDWR);
	CHECK(flock(a, LOCK_EX | LOCK_NB) == 0);
	CHECK(pwrite(a, "f", 1, 0) == 1);
	CHECK(close(a) == 0);
	CHECK(flock(other, LOCK_SH | LOCK_NB) == -1 && errno == EWOULDBLOCK);
	CHECK(close(dupfd) == 0);
	CHECK(flock(other, LOCK_SH) == 0);
	CHECK(flock(remote, LOCK_SH) == 0);
	CHECK(flock(remote, LOCK_UN) == 0);
	CHECK(flock(other, LOCK_UN) == 0);
	CHECK(flock(other, LOCK_EX) == 0);
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		CHECK(flock(remote, LOCK_EX) == 0);
		_exit(0);
	}
	usleep(400000);
	CHECK(waitpid(child, NULL, WNOHANG) == 0);
	CHECK(flock(other, LOCK_UN) == 0);
	join_child(child);
	CHECK(flock(remote, LOCK_UN) == 0);
	CHECK(close(other) == 0 && close(remote) == 0);
	puts("PASS flock, dup, last close and shared mounts");
	return 0;
}
