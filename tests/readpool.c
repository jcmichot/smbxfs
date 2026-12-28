/* SPDX-License-Identifier: BSD-2-Clause
 * Measure aggregate reads of four existing files. Never create or modify a file.
 * Use stable files and an otherwise idle client for meaningful lane deltas.
 */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <err.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#define WORKERS 4
static unsigned char buffer[1024 * 1024];

static double
now(void)
{
	struct timespec t;
	if (clock_gettime(CLOCK_MONOTONIC, &t))
		err(1, "clock_gettime");
	return t.tv_sec + t.tv_nsec / 1e9;
}

static unsigned
operations(unsigned index)
{
	char name[64];
	unsigned value;
	size_t size = sizeof(value);

	snprintf(name, sizeof(name), "vfs.smbxfs.lane%u_io", index);
	if (sysctlbyname(name, &value, &size, NULL, 0))
		err(1, "%s", name);
	return value;
}

static void
reader(int fd, off_t expected, int start)
{
	char token;
	if (read(start, &token, 1) != 1)
		_exit(1);
	ssize_t n;
	while ((n = read(fd, buffer, sizeof(buffer))) > 0)
		expected -= n;
	_exit(n < 0 || expected != 0);
}

int
main(int argc, char **argv)
{
	int fd[WORKERS], gate[2];
	unsigned before[WORKERS];
	struct stat info[WORKERS];
	double bytes = 0;

	if (argc != WORKERS + 1)
		errx(2, "usage: readpool file1 file2 file3 file4");
	if (pipe(gate))
		err(1, "pipe");
	for (int i = 0; i < WORKERS; i++) {
		fd[i] = open(argv[i + 1], O_RDONLY);
		if (fd[i] < 0 || fstat(fd[i], &info[i]))
			err(1, "open/stat file %d", i + 1);
		if (!S_ISREG(info[i].st_mode) || info[i].st_size <= 0)
			errx(1, "need a nonempty regular file");
		bytes += info[i].st_size;
		before[i] = operations(i);
	}
	for (int i = 0; i < WORKERS; i++) {
		pid_t child = fork();
		if (child < 0)
			err(1, "fork");
		if (!child) {
			close(gate[1]);
			reader(fd[i], info[i].st_size, gate[0]);
		}
	}
	double start = now();
	if (write(gate[1], "rrrr", WORKERS) != WORKERS)
		err(1, "start");
	for (int i = 0; i < WORKERS; i++) {
		int status;
		if (wait(&status) < 0 || !WIFEXITED(status) || WEXITSTATUS(status))
			errx(1, "read failed or file size changed");
	}
	double elapsed = now() - start;
	printf("%.2f MiB/s (%.0f bytes in %.3f seconds)\n",
	    bytes / 1048576 / elapsed, bytes, elapsed);
	for (int i = 0; i < WORKERS; i++)
		printf("lane%d_io +%u\n", i, operations(i) - before[i]);
	return 0;
}
