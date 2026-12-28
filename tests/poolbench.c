/* SPDX-License-Identifier: BSD-2-Clause
 * Barrier synchronised workers on separate files across one or more mounts. */
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <err.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#define SIZE (4 * 1024 * 1024)
static unsigned char src[SIZE], dst[SIZE];

/* Measure elapsed time across all workers in monotonic microseconds. */
static long long
now(void)
{
	struct timespec t;
	if (clock_gettime(CLOCK_MONOTONIC, &t))
		err(1, "clock");
	return t.tv_sec * 1000000LL + t.tv_nsec / 1000;
}

/*
 * A barrier message is one byte. Workers share the completion pipe
 * but have separate release pipes so no worker can consume a second
 * worker's start signal.
 */
static void
signal_one(int fd)
{
	if (write(fd, "X", 1) != 1)
		err(1, "barrier write");
}

static void
wait_one(int fd)
{
	char c;
	if (read(fd, &c, 1) != 1)
		errx(1, "worker failed");
}

/*
 * The three notifications mark file creation, completion of write
 * plus fsync, and completion of read. The parent starts each timed
 * phase only after all workers have reached the previous barrier.
 */
static void
worker(const char *dir, int id, int ready, int go)
{
	char name[256];
	snprintf(name, sizeof(name), "%s/many-%d", dir, id);
	for (unsigned i = 0; i < SIZE; i++)
		src[i] = (i * 23 + (i >> 16) + id) & 255;
	memset(dst, 0, SIZE);
	int f = open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
	if (f < 0)
		err(1, "create");
	signal_one(ready);
	wait_one(go);
	if (write(f, src, SIZE) != SIZE || fsync(f))
		err(1, "write");
	signal_one(ready);
	wait_one(go);
	if (pread(f, dst, SIZE, 0) != SIZE)
		err(1, "read");
	signal_one(ready);
	/*
	 * Verification and cleanup can overlap the last workers' reads.
	 * The parent checks every exit status before publishing a result.
	 */
	if (memcmp(src, dst, SIZE))
		errx(1, "mismatch");
	if (close(f) || unlink(name))
		err(1, "cleanup");
	_exit(0);
}

int
main(int argc, char **argv)
{
	if (argc != 2 && argc != 3 && argc != 5)
		return 2;
	alarm(240);
	/*
	 * Keep the same worker protocol as many.c but fix the load at
	 * four files for a fixed total workload, distributing them evenly.
	 */
	for (int n = 4; n <= 4; n++) {
		int ready[2], go[32][2];
		if (pipe(ready))
			err(1, "pipe");
		for (int i = 0; i < n; i++) {
			if (pipe(go[i]))
				err(1, "pipe");
			pid_t pid = fork();
			if (pid < 0)
				err(1, "fork");
			if (!pid) {
				close(ready[0]);
				close(go[i][1]);
				worker(argv[1 + i % (argc - 1)], i, ready[1], go[i][0]);
			}
			close(go[i][0]);
		}
		close(ready[1]);
		for (int i = 0; i < n; i++)
			wait_one(ready[0]);
		long long duration[2];
		for (int j = 0; j < 2; j++) {
			long long start = now();
			for (int i = 0; i < n; i++)
				signal_one(go[i][1]);
			for (int i = 0; i < n; i++)
				wait_one(ready[0]);
			duration[j] = now() - start;
		}
		close(ready[0]);
		for (int i = 0; i < n; i++) {
			int status;
			close(go[i][1]);
			if (wait(&status) < 0 || status != 0)
				errx(1, "worker exit");
		}
		/*
		 * MANY records workers, bytes per worker and the two phase
		 * times. Aggregate throughput uses n times SIZE divided by the
		 * phase time.
		 */
		printf("MANY %d %d %lld %lld\n", n, SIZE, duration[0],
		    duration[1]);
	}
	return 0;
}
