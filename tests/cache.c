/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/types.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stdio.h>
#include <err.h>
#include <fcntl.h>
#include <string.h>

/*
 * The guest runs these phases on different mounts of the same share.
 * Two adjacent writes should coalesce before fsync. A later read-only
 * mapping checks the entire file, including the last partial page.
 */
int
main(int argc, char **argv)
{
	if (argc != 3)
		return 2;
	static char data[8192 + 19];
	for (unsigned i = 0; i < sizeof(data); i++)
		data[i] = (i + 3) * 17;
	if (!strcmp(argv[1], "write")) {
		int f = open(argv[2], O_RDWR | O_CREAT | O_EXCL, 0600);
		if (f < 0 || write(f, data, 1024) != 1024 ||
		    write(f, data + 1024, sizeof(data) - 1024) !=
			sizeof(data) - 1024 ||
		    fsync(f) || close(f))
			err(1, "delayed write");
		puts("PASS deferred");
	} else {
		int f = open(argv[2], O_RDONLY);
		if (f < 0)
			err(1, "open");
		/* The following comparison faults in all mapped pages. */
		void *ptr =
		    mmap(NULL, sizeof(data), PROT_READ, MAP_PRIVATE, f, 0);
		if (ptr == MAP_FAILED)
			err(1, "mmap");
		if (memcmp(data, ptr, sizeof(data)))
			errx(1, "map data mismatch");
		if (munmap(ptr, sizeof(data)) || close(f))
			err(1, "unmap");
		puts("PASS mmap");
	}
	return 0;
}
