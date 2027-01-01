/* SPDX-License-Identifier: BSD-2-Clause
 * Integration test for readdir pagination, UTF-8 conversion and writev.
 * Use a new directory on a disposable writable share. Never reuse an
 * existing directory, even if a previous run stopped before cleanup.
 */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <dirent.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

enum { FILE_COUNT = 160, NAME_CAPACITY = 128 };

static char names[FILE_COUNT][NAME_CAPACITY];
static unsigned char seen[FILE_COUNT];

static void
verify_directory(void)
{
	DIR *directory = opendir(".");
	if (!directory)
		err(1, "opendir");
	for (;;) {
		errno = 0;
		struct dirent *entry = readdir(directory);
		if (!entry) {
			if (errno)
				err(1, "readdir");
			break;
		}
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
			continue;
		unsigned index;
		if (sscanf(entry->d_name, "%u-", &index) != 1 ||
		    index >= FILE_COUNT ||
		    strcmp(entry->d_name, names[index]) || seen[index]++)
			errx(1, "unexpected or duplicate entry: %s",
			    entry->d_name);
	}
	if (closedir(directory))
		err(1, "closedir");
	for (unsigned i = 0; i < FILE_COUNT; i++)
		if (!seen[i])
			errx(1, "missing entry: %s", names[i]);
}

static void
verify_vectors(int fd)
{
	static unsigned char payload[131109], actual[sizeof(payload)];
	/* Cross two credit boundaries with an empty vector and a short tail. */
	struct iovec vectors[] = { { payload, 17 }, { payload, 0 },
		{ payload + 17, 65536 }, { payload + 65553, 65556 } };
	for (size_t i = 0; i < sizeof(payload); i++)
		payload[i] = (i ^ (i >> 8)) & 255;
	if (writev(fd, vectors, 4) != (ssize_t)sizeof(payload) || fsync(fd))
		err(1, "writev or fsync");
	if (pread(fd, actual, sizeof(actual), 0) != (ssize_t)sizeof(actual) ||
	    memcmp(payload, actual, sizeof(actual)))
		errx(1, "scatter/gather data mismatch");
}

int
main(int argc, char **argv)
{
	if (argc != 2 || argv[1][0] != '/')
		errx(1, "specify a new absolute scratch directory");
	if (mkdir(argv[1], 0700) || chdir(argv[1]))
		err(1, "create scratch directory");
	for (unsigned i = 0; i < FILE_COUNT; i++) {
		snprintf(names[i], NAME_CAPACITY,
		    "%03u-archive-données-資料-🌲-a-long-component-%064u", i,
		    i);
		int fd = open(names[i], O_CREAT | O_EXCL | O_RDWR, 0600);
		if (fd < 0)
			err(1, "create %s", names[i]);
		if (!i)
			verify_vectors(fd);
		if (close(fd))
			err(1, "close");
	}
	verify_directory();
	for (unsigned i = 0; i < FILE_COUNT; i++)
		if (unlink(names[i]))
			err(1, "unlink");
	if (chdir("/") || rmdir(argv[1]))
		err(1, "remove scratch directory");
	puts("PASS directory pagination, UTF-8 names and writev");
	return 0;
}
