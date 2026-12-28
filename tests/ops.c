/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/types.h>
#include <sys/stat.h>
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>

#define REQUIRE(x)                                                             \
	do {                                                                   \
		if (!(x))                                                      \
			err(1, "%s", #x);                                      \
	} while (0)

/*
 * Use an absolute, unused directory path on a disposable mount.
 * The test leaves and re-enters it to remove the directory by name.
 */
int
main(int argc, char **argv)
{
	REQUIRE(argc == 2);
	REQUIRE(mkdir(argv[1], 0700) == 0);
	REQUIRE(chdir(argv[1]) == 0);
	int f = open("café", O_CREAT | O_EXCL | O_RDWR, 0600);
	REQUIRE(f >= 0);
	REQUIRE(write(f, "abcdefghi", 9) == 9);
	REQUIRE(ftruncate(f, 4) == 0);
	/* An oversized read after truncation must return the surviving prefix.
	 */
	char b[16];
	REQUIRE(pread(f, b, sizeof(b), 0) == 4 && !memcmp(b, "abcd", 4));
	REQUIRE(close(f) == 0);
	/* Exercise a negative SET_INFO and then verify the same connection. */
	REQUIRE(chdir("/") == 0);
	REQUIRE(rmdir(argv[1]) == -1 && errno == ENOTEMPTY);
	REQUIRE(chdir(argv[1]) == 0);
	REQUIRE(rename("café", "test-new") == 0);
	/* Count matches rather than assuming any order for directory entries.
	 */
	DIR *d = opendir(".");
	REQUIRE(d != NULL);
	int found = 0;
	struct dirent *entry;
	while ((entry = readdir(d)))
		if (!strcmp(entry->d_name, "test-new"))
			++found;
	REQUIRE(found == 1);
	REQUIRE(!closedir(d));
	f = open("test-new", O_WRONLY | O_TRUNC);
	REQUIRE(f >= 0);
	REQUIRE(!close(f));
	REQUIRE(!unlink("test-new"));
	REQUIRE(!chdir("/"));
	REQUIRE(!rmdir(argv[1]));
	puts("PASS operations");
	return 0;
}
