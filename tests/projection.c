/* SPDX-License-Identifier: BSD-2-Clause
 * Disposable share only. Run from the mount root after mounting as root.
 * The caller supplies the case name. Each invocation drops privileges. */
#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void
deny(int result)
{
	if (result != -1 || (errno != EACCES && errno != EROFS))
		errx(1, "expected permission denial");
}

int
main(int argc, char **argv)
{
	if (argc != 2)
		return 2;
	int owner = !strcmp(argv[1], "owner");
	int group = !strcmp(argv[1], "group");
	int latin = !strcmp(argv[1], "latin");
	struct stat st;
	if (stat(".", &st) || st.st_uid != 1001 || st.st_gid != 1002)
		errx(1, "wrong local ownership");
	if (setgroups(0, NULL) || setgid(group ? 1002 : 2002) ||
	    setuid(owner ? 1001 : 2001))
		err(1, "drop privileges");

	const char *name = latin ? "caf\351" : "caf\303\251";
	if (owner) {
		int fd = open("initial", O_CREAT | O_EXCL | O_WRONLY, 0600);
		if (fd < 0 || write(fd, "K", 1) != 1 || close(fd) ||
		    rename("initial", name))
			err(1, "owner create/write/rename");
	}
	int fd = open(name, O_RDONLY);
	if (!strcmp(argv[1], "private")) {
		deny(fd);
		puts("PASS private");
		return 0;
	}
	char c;
	if (fd < 0 || read(fd, &c, 1) != 1 || c != 'K' || fstat(fd, &st) ||
	    st.st_uid != 1001 || st.st_gid != 1002 || close(fd))
		err(1, "read marker");
	DIR *dir = opendir(".");
	if (!dir)
		err(1, "opendir");
	struct dirent *entry;
	while ((entry = readdir(dir)) != NULL && strcmp(name, entry->d_name))
		continue;
	if (!entry)
		errx(1, "missing local name");
	closedir(dir);
	if (!owner) {
		deny(open(name, O_WRONLY));
		deny(open("blocked", O_CREAT | O_WRONLY, 0600));
		deny(truncate(name, 0));
		deny(rename(name, "blocked-rename"));
		deny(unlink(name));
	}
	printf("PASS %s\n", argv[1]);
	return 0;
}
