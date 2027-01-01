/* SPDX-License-Identifier: BSD-2-Clause
 * Measure the rendering CPU cost independently of network discovery.
 * Redirect stdout to a file for byte comparison or /dev/null for timing.
 */
#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "table.inc"

int
main(int argc, char **argv)
{
	static const char *names[] = { "data", "Family photos", "données",
		"資料", "e\xcc\x81", "one's videos", "Disque dur 1",
		"data on nas", "x", "shared" };
	char *end;

	if (argc != 2)
		errx(2, "usage: format_bench groups");
	long groups = strtol(argv[1], &end, 10);
	if (*end || groups < 1 || groups > 10000)
		errx(2, "expected 1 to 10000 groups of 1000 shares");
	if (!setlocale(LC_CTYPE, "C.UTF-8"))
		errx(1, "C.UTF-8 locale unavailable");
	clock_t start = clock();
	for (long batch = 0; batch < groups; batch++) {
		table_add("SERVER\tUSER\tSHARE\tTYPE\tCOMMENT");
		for (unsigned row = 0; row < 1000; row++) {
			const char *user = row % 2 ? "alice" : "backup-lab";
			const char *share =
			    names[row % (sizeof(names) / sizeof(*names))];
			table_add("192.0.2.%u\t%s\t%s\tDisk\t%s", row % 127,
			    user, share, row % 3 ? "" : "Files");
		}
		table_print();
	}
	if (fflush(stdout) || ferror(stdout))
		err(1, "stdout");
	fprintf(stderr, "%.3f\n", (clock() - start) * 1000.0 / CLOCKS_PER_SEC);
	return 0;
}
