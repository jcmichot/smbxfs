/* SPDX-License-Identifier: BSD-2-Clause */
#include <assert.h>
#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../tools/table.inc"

int
main(void)
{
	if (setlocale(LC_CTYPE, "C.UTF-8") && MB_CUR_MAX > 1) {
		assert(cells("données") == 7);
		assert(cells("資料") == 4);
		assert(cells("e\xcc\x81") == 1);
	}
	table_add("SERVER\tUSER\tSHARE\tTYPE\tCOMMENT");
	table_add("nas\ta\tdata\tDisk\t");
	table_add("192.0.2.123\tlong-login\tFamily photos\tDisk\tPictures");
	assert(widths[0] == 11 && widths[1] == 10 && widths[2] == 13);
	table_print();
	assert(!buffered && !first_row && !widths[1]);
	tsv = 1;
	table_add("a\tb\tc");
	assert(!first_row);
	return 0;
}
