/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/types.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <err.h>
#include "../kmod/session.h"
#include "../tools/local.inc"

int
main(void)
{
	struct stat st = { .st_uid = 123, .st_gid = 456 };
	struct xs_local local = { .uid = UINT32_MAX, .gid = UINT32_MAX };

	for (int mode = 0; mode <= 0777; mode++) {
		st.st_mode = 07000 | mode;
		project_access(&local, &st, -1, -1, 0);
		assert(local.uid == 123 && local.gid == 456);
		assert(local.file_mode == mode);
		assert(local.dir_mode == (mode | ((mode & 0444) >> 2)));
	}
	project_access(&local, &st, -1, -1, 1);
	assert(local.file_mode == 0777 && local.dir_mode == 0777);
	st.st_mode = 0700;
	project_access(&local, &st, -1, -1, 1);
	assert(local.file_mode == 0744 && local.dir_mode == 0755);
	local.uid = local_id("root", 0);
	local.gid = local_id("0", 1);
	project_access(&local, &st, parse_mode("0640"), -1, 0);
	assert(!local.uid && !local.gid);
	assert(local.file_mode == 0640 && local.dir_mode == 0750);
	project_access(&local, &st, 0, parse_mode("0000"), 1);
	assert(!local.file_mode && !local.dir_mode);
	puts("PASS local permissions");
	return 0;
}
