/* SPDX-License-Identifier: BSD-2-Clause */
/* Resolve local identities independently of the remote SMB account. */
#include <sys/stat.h>
#include <grp.h>
#include <pwd.h>

static uint32_t
local_id(const char *text, int group)
{
	if (*text && !text[strspn(text, "0123456789")]) {
		char *end;
		unsigned long n = strtoul(text, &end, 10);
		if (!*end && n < UINT32_MAX)
			return (uint32_t)n;
	} else if (group) {
		struct group *gr = getgrnam(text);
		if (gr && gr->gr_gid != UINT32_MAX)
			return gr->gr_gid;
	} else {
		struct passwd *pw = getpwnam(text);
		if (pw && pw->pw_uid != UINT32_MAX)
			return pw->pw_uid;
	}
	errx(1, "invalid local %s: %s", group ? "group" : "user", text);
}

static int
parse_mode(const char *text)
{
	if (!*text || strlen(text) > 4 || text[strspn(text, "01234567")])
		errx(1, "expected octal mode 0000..0777: %s", text);
	long mode = strtol(text, NULL, 8);
	if (mode > 0777)
		errx(1, "special mode bits are unsupported: %s", text);
	return (int)mode;
}

/* Negative modes mean unspecified. Explicit zero is a valid restriction.
 * Like mount_smbfs, add directory search wherever files are readable. */
static void
project_access(struct xs_local *local, const struct stat *st, int file,
    int dir, int public_access)
{
	if (local->uid == UINT32_MAX)
		local->uid = st->st_uid;
	if (local->gid == UINT32_MAX)
		local->gid = st->st_gid;
	if (file < 0)
		file = (st->st_mode & 0777) | (public_access ? 0444 : 0);
	if (dir < 0)
		dir = file | ((file & 0444) >> 2);
	local->file_mode = file;
	local->dir_mode = dir;
}
