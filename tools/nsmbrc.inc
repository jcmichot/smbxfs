/* SPDX-License-Identifier: BSD-2-Clause
 * Private credential lookup for mount_smbxfs and smbxutil. The caller has already
 * checked the real UID and disabled core dumps. Never log file contents.
 */
#include <sys/stat.h>
#include <fcntl.h>
#include <pwd.h>
#include <strings.h>

/* Return 1 for a match, 0 to prompt, -1 on a file or syntax error.
 * Split at the last colon so an IPv6 literal can contain colons.
 * Fold case only for lookup, including any domain prefix.
 * Preserve both the supplied identity and the password bytes. */
static int
rc_lookup(char *text, const char *host, const char *user, char *out, size_t cap)
{
	char *line;
	int active = 0, found = 0;

	while ((line = strsep(&text, "\n")) != NULL) {
		line += strspn(line, " \t");
		size_t len = strlen(line);
		if (len && line[len - 1] == '\r')
			line[--len] = '\0';
		if (!len || *line == '#' || *line == ';')
			continue;
		if (*line == '[') {
			active = 0;
			while (len && (line[len - 1] == ' ' || line[len - 1] == '\t'))
				len--;
			if (len < 2 || line[len - 1] != ']') {
				errno = EINVAL;
				return -1;
			}
			line[len - 1] = '\0';
			char *login = strrchr(line + 1, ':');
			if (!login)
				continue;
			*login++ = '\0';
			active = !strcasecmp(line + 1, host) &&
			    !strcasecmp(login, user);
			continue;
		}
		if (!active || strncasecmp(line, "password", 8))
			continue;
		char *value = line + 8;
		value += strspn(value, " \t");
		if (*value != '=')
			continue;
		/* Preserve spaces, equals signs and comment characters verbatim. */
		value++;
		if (found || strlen(value) >= cap) {
			errno = found ? EINVAL : EOVERFLOW;
			return -1;
		}
		strcpy(out, value);
		found = 1;
	}
	return found;
}

/* Read once into bounded storage that can be wiped, without stdio copies.
 * Verify ownership and mode on the open descriptor before reading. */
typedef int (*rc_visit)(char *, void *);

static int
rc_load(rc_visit visit, void *arg, const char *path)
{
	const size_t max = 1024 * 1024;
	struct stat st;
	size_t used = 0;
	int result = -1;
	char *buf = NULL;
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return errno == ENOENT ? 0 : -1;
	if (fstat(fd, &st))
		goto done;
	if (!S_ISREG(st.st_mode) || st.st_uid != getuid() ||
	    ((st.st_mode & 07777) != 0600 && (st.st_mode & 07777) != 0400)) {
		errno = EPERM;
		goto done;
	}
	buf = malloc(max + 1);
	if (!buf)
		goto done;
	while (used <= max) {
		ssize_t n = read(fd, buf + used, max + 1 - used);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			goto done;
		if (!n)
			break;
		used += n;
	}
	if (used > max || memchr(buf, 0, used)) {
		errno = used > max ? EFBIG : EINVAL;
		goto done;
	}
	buf[used] = '\0';
	result = visit(buf, arg);
done:
	{
		int saved = errno;
		if (buf) {
			explicit_bzero(buf, used);
			free(buf);
		}
		close(fd);
		errno = saved;
	}
	return result;
}

struct rc_match {
	const char *host, *user;
	char *out;
	size_t cap;
};

static int
rc_find(char *buf, void *arg)
{
	struct rc_match *m = arg;
	return rc_lookup(buf, m->host, m->user, m->out, m->cap);
}

static int
rc_read(const char *path, const char *host, const char *user, char *out, size_t cap)
{
	struct rc_match m = {host, user, out, cap};
	int ret = rc_load(rc_find, &m, path);
	if (ret < 0)
		explicit_bzero(out, cap);
	return ret;
}

/* Resolve the account home rather than trusting HOME inherited via sudo. */
static int
rc_password(const char *host, const char *user, char *out, size_t cap)
{
	char path[PATH_MAX];
	struct passwd *pw = getpwuid(getuid());
	if (!pw || !pw->pw_dir || pw->pw_dir[0] != '/')
		return 0;
	int n = snprintf(path, sizeof(path), "%s/.nsmbrc", pw->pw_dir);
	if (n < 0 || (size_t)n >= sizeof(path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	return rc_read(path, host, user, out, cap);
}
