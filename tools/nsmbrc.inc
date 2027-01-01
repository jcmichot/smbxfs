/* SPDX-License-Identifier: BSD-2-Clause
 * Private credential lookup for mount_smbxfs and smbxutil. The caller has
 * already checked the real UID and disabled core dumps. Never log file
 * contents.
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
rc_lookup(char *text, const char *host, const char *user, char *password,
    size_t capacity)
{
	char *line;
	int matching_section = 0, found = 0;

	while ((line = strsep(&text, "\n")) != NULL) {
		line += strspn(line, " \t");
		size_t len = strlen(line);
		if (len && line[len - 1] == '\r')
			line[--len] = '\0';
		if (!len || *line == '#' || *line == ';')
			continue;
		if (*line == '[') {
			matching_section = 0;
			while (len &&
			    (line[len - 1] == ' ' || line[len - 1] == '\t'))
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
			matching_section = !strcasecmp(line + 1, host) &&
			    !strcasecmp(login, user);
			continue;
		}
		if (!matching_section || strncasecmp(line, "password", 8))
			continue;
		char *value = line + 8;
		value += strspn(value, " \t");
		if (*value != '=')
			continue;
		/* Preserve spaces, equals signs and comment characters
		 * verbatim. */
		value++;
		size_t value_bytes = strlen(value);
		if (found || value_bytes >= capacity) {
			errno = found ? EINVAL : EOVERFLOW;
			return -1;
		}
		memcpy(password, value, value_bytes + 1);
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
	const size_t max_bytes = 1024 * 1024;
	struct stat metadata;
	size_t used = 0;
	int result = -1;
	char *contents = NULL;
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return errno == ENOENT ? 0 : -1;
	if (fstat(fd, &metadata))
		goto done;
	if (!S_ISREG(metadata.st_mode) || metadata.st_uid != getuid() ||
	    ((metadata.st_mode & 07777) != 0600 &&
		(metadata.st_mode & 07777) != 0400)) {
		errno = EPERM;
		goto done;
	}
	contents = malloc(max_bytes + 1);
	if (!contents)
		goto done;
	while (used <= max_bytes) {
		ssize_t bytes_read =
		    read(fd, contents + used, max_bytes + 1 - used);
		if (bytes_read < 0 && errno == EINTR)
			continue;
		if (bytes_read < 0)
			goto done;
		if (!bytes_read)
			break;
		used += bytes_read;
	}
	if (used > max_bytes || memchr(contents, 0, used)) {
		errno = used > max_bytes ? EFBIG : EINVAL;
		goto done;
	}
	contents[used] = '\0';
	result = visit(contents, arg);
done: {
	int saved_errno = errno;
	if (contents) {
		explicit_bzero(contents, used);
		free(contents);
	}
	close(fd);
	errno = saved_errno;
}
	return result;
}

struct rc_match {
	const char *host, *user;
	char *password;
	size_t capacity;
};

static int
rc_find(char *contents, void *arg)
{
	struct rc_match *match = arg;
	return rc_lookup(contents, match->host, match->user, match->password,
	    match->capacity);
}

static int
rc_read(const char *path, const char *host, const char *user, char *password,
    size_t capacity)
{
	struct rc_match match = { host, user, password, capacity };
	int result = rc_load(rc_find, &match, path);
	if (result < 0)
		explicit_bzero(password, capacity);
	return result;
}

/* Resolve the account home rather than trusting HOME inherited via sudo. */
static int
rc_password(const char *host, const char *user, char *password, size_t capacity)
{
	char path[PATH_MAX];
	struct passwd *account = getpwuid(getuid());
	if (!account || !account->pw_dir || account->pw_dir[0] != '/')
		return 0;
	int n = snprintf(path, sizeof(path), "%s/.nsmbrc", account->pw_dir);
	if (n < 0 || (size_t)n >= sizeof(path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	return rc_read(path, host, user, password, capacity);
}
