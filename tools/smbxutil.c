/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/types.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <err.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <signal.h>
#include <sys/resource.h>
#include <errno.h>
#include <unistd.h>
#include <readpassphrase.h>
#include "auth.h"
#include "nsmbrc.inc"
#include "../kmod/x.h"
#include "../kmod/discovery.h"
#include "shares.inc"
#include "rap.inc"
#include "table.inc"
#include "login_case.h"

static int debug;

static struct xs_query query;
static struct xs_result result;
static const char *server, *port = "445", *user;
static int mounts, hidden, quiet, accessible, no_prompt, info, failed, rap;

static void
usage(void)
{
	fprintf(stderr,
	    "usage: smbxutil view [-dHlmqNRt] [-U user] [-p port] "
	    "[-v dialect] [-o sign|seal] (server | -A)\n"
	    "       smbxutil info [-dNt] [-U user] [-p port] "
	    "[-v dialect] [-o sign|seal] (server | -A)\n"
	    "       smbxutil status [-t] | -V\n");
	exit(2);
}

/* Never emit control characters or allow a remote name to become an option. */
static int
safe(const char *s)
{
	if (!s || !*s)
		return 0;
	for (; *s; s++)
		if ((unsigned char)*s < 32 || *s == 127)
			return 0;
	return 1;
}

/* Quote each shell argument before measuring its printed width. */
static char *
quote(const char *s)
{
	char *out = malloc(4 * strlen(s) + 3);
	if (!out)
		err(1, "malloc");
	char *p = out;
	*p++ = '\'';
	for (; *s; s++) {
		if (*s == '\'') {
			memcpy(p, "'\\''", 4);
			p += 4;
		} else
			*p++ = *s;
	}
	*p++ = '\'';
	*p = 0;
	return out;
}

static int
exchange(struct xs_query *q, struct xs_result *r, size_t *len)
{
	memset(r, 0, offsetof(struct xs_result, data));
	if (sysctlbyname(XS_DISCOVERY, r, len, q, sizeof(*q))) {
		int error = errno;
		if (error == ENOENT)
			warnx("load the matching smbxfs.ko (%s)", XS_DISCOVERY);
		return error;
	}
	if (*len < offsetof(struct xs_result, data) || r->dialect > 5)
		return EPROTO;
	if (debug) {
		fprintf(stderr, "server=%s user=%s stage=%s errno=%u", server,
		    q->config.identity, r->stage, r->error);
		if (r->present)
			fprintf(stderr, " NTSTATUS=0x%08x%s", r->status,
			    r->unverified ? " unverified" : "");
		fputc('\n', stderr);
	}
	return r->error;
}

static void
show_share(const struct share *s)
{
	const char *name = s->name;
	unsigned type = s->type & 0xffff;
	if (!safe(name) ||
	    (!hidden &&
		(name[strlen(name) - 1] == '$' || (s->type & 0x80000000))))
		return;
	static struct xs_result probe;
	if (mounts || accessible) {
		if (type || strpbrk(name, "/\\") || !strcmp(name, ".") ||
		    !strcmp(name, ".."))
			return;
		/* Preserve the current NDR page while probing a separate tree.
		 */
		struct xs_query q = query;
		q.enumerate = 2;
		q.config.offer = 1u << result.dialect;
		if (result.dialect)
			q.config.protection = result.seal ? XS_SEAL : XS_SIGN;
		size_t len = sizeof(probe);
		int n = snprintf(q.config.unc, sizeof(q.config.unc),
		    "\\\\%s\\%s", server, name);
		int e = n < 0 || (size_t)n >= sizeof(q.config.unc) ?
		    ENAMETOOLONG :
		    exchange(&q, &probe, &len);
		explicit_bzero(&q, sizeof(q));
		if (e) {
			if (e != EACCES && e != EPERM) {
				warnc(e, "%s/%s user=%s", server, name,
				    query.config.identity);
				failed = 1;
			}
			return;
		}
	}
	if (mounts) {
		char dialect[X_NAMES], sizes[128] = "";
		x_format(1u << probe.dialect, dialect);
		/* Use this disk's probe, never the previous server or IPC$. */
		if (probe.dialect)
			snprintf(sizes, sizeof(sizes),
			    ",MaxReadSize=%u,MaxWriteSize=%u,MaxTransactSize=%u",
			    probe.max_read, probe.max_write, probe.max_transact);
		char *host = quote(server), *share = quote(name);
		char *login = quote(query.config.identity);
		char port_arg[16] = "";
		if (atoi(port) != 445)
			snprintf(port_arg, sizeof(port_arg), " -p %s", port);
		table_add(
		    "mount_smbxfs%s -o vers=%s%s%s --\t%s\t%s\t%s\t/smb/%s",
		    port_arg, dialect,
		    !probe.dialect ? "" :
			probe.seal ? ",seal" :
				      ",sign",
		    sizes, host, share, login, share);
		free(host);
		free(share);
		free(login);
	} else if (quiet)
		puts(name);
	else
		table_add("%s\t%s\t%s\t%s\t%s", server, query.config.identity,
		    name,
		    type == 0	  ? "Disk" :
			type == 1 ? "Printer" :
			type == 3 ? "IPC" :
				    "Other",
		    safe(s->comment) ? s->comment : "");
}

static int
run_query(const char *host, const char *login)
{
	struct xs_bootstrap *b = &query.config;
	struct addrinfo hints = { .ai_socktype = SOCK_STREAM,
		.ai_protocol = IPPROTO_TCP };
	struct addrinfo *all;
	char password[1024] = { 0 };
	server = host;
	if (!safe(host) || !safe(login) || strpbrk(host, "/\\") ||
	    *host == '-' || !strcmp(host, ".") || !strcmp(host, "..") ||
	    snprintf(b->unc, sizeof(b->unc), "\\\\%s\\IPC$", host) >=
		(int)sizeof(b->unc) ||
	    strlcpy(b->identity, login, sizeof(b->identity)) >= 254)
		return EINVAL;
	int e = getaddrinfo(host, port, &hints, &all);
	if (e)
		return EHOSTUNREACH;
	int found = rc_password(host, login, password, sizeof(password));
	if (found < 0)
		e = errno;
	else if (!found &&
	    (no_prompt ||
		!readpassphrase("SMB password: ", password, sizeof(password),
		    RPP_REQUIRE_TTY)))
		e = ENOENT;
	else
		e = xs_prepare_key(b, password);
	explicit_bzero(password, sizeof(password));
	if (e)
		goto done;
	query.resume = 0;
	query.enumerate = rap ? 3 : !info;
	struct addrinfo *a = all;
	unsigned attempt = 0;
	for (unsigned page = 0; page < 128; page++) {
		size_t len;
		do {
			if (a->ai_addrlen > sizeof(b->peer)) {
				e = EINVAL;
				goto done;
			}
			memset(b->peer, 0, sizeof(b->peer));
			memcpy(b->peer, a->ai_addr, a->ai_addrlen);
			len = sizeof(result);
			e = exchange(&query, &result, &len);
			/* Explicit identities and later pages are never
			 * retried. */
			if (!user && !page && e == EAUTH &&
			    login_rejected(&result)) {
				char candidate[sizeof(b->identity)];
				strlcpy(
				    candidate, b->identity, sizeof(candidate));
				if (next_login(candidate, login, &attempt)) {
					strlcpy(b->identity, candidate,
					    sizeof(b->identity));
					continue;
				}
			}
			if (page || !a->ai_next ||
			    (e != ENETUNREACH && e != ECONNREFUSED &&
				e != EHOSTUNREACH && e != ETIMEDOUT))
				break;
			a = a->ai_next;
		} while (1);
		if (e)
			break;
		if (info) {
			char dialect[X_NAMES];
			x_format(1u << result.dialect, dialect);
			char sizes[128];
			if (result.dialect)
				snprintf(sizes, sizeof(sizes),
				    "MaxReadSize=%u\tMaxWriteSize=%u\tMaxTransactSize=%u",
				    result.max_read, result.max_write,
				    result.max_transact);
			else
				strcpy(sizes,
				    "MaxReadSize=n/a\tMaxWriteSize=n/a\tMaxTransactSize=n/a");
			table_add("%s\t%s\tSMB%s\t%s\tlimit=%u\tmulti_credit=%u"
				  "\tleases=%u\tpersistent=%u\t%s",
			    host, b->identity, dialect,
			    result.seal ? "sealed" : "signed", result.limit,
			    !!result.multi, !!result.leases,
			    !!result.persistent, sizes);
			break;
		}
		if (result.rap) {
			e = decode_rap(result.data,
			    len - offsetof(struct xs_result, data), show_share);
			break;
		}
		e = decode_page(result.data,
		    len - offsetof(struct xs_result, data), &query.resume,
		    show_share);
		if (e || !query.resume)
			break;
		e = EOVERFLOW;
	}
done:
	explicit_bzero(b->response_key, sizeof(b->response_key));
	freeaddrinfo(all);
	return e;
}

/* Index identities only. Read passwords through the mount helper's parser. */
struct account {
	char *host, *login;
};
static struct account accounts[1024];
static size_t count;

static int
index_accounts(char *text, void *unused)
{
	(void)unused;
	char *line;
	while ((line = strsep(&text, "\n"))) {
		line += strspn(line, " \t");
		if (*line != '[')
			continue;
		size_t n = strlen(line);
		while (n && strchr(" \r\t", line[n - 1]))
			n--;
		if (n < 2 || line[n - 1] != ']') {
			errno = EINVAL;
			return -1;
		}
		line[n - 1] = 0;
		char *host = line + 1, *login = strrchr(host, ':');
		if (!login)
			continue;
		*login++ = 0;
		if (!safe(host) || !safe(login) || strpbrk(host, "/\\")) {
			errno = EINVAL;
			return -1;
		}
		if ((server && strcasecmp(host, server)) ||
		    (user && strcasecmp(user, login)))
			continue;
		if (count == sizeof(accounts) / sizeof(accounts[0])) {
			errno = E2BIG;
			return -1;
		}
		accounts[count].host = strdup(host);
		accounts[count].login = strdup(user ? user : login);
		if (!accounts[count].host || !accounts[count].login)
			return -1;
		count++;
	}
	return 1;
}

int
main(int argc, char **argv)
{
	if (!setlocale(LC_CTYPE, "") || MB_CUR_MAX == 1)
		(void)setlocale(LC_CTYPE, "C.UTF-8");
	if (argc < 2)
		usage();
	if (argc == 2 && !strcmp(argv[1], "-V")) {
		puts("smbxutil " SMBXFS_VERSION);
		return 0;
	}
	if (!strcmp(argv[1], "status") &&
	    (argc == 2 || (argc == 3 && !strcmp(argv[2], "-t")))) {
		tsv = argc == 3;
		struct statfs *fs;
		int n = getmntinfo(&fs, MNT_NOWAIT);
		if (!n)
			err(1, "getmntinfo");
		table_add("MOUNTPOINT\tMODE\tBLOCKS\tAVAILABLE\tBLOCKSIZE");
		for (int i = 0; i < n; i++)
			if (!strcmp(fs[i].f_fstypename, "smbxfs") &&
			    safe(fs[i].f_mntonname))
				table_add("%s\t%s\t%ju\t%jd\t%ju",
				    fs[i].f_mntonname,
				    fs[i].f_flags & MNT_RDONLY ? "ro" : "rw",
				    (uintmax_t)fs[i].f_blocks,
				    (intmax_t)fs[i].f_bavail,
				    (uintmax_t)fs[i].f_bsize);
		table_print();
		return 0;
	}
	info = !strcmp(argv[1], "info");
	if (!info && strcmp(argv[1], "view"))
		usage();
	argc--;
	argv++;
	int all = 0, ch;
	query.config.connections = 1;
	query.config.offer = X_ALL;
	while ((ch = getopt(argc, argv, "AdHlmqNRtU:p:v:o:")) != -1) {
		switch (ch) {
		case 't':
			tsv = 1;
			break;
		case 'd':
			debug = 1;
			break;
		case 'A':
			all = no_prompt = 1;
			break;
		case 'R':
			rap = 1;
			break;
		case 'H':
			hidden = 1;
			break;
		case 'l':
			accessible = 1;
			break;
		case 'm':
			mounts = 1;
			break;
		case 'q':
			quiet = 1;
			break;
		case 'N':
			no_prompt = 1;
			break;
		case 'U':
			user = optarg;
			break;
		case 'p':
			port = optarg;
			if (!*port ||
			    strspn(port, "0123456789") != strlen(port) ||
			    strlen(port) > 5 || atoi(port) < 1 ||
			    atoi(port) > 65535)
				usage();
			break;
		case 'v':
			if (x_parse(optarg, &query.config.offer) ||
			    (query.config.offer & (query.config.offer - 1)))
				usage();
			break;
		case 'o':
			if (!strcmp(optarg, "sign"))
				query.config.protection = XS_SIGN;
			else if (!strcmp(optarg, "seal"))
				query.config.protection = XS_SEAL;
			else
				usage();
			break;
		default:
			usage();
		}
	}
	if (rap && (info || query.config.offer != 1 || query.config.protection))
		usage();
	if (argc - optind != !all || (mounts && quiet) ||
	    (tsv && (mounts || quiet)) ||
	    (info && (hidden || accessible || mounts || quiet)))
		usage();
	if (getuid() || geteuid())
		errx(1, "network queries require root");
	struct rlimit limit = { 0, 0 };
	if (setrlimit(RLIMIT_CORE, &limit))
		err(1, "setrlimit");
	if (!all)
		server = argv[optind];
	if (!all && user)
		accounts[count++] =
		    (struct account) { argv[optind], (char *)user };
	else {
		struct passwd *pw = getpwuid(getuid());
		char path[PATH_MAX];
		if (!pw || !pw->pw_dir || pw->pw_dir[0] != '/' ||
		    snprintf(path, sizeof(path), "%s/.nsmbrc", pw->pw_dir) >=
			(int)sizeof(path))
			errx(1, "invalid home directory");
		if (rc_load(index_accounts, NULL, path) < 0)
			err(1, "~/.nsmbrc");
		if (!count || (!all && count != 1))
			errx(1,
			    "no unique ~/.nsmbrc identity; specify -U or check the file");
	}
	if (!info && !quiet && !mounts)
		table_add("SERVER\tUSER\tSHARE\tTYPE\tCOMMENT");
	for (size_t i = 0; i < count; i++) {
		query.config.identity[0] = 0;
		int e = run_query(accounts[i].host, accounts[i].login);
		if (e) {
			warnc(e, "query %zu (server=%s user=%s)", i + 1,
			    safe(server) ? server : "invalid server",
			    safe(query.config.identity) ?
				query.config.identity :
				"invalid login");
			failed = 1;
		}
	}
	table_print();
	return failed;
}
