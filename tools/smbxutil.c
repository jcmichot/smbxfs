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

/* Keep the sysctl operation numbers in sync with kmod/discovery.inc. */
enum discovery_action {
	QUERY_INFO = 0,
	LIST_SHARES = 1,
	CHECK_DISK = 2,
	LIST_RAP = 3
};

static int debug;

static struct xs_query query;
static struct xs_result result;
static const char *server, *port = "445", *user;
static int print_mounts, include_hidden, names_only, check_access, no_prompt,
    info, failed, force_rap;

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
printable_text(const char *text)
{
	if (!text || !*text)
		return 0;
	for (; *text; text++)
		if ((unsigned char)*text < 32 || *text == 127)
			return 0;
	return 1;
}

/* Quote each shell argument before measuring its printed width. */
static char *
shell_quote(const char *text)
{
	char *quoted = malloc(4 * strlen(text) + 3);
	if (!quoted)
		err(1, "malloc");
	char *output = quoted;
	*output++ = '\'';
	for (; *text; text++) {
		if (*text == '\'') {
			memcpy(output, "'\\''", 4);
			output += 4;
		} else
			*output++ = *text;
	}
	*output++ = '\'';
	*output = 0;
	return quoted;
}

static int
exchange(struct xs_query *request, struct xs_result *reply, size_t *reply_bytes)
{
	memset(reply, 0, offsetof(struct xs_result, data));
	if (sysctlbyname(
		XS_DISCOVERY, reply, reply_bytes, request, sizeof(*request))) {
		int error = errno;
		if (error == ENOENT)
			warnx("load the matching smbxfs.ko (%s)", XS_DISCOVERY);
		return error;
	}
	if (*reply_bytes < offsetof(struct xs_result, data) ||
	    reply->dialect > 5)
		return EPROTO;
	if (debug) {
		fprintf(stderr, "server=%s user=%s stage=%s errno=%u", server,
		    request->config.identity, reply->stage, reply->error);
		if (reply->present)
			fprintf(stderr, " NTSTATUS=0x%08x%s", reply->status,
			    reply->unverified ? " unverified" : "");
		fputc('\n', stderr);
	}
	return reply->error;
}

static int
probe_disk(const char *name, struct xs_result *probe)
{
	/* Preserve the current NDR page while probing a separate tree. */
	struct xs_query request = query;
	request.enumerate = CHECK_DISK;
	request.config.offer = 1u << result.dialect;
	if (result.dialect)
		request.config.protection = result.seal ? XS_SEAL : XS_SIGN;
	size_t reply_bytes = sizeof(*probe);
	int unc_length = snprintf(request.config.unc,
	    sizeof(request.config.unc), "\\\\%s\\%s", server, name);
	int error =
	    unc_length < 0 || (size_t)unc_length >= sizeof(request.config.unc) ?
	    ENAMETOOLONG :
	    exchange(&request, probe, &reply_bytes);
	explicit_bzero(&request, sizeof(request));
	return error;
}

static void
print_mount_example(const char *name, const struct xs_result *probe)
{
	char dialect[X_NAMES], sizes[128] = "";
	x_format(1u << probe->dialect, dialect);
	/* Use this disk's probe, never the previous server or IPC$. */
	if (probe->dialect)
		snprintf(sizes, sizeof(sizes),
		    ",MaxReadSize=%u,MaxWriteSize=%u,MaxTransactSize=%u",
		    probe->max_read, probe->max_write, probe->max_transact);
	char *host = shell_quote(server), *share = shell_quote(name);
	char *login = shell_quote(query.config.identity);
	char port_arg[16] = "";
	if (atoi(port) != 445)
		snprintf(port_arg, sizeof(port_arg), " -p %s", port);
	table_add("mount_smbxfs%s -o vers=%s%s%s --\t%s\t%s\t%s\t/smb/%s",
	    port_arg, dialect,
	    !probe->dialect ? "" :
		probe->seal ? ",seal" :
			      ",sign",
	    sizes, host, share, login, share);
	free(host);
	free(share);
	free(login);
}

static void
show_share(const struct share *entry)
{
	const char *name = entry->name;
	unsigned type = entry->type & 0xffff;
	if (!printable_text(name) ||
	    (!include_hidden &&
		(name[strlen(name) - 1] == '$' || (entry->type & 0x80000000))))
		return;
	static struct xs_result probe;
	if (print_mounts || check_access) {
		if (type || strpbrk(name, "/\\") || !strcmp(name, ".") ||
		    !strcmp(name, ".."))
			return;
		int error = probe_disk(name, &probe);
		if (error) {
			if (error != EACCES && error != EPERM) {
				warnc(error, "%s/%s user=%s", server, name,
				    query.config.identity);
				failed = 1;
			}
			return;
		}
	}
	if (print_mounts) {
		print_mount_example(name, &probe);
	} else if (names_only)
		puts(name);
	else
		table_add("%s\t%s\t%s\t%s\t%s", server, query.config.identity,
		    name,
		    type == 0	  ? "Disk" :
			type == 1 ? "Printer" :
			type == 3 ? "IPC" :
				    "Other",
		    printable_text(entry->comment) ? entry->comment : "");
}

static void
print_server_info(void)
{
	char dialect[X_NAMES];
	x_format(1u << result.dialect, dialect);
	char sizes[128];
	if (result.dialect)
		snprintf(sizes, sizeof(sizes),
		    "MaxReadSize=%u\tMaxWriteSize=%u\tMaxTransactSize=%u",
		    result.max_read, result.max_write, result.max_transact);
	else
		strcpy(sizes,
		    "MaxReadSize=n/a\tMaxWriteSize=n/a\tMaxTransactSize=n/a");
	table_add("%s\t%s\tSMB%s\t%s\tlimit=%u\tmulti_credit=%u"
		  "\tleases=%u\tpersistent=%u\t%s",
	    server, query.config.identity, dialect,
	    result.seal ? "sealed" : "signed", result.limit, !!result.multi,
	    !!result.leases, !!result.persistent, sizes);
}

static int
run_query(const char *host, const char *login)
{
	struct xs_bootstrap *config = &query.config;
	struct addrinfo hints = { .ai_socktype = SOCK_STREAM,
		.ai_protocol = IPPROTO_TCP };
	struct addrinfo *addresses;
	char password[1024] = { 0 };
	server = host;
	if (!printable_text(host) || !printable_text(login) ||
	    strpbrk(host, "/\\") || *host == '-' || !strcmp(host, ".") ||
	    !strcmp(host, "..") ||
	    snprintf(config->unc, sizeof(config->unc), "\\\\%s\\IPC$", host) >=
		(int)sizeof(config->unc) ||
	    strlcpy(config->identity, login, sizeof(config->identity)) >= 254)
		return EINVAL;
	int error = getaddrinfo(host, port, &hints, &addresses);
	if (error)
		return EHOSTUNREACH;
	int found = rc_password(host, login, password, sizeof(password));
	if (found < 0)
		error = errno;
	else if (!found &&
	    (no_prompt ||
		!readpassphrase("SMB password: ", password, sizeof(password),
		    RPP_REQUIRE_TTY)))
		error = ENOENT;
	else
		error = xs_prepare_key(config, password);
	explicit_bzero(password, sizeof(password));
	if (error)
		goto done;
	query.resume = 0;
	query.enumerate = force_rap ? LIST_RAP :
	    info		    ? QUERY_INFO :
				      LIST_SHARES;
	struct addrinfo *address = addresses;
	unsigned attempt = 0;
	/* Only the first page may select another address or identity.
	 * A resume handle belongs to the original server and account. */
	for (unsigned page = 0; page < 128; page++) {
		size_t reply_bytes;
		do {
			if (address->ai_addrlen > sizeof(config->peer)) {
				error = EINVAL;
				goto done;
			}
			memset(config->peer, 0, sizeof(config->peer));
			memcpy(config->peer, address->ai_addr,
			    address->ai_addrlen);
			reply_bytes = sizeof(result);
			error = exchange(&query, &result, &reply_bytes);
			/* Explicit identities and later pages are never
			 * retried. */
			if (!user && !page && error == EAUTH &&
			    login_rejected(&result)) {
				char candidate[sizeof(config->identity)];
				strlcpy(candidate, config->identity,
				    sizeof(candidate));
				if (next_login(candidate, login, &attempt)) {
					strlcpy(config->identity, candidate,
					    sizeof(config->identity));
					continue;
				}
			}
			if (page || !address->ai_next ||
			    (error != ENETUNREACH && error != ECONNREFUSED &&
				error != EHOSTUNREACH && error != ETIMEDOUT))
				break;
			address = address->ai_next;
		} while (1);
		if (error)
			break;
		if (info) {
			print_server_info();
			break;
		}
		if (result.rap) {
			error = decode_rap(result.data,
			    reply_bytes - offsetof(struct xs_result, data),
			    show_share);
			break;
		}
		error = decode_page(result.data,
		    reply_bytes - offsetof(struct xs_result, data),
		    &query.resume, show_share);
		if (error || !query.resume)
			break;
		error = EOVERFLOW;
	}
done:
	explicit_bzero(config->response_key, sizeof(config->response_key));
	freeaddrinfo(addresses);
	return error;
}

/* Index identities only. Read passwords through the mount helper's parser. */
struct account {
	char *host, *login;
};
static struct account accounts[1024];
static size_t account_count;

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
		if (!printable_text(host) || !printable_text(login) ||
		    strpbrk(host, "/\\")) {
			errno = EINVAL;
			return -1;
		}
		if ((server && strcasecmp(host, server)) ||
		    (user && strcasecmp(user, login)))
			continue;
		if (account_count == sizeof(accounts) / sizeof(accounts[0])) {
			errno = E2BIG;
			return -1;
		}
		accounts[account_count].host = strdup(host);
		accounts[account_count].login = strdup(user ? user : login);
		if (!accounts[account_count].host ||
		    !accounts[account_count].login)
			return -1;
		account_count++;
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
			    printable_text(fs[i].f_mntonname))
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
	int all_accounts = 0, option;
	query.config.connections = 1;
	query.config.offer = X_ALL;
	while ((option = getopt(argc, argv, "AdHlmqNRtU:p:v:o:")) != -1) {
		switch (option) {
		case 't':
			tsv = 1;
			break;
		case 'd':
			debug = 1;
			break;
		case 'A':
			all_accounts = no_prompt = 1;
			break;
		case 'R':
			force_rap = 1;
			break;
		case 'H':
			include_hidden = 1;
			break;
		case 'l':
			check_access = 1;
			break;
		case 'm':
			print_mounts = 1;
			break;
		case 'q':
			names_only = 1;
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
	if (force_rap &&
	    (info || query.config.offer != 1 || query.config.protection))
		usage();
	if (argc - optind != !all_accounts || (print_mounts && names_only) ||
	    (tsv && (print_mounts || names_only)) ||
	    (info &&
		(include_hidden || check_access || print_mounts || names_only)))
		usage();
	if (getuid() || geteuid())
		errx(1, "network queries require root");
	struct rlimit limit = { 0, 0 };
	if (setrlimit(RLIMIT_CORE, &limit))
		err(1, "setrlimit");
	if (!all_accounts)
		server = argv[optind];
	if (!all_accounts && user)
		accounts[account_count++] =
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
		if (!account_count || (!all_accounts && account_count != 1))
			errx(1,
			    "no unique ~/.nsmbrc identity; specify -U or check the file");
	}
	if (!info && !names_only && !print_mounts)
		table_add("SERVER\tUSER\tSHARE\tTYPE\tCOMMENT");
	for (size_t i = 0; i < account_count; i++) {
		query.config.identity[0] = 0;
		int e = run_query(accounts[i].host, accounts[i].login);
		if (e) {
			warnc(e, "query %zu (server=%s user=%s)", i + 1,
			    printable_text(server) ? server : "invalid server",
			    printable_text(query.config.identity) ?
				query.config.identity :
				"invalid login");
			failed = 1;
		}
	}
	table_print();
	return failed;
}
