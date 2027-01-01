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

#include "local.inc"

/* Translate a single mount(8) option into the short-option parser.
 * Reject unrecognised options instead of silently weakening a mount. */
static int
mount_option(char *token, char **value)
{
	static const struct {
		const char *name;
		int option;
	} names[] = { { "public", 'a' }, { "uid", 'u' }, { "gid", 'g' },
		{ "file_mode", 'f' }, { "dir_mode", 'd' },
		{ "charset", 'C' }, { "vers", 'v' }, { "port", 'p' },
		{ "persistent", 'P' }, { "durable", 'D' }, { "recover", 'R' },
		{ "norecover", 'N' }, { "foreground", 'F' }, { "stdin", 'i' },
		{ "lease", 'L' }, { "keep", 'H' }, { "mmap", 'M' },
		{ "delay", 'W' }, { "ro", 'r' }, { "rw", 'w' }, { "nosuid", 0 },
		{ "connections", 'c' }, { "sign", 's' }, { "seal", 'e' },
		{ "readahead_kib", 'k' }, { "readahead_depth", '4' },
		{ "MaxReadSize", '1' }, { "MaxWriteSize", '2' },
		{ "MaxTransactSize", '3' }, { "noexec", 0 } };

	char *name = strsep(&token, "=");
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		if (strcmp(name, names[i].name))
			continue;
		int option = names[i].option;
		if (option && strchr("ugCvpckdf1234", option)) {
			if (!token || !*token)
				errx(1, "missing value for %s", name);
		} else if (token)
			errx(1, "unexpected value for %s", name);
		*value = token;
		return option;
	}
	errx(1, "unknown mount option");
}

/* Help must also work without root privileges or a loaded kernel module. */
static void
usage(FILE *out)
{
	fputs(
	    "Usage: mount_smbxfs [options] server share user mountpoint\n"
	    "       mount_smbxfs [options] //user@server/share mountpoint\n"
	    "       mount_smbxfs -h | --help\n"
	    "       mount_smbxfs -V | --version   Show helper version and exit.\n"
	    "\n"
	    "Examples (run as root with smbxfs.ko loaded):\n"
	    "  mount_smbxfs -r -o connections=4,vers=3.1.1,sign 192.168.1.254 'Disque dur 1' freebox /freebox\n"
	    "  mount_smbxfs -r -o seal nas.example.org backups 'WORKGROUP\\alice' /smb\n"
	    "  mount_smbxfs -r -o seal //alice@nas.example.org/backups /smb\n"
	    "\n"
	    "Use an existing local directory. Quote names containing spaces.\n"
	    "The share comes BEFORE the user in the first form.\n"
	    "Password: root's ~/.nsmbrc or a terminal prompt. Never put it in the URL.\n"
	    "Host and login matching ignores case. Passwords are case-sensitive.\n"
	    "For example, [192.168.1.254:FREEBOX] matches the login freebox.\n"
	    "Include the domain prefix if used. Keep one password per host and login.\n"
	    "\n"
	    "Access and connection:\n"
	    "  -r / -w       Read-only / read-write (default). Inherit mount point permissions.\n"
	    "  -u user       Local owner (name or UID, uid=).\n"
	    "  -g group      Local group (name or GID, gid=).\n"
	    "  -a            Add public read and traversal to inherited modes.\n"
	    "  -f mode       Octal file mode (file_mode=).\n"
	    "  -d mode       Octal directory mode (dir_mode=).\n"
	    "  -i            Read password from stdin, bypassing ~/.nsmbrc.\n"
	    "  -C charset    UTF-8 (default) or ISO-8859-1 for local filenames.\n"
	    "  -p port       TCP port (default 445).\n"
	    "  -v version    auto (default), 1.0, 2.0.2, 2.1, 3.0, 3.0.2 or 3.1.1.\n"
	    "\n"
	    "Comma-separated -o options:\n"
	    "  vers=VERSION       Same as -v. A numeric version disables fallback.\n"
	    "  sign               Signed plaintext (SMB2/3). Choose sign OR seal.\n"
	    "  seal               Require encryption (SMB3 default).\n"
	    "  connections=N      1 (default), 2 or 4. Pools exclude -L, -H, -M and -W.\n"
	    "  MaxReadSize=N      SMB2/3 read ceiling in bytes.\n"
	    "  MaxWriteSize=N     SMB2/3 write ceiling in bytes.\n"
	    "  MaxTransactSize=N  SMB2/3 transaction ceiling in bytes.\n"
	    "  readahead_kib=N    64 to 1024 KiB in steps of 64.\n"
	    "  readahead_depth=N  1 to 8 requests per connection.\n"
	    "\n"
	    "Recovery and caching:\n"
	    "  -R / -N       Enable recovery (default) / disable recovery. -F aliases -R.\n"
	    "  -D / -P       Request a durable lock handle / prefer SMB3 persistent locks.\n"
	    "  -L / -H       Request a read lease / reuse a leased handle (use -N -H).\n"
	    "  -M / -W       Read-only mmap / delayed writes. Mutually exclusive.\n"
	    "\n"
	    "See mount_smbxfs(8) and smbxfs(4). For failed mounts, check kernel logs:\n"
	    "  dmesg -a | grep 'smbxfs:.*stage=' | tail -20\n",
	    out);
}

static unsigned
allowed_dialects(const char *version)
{
	char allowed[X_NAMES];
	size_t size = sizeof(allowed);
	unsigned allowed_mask, requested_bit;
	/*
	 * Reject a disallowed or multi-dialect override before prompting.
	 * The kernel checks the policy again at mount time. Its active-mount
	 * index uses the same bit order as the shared parser.
	 */
	static const char policy[] = "vfs.smbxfs.allowed_dialects";
	if (sysctlbyname(policy, allowed, &size, NULL, 0) == -1) {
		/* ENOENT here concerns the kernel interface, not the
		 * mountpoint. */
		if (errno == ENOENT)
			errx(1,
			    "kernel module smbxfs.ko not loaded or incompatible "
			    "(missing sysctl %s)\n"
			    "Check with 'kldstat -n smbxfs.ko'. "
			    "If absent, load the matching module with 'kldload smbxfs'.",
			    policy);
		err(1, "sysctl %s", policy);
	}
	if (x_parse(allowed, &allowed_mask))
		errx(1, "invalid kernel policy");
	unsigned offer = allowed_mask;

	if (strcmp(version, "auto") != 0) {
		if (x_parse(version, &requested_bit) ||
		    (requested_bit & (requested_bit - 1)) ||
		    !(requested_bit & allowed_mask))
			errx(1, "unsupported or forbidden dialect");
		offer = requested_bit;
	}
	return offer;
}

static void
prepare_credentials(
    struct xs_bootstrap *config, const char *host, int password_stdin)
{
	char password[1024];
	int found = password_stdin ?
	    0 :
	    rc_password(host, config->identity, password, sizeof(password));
	if (found < 0)
		err(1,
		    "~/.nsmbrc (expected private regular file, mode 0600 or 0400)");
	if (!found &&
	    !readpassphrase(password_stdin ? "" : "SMB password: ", password,
		sizeof(password), password_stdin ? RPP_STDIN : RPP_REQUIRE_TTY))
		err(1, "password");
	int error = xs_prepare_key(config, password);
	explicit_bzero(password, sizeof(password));
	if (error)
		errx(1, "invalid credentials or key derivation failed");
}

int
main(int argc, char **argv)
{
	/* Report the executable version even when the kernel module is absent.
	 */
	if (argc == 2 &&
	    (!strcmp(argv[1], "-V") || !strcmp(argv[1], "--version"))) {
		puts("mount_smbxfs " SMBXFS_VERSION);
		return 0;
	}
	if (argc == 1) {
		usage(stderr);
		return 1;
	}
	if (argc == 2 &&
	    (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help"))) {
		usage(stdout);
		return 0;
	}

	struct xs_limits limits = { 0 };
	struct xs_local local = { .uid = UINT32_MAX, .gid = UINT32_MAX };
	struct stat st;
	int file_mode = -1, dir_mode = -1, public_access = 0;
	struct xs_bootstrap config = { 0 }, *bootstrap = &config;
	char path[PATH_MAX];
	int password_stdin = 0, leases = 0, option, mode = XS_RECOVER;
	int recovery_disabled = 0;
	config.connections = 1;
	struct rlimit zero = { 0, 0 };
	if (setrlimit(RLIMIT_CORE, &zero))
		err(1, "disable core dumps");
	const char *port = "445", *version = "auto";
	int readonly = 0;
	char *option_list = NULL, *value;
	for (;;) {
		if (!option_list) {
			option =
			    getopt(argc, argv, "o:aiHLMWRDPNFrwu:g:f:d:C:v:p:");
			if (option == -1)
				break;
			if (option == 'o')
				option_list = optarg;
			value = optarg;
		}
		if (option_list)
			option =
			    mount_option(strsep(&option_list, ","), &value);
		switch (option) {
		case 0:
			break;
		case '1':
		case '2':
		case '3': {
			uint32_t *field = option == '1' ? &limits.read :
			    option == '2'		? &limits.write :
							  &limits.transact;
			const char *error;
			long long n = strtonum(value, 4096, UINT32_MAX, &error);
			if (*field || error ||
			    value[strspn(value, "0123456789")])
				errx(1,
				    "expected one size per option, 4096..4294967295 bytes");
			*field = (uint32_t)n;
			break;
		}
		case 'k':
		case '4': {
			const char *error;
			long long n = strtonum(
			    value, 1, option == 'k' ? 1024 : 8, &error);

			if (error || value[strspn(value, "0123456789")] ||
			    (option == 'k' && n % 64))
				errx(1, "%s",
				    option == 'k' ?
					"readahead_kib must be 64..1024 in steps of 64" :
					"readahead_depth must be 1..8");
			if (option == 'k')
				config.read_kib = n;
			else
				config.read_depth = n;
			break;
		}
		case 'c':
			if (strcmp(value, "1") && strcmp(value, "2") &&
			    strcmp(value, "4"))
				errx(1, "connections must be 1, 2 or 4");
			config.connections = value[0] - '0';
			break;
		case 's':
		case 'e':
			if (config.protection)
				errx(1, "choose sign or seal once");
			config.protection = option == 's' ? XS_SIGN : XS_SEAL;
			break;
		case 'r':
		case 'w':
			readonly = option == 'r';
			break;
		case 'a':
			public_access = 1;
			break;
		case 'u':
			local.uid = local_id(value, 0);
			break;
		case 'g':
			local.gid = local_id(value, 1);
			break;
		case 'f':
			file_mode = parse_mode(value);
			break;
		case 'd':
			dir_mode = parse_mode(value);
			break;
		case 'C':
			if (!strcasecmp(value, "ISO-8859-1"))
				local.latin1 = 1;
			else if (!strcasecmp(value, "UTF-8"))
				local.latin1 = 0;
			else
				errx(1, "expected UTF-8 or ISO-8859-1");
			break;
		case 'P':
			local.prefer_persistent = 1;
			mode |= XS_RECOVER | XS_DURABLE;
			break;
		case 'i':
			password_stdin = 1;
			break;
		case 'H':
			mode |= XS_KEEP;
			break;
		case 'D':
			mode |= XS_DURABLE;
			break;
		case 'M':
			mode |= XS_MAP;
			break;
		case 'W':
			mode |= XS_DELAY;
			break;
		case 'F':
			/* Compatibility alias. No foreground process is needed.
			 */
			recovery_disabled = 0;
			break;
		case 'N':
			recovery_disabled = 1;
			break;
		case 'R':
			recovery_disabled = 0;
			break;
		case 'L':
			leases = 1;
			break;
		case 'v':
			version = value;
			break;
		case 'p':
			port = value;
			break;
		default:
			return 1;
		}
	}
	if (recovery_disabled) {
		if (local.prefer_persistent)
			errx(1, "persistent requires recovery");
		mode &= ~XS_RECOVER;
	}
	argv += optind;
	char *parts[4];
	if (argc - optind == 2 && !strncmp(argv[0], "//", 2)) {
		char *unc = argv[0] + 2;
		parts[2] = strsep(&unc, "@");
		parts[0] = strsep(&unc, "/");
		parts[1] = unc;
		parts[3] = argv[1];
		if (!unc || !*unc || !*parts[0] || !*parts[2] ||
		    strpbrk(parts[2], "/:") || strchr(unc, '/'))
			errx(1, "expected //user@host/share");
		argv = parts;
	} else if (argc - optind != 4) {
		usage(stderr);
		return 1;
	}
	if (getuid() != 0)
		errx(1,
		    "mounting requires root privileges (see mount_smbxfs -h)");
	if (!realpath(argv[3], path))
		err(1, "realpath");
	if (stat(path, &st) < 0)
		err(1, "stat %s", path);
	if (!S_ISDIR(st.st_mode))
		errx(1, "%s is not a directory", path);
	project_access(&local, &st, file_mode, dir_mode, public_access);
	unsigned offer = allowed_dialects(version);
	int has_limits = limits.read || limits.write || limits.transact;
	if (has_limits)
		offer &= 0x3e;
	if (local.prefer_persistent) {
		offer &= 0x38;
		if (!offer || (mode & XS_DELAY))
			errx(1, "-P requires SMB3 and byte-range locking");
	}
	if ((mode & XS_MAP) && (mode & XS_DELAY))
		errx(1, "-M is read only");
	if (!*argv[0] || !*argv[1] || strpbrk(argv[0], "/\\") ||
	    strpbrk(argv[1], "/\\") ||
	    snprintf(config.unc, sizeof(config.unc), "\\\\%s\\%s", argv[0],
		argv[1]) >= (int)sizeof(config.unc) ||
	    strlcpy(config.identity, argv[2], sizeof(config.identity)) >=
		sizeof(config.identity))
		errx(1, "invalid server, share or identity");
	struct addrinfo hints = { .ai_socktype = SOCK_STREAM,
		.ai_protocol = IPPROTO_TCP };
	struct addrinfo *addresses;
	int error = getaddrinfo(argv[0], port, &hints, &addresses);
	if (error)
		errx(1, "%s", gai_strerror(error));
	prepare_credentials(&config, argv[0], password_stdin);
	if (config.connections > 1 &&
	    (leases || (mode & ~(XS_RECOVER | XS_DURABLE))))
		errx(1, "pool conflicts with lease, keep, mmap or delay");
	if (config.connections > 1 || config.protection)
		offer &= config.protection == XS_SEAL ? 0x38 : 0x3e;
	if (!offer)
		errx(1, "no compatible dialect for pool or protection");
	config.local = local;
	config.mode = mode;
	config.offer = offer;
	config.leases = leases || ((mode & XS_KEEP) && !(mode & XS_RECOVER));
	int flags = MNT_NOSUID | MNT_NOEXEC |
	    (readonly || (mode & XS_MAP) ? MNT_RDONLY : 0);
	/* Pass a pointer only. The public mount option list must never store
	 * the key itself. The kernel owns every socket from the first SYN. */
	struct iovec options[] = { { "fstype", 7 }, { "smbxfs", 7 },
		{ "fspath", 7 }, { path, strlen(path) + 1 },
		{ has_limits ? "bootstrap120c" : "bootstrap120",
		    has_limits ? sizeof("bootstrap120c") : sizeof("bootstrap120") },
		{ &bootstrap, sizeof(bootstrap) },
		{ "limits118", sizeof("limits118") },
		{ &limits, sizeof(limits) } };
	error = EAFNOSUPPORT;
	for (struct addrinfo *address = addresses; address;
	    address = address->ai_next) {
		if (address->ai_addrlen > sizeof(config.peer) ||
		    (address->ai_family != AF_INET &&
			address->ai_family != AF_INET6))
			continue;
		memset(config.peer, 0, sizeof(config.peer));
		memcpy(config.peer, address->ai_addr, address->ai_addrlen);
		if (!nmount(options, has_limits ? 8 : 6, flags)) {
			error = 0;
			break;
		}
		error = errno;
		if (error != ECONNREFUSED && error != EHOSTUNREACH &&
		    error != ENETUNREACH && error != ETIMEDOUT)
			break;
	}
	explicit_bzero(&config, sizeof(config));
	freeaddrinfo(addresses);
	if (error) {
		errno = error;
		err(1, "nmount");
	}
	return 0;
}
