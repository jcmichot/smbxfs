/* SPDX-License-Identifier: BSD-2-Clause
 * Keep format strings literal and arguments numeric. Never pass a remote path,
 * address, session identifier, key or packet to the kernel log.
 */
#include <sys/syslog.h>
#include <sys/time.h>
#define XD_ERROR 1u
#define XD_MOUNT 2u
#define XD_RPC 4u
#define XD_CREDIT 8u
#define XD_IO 16u
#define XD_CHAIN 32u
#define XD_CACHE 64u
#define XD_ALL 127u

static unsigned debug_mask = 0;
static unsigned debug_dropped, debug_next;
static struct mtx debug_lock;
MTX_SYSINIT(xs_debug, &debug_lock, "smbxfs trace", MTX_DEF);

static int
debug_setting(SYSCTL_HANDLER_ARGS)
{
	int value = atomic_load_acq_int(&debug_mask);
	int e = sysctl_handle_int(oidp, &value, 0, req);
	if (e || !req->newptr)
		return e;
	if ((unsigned)value > XD_ALL)
		return EINVAL;
	atomic_store_rel_int(&debug_mask, value);
	return 0;
}

SYSCTL_PROC(_vfs_smbxfs, OID_AUTO, debug,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0, debug_setting, "IU",
    "1 errors, 2 mounts, 4 RPC, 8 credits, 16 I/O, 32 compound, 64 cache");
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, debug_dropped, CTLFLAG_RD, &debug_dropped, 0,
    "Suppressed trace events");

/* Reserve a separate budget for errors during heavy I/O. Never wait for
 * another tracer while holding the request queue mutex. */
static bool
debug_admit(unsigned flags)
{
	static time_t second;
	static unsigned normal, errors;
	bool ok = false;
	if (mtx_trylock(&debug_lock)) {
		if (second != time_uptime) {
			second = time_uptime;
			normal = errors = 0;
		}
		if (flags & XD_ERROR) {
			if (errors < 32) {
				errors++;
				ok = true;
			}
		} else if (normal < 96) {
			normal++;
			ok = true;
		}
		mtx_unlock(&debug_lock);
	}
	if (!ok)
		atomic_add_int(&debug_dropped, 1);
	return ok;
}

/* Gate argument evaluation, including the clock read, on the mask. */
#define XD(m, flags, fmt, ...)                                                 \
	do {                                                                   \
		unsigned xd_mask = atomic_load_acq_int(&debug_mask);           \
		if (__predict_false(xd_mask != 0)) {                           \
			unsigned xd_flags = (flags);                           \
			if ((xd_mask & xd_flags) && debug_admit(xd_flags))     \
				log(LOG_DEBUG,                                 \
				    "smbxfs_dbg ms=%ju mount=%u d=%u " fmt     \
				    "\n",                                      \
				    (uintmax_t)(sbinuptime() / SBT_1MS),       \
				    (m)->trace_id, (m)->dialect,               \
				    ##__VA_ARGS__);                            \
		}                                                              \
	} while (0)
#define XD_RESULT(flag, error) ((flag) | ((error) ? XD_ERROR : 0))
#define XD_REPLY(m, cmd, id, status)                                           \
	XD(m,                                                                  \
	    XD_RESULT(XD_RPC,                                                  \
		(status) && (status) != 0x103 && (status) != 0xc0000011),      \
	    "rx cmd=%u mid=%ju status=0x%08x", (unsigned)(cmd),                \
	    (uintmax_t)(id), (unsigned)(status))

/*
 * Independent of packet tracing. Only kernel-owned event literals and
 * the canonical dialect name may appear in these informational messages.
 * Keep the original mount number across session replacements.
 */
static unsigned log_mounts = 1;
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, log_mounts, CTLFLAG_RW, &log_mounts, 0,
    "Log mount, session replacement and unmount events when nonzero");

/* Keep each event on one line even for unusual local directory names.
 * Copy once so recovery workers need no reference to the VFS mount. */
static void
save_log_path(struct xmount *m, const char *path)
{
	strlcpy(m->log_path, path, sizeof(m->log_path));
	for (char *p = m->log_path; *p; p++) {
		if ((unsigned char)*p < 32 || *p == 127)
			*p = '?';
	}
}

static void
mount_event(const struct xmount *m, const char *event, int error)
{
	char version[X_NAMES];

	if (!atomic_load_acq_int(&log_mounts))
		return;
	x_format(1u << m->dialect, version);
	if (error)
		log(LOG_NOTICE,
		    "smbxfs: %s failed dialect=SMB%s mount=%u errno=%d path=%s\n",
		    event, version, m->trace_id, error, m->log_path);
	else
		log(LOG_INFO, "smbxfs: %s dialect=SMB%s mount=%u path=%s\n",
		    event,
		    version, m->trace_id, m->log_path);
}

/* Log a terminal connection failure once, after any permitted fallback.
 * Do not include the UNC, identity, security tokens or session ID. */
static void
connection_failure(const struct xmount *m, int error)
{
	const struct xs_diagnostic *d = &m->diag;
	char status[11];

	if (!atomic_load_acq_int(&log_mounts) || !debug_admit(XD_ERROR))
		return;
	xs_status_text(d, status);
	log(LOG_NOTICE,
	    "smbxfs: mount=%u stage=%s NTSTATUS=%s%s errno=%d\n",
	    m->trace_id, d->stage, status,
	    d->unverified ? " unverified" : "", error);
}
