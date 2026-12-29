/* SPDX-License-Identifier: BSD-2-Clause
 * One privileged query owns one private connection. No published vnode,
 * recovery worker or retained credential. Only the fixed SRVSVC calls
 * below can be sent. User space decodes the untrusted NDR payload.
 */
#include "discovery.h"

static int
pipe_call(struct xmount *m, struct xhandle *h, const uint8_t *request,
    unsigned size, uint8_t *out, unsigned *used)
{
	uint8_t *b = m->body;
	bool old = !m->dialect;
	unsigned len, start;
	int n = x_io(b, old, h, 1, 0, size);
	if (n < 0)
		return -n;
	/* Named pipes do not support disk write-through. */
	if (old)
		le16enc(b + 15, 8);
	else
		le32enc(b + 44, 0);
	memcpy(b + n, request, size);
	int e = rpc(m, old ? 0x2f : 9, n + size, &len);
	if (e)
		return e;
	if (x_done(b, len, old, 1, size, &start) != (int)size)
		return EIO;

	*used = 0;
	for (unsigned part = 0; part < 128; part++) {
		n = x_io(b, old, h, 0, 0, 8192);
		e = rpc(m, old ? 0x2e : 8, n, &len);
		if (e)
			return e;
		n = x_done(b, len, old, 0, 8192, &start);
		if (n < 16)
			return EPROTO;
		const uint8_t *p = b + start;
		if (p[0] != 5 || p[4] != 16 || le16dec(p + 8) != n ||
		    le16dec(p + 10) || le32dec(p + 12) != request[12] ||
		    !!(p[3] & 1) != (part == 0))
			return EPROTO;
		if (request[2] == 11) {
			/* Bind ACK has a variable, four-byte aligned address.
			 */
			if (p[2] != 12 || n < 26)
				return EPROTO;
			unsigned pos = roundup2(26u + le16dec(p + 24), 4);
			if (pos + 28 > (unsigned)n || p[pos] != 1 ||
			    le16dec(p + pos + 4) ||
			    memcmp(p + pos + 8, request + 52, 20))
				return EPROTONOSUPPORT;
			return 0;
		}
		if (p[2] != 2 || n < 24 || le16dec(p + 20))
			return EPROTO;
		if ((unsigned)n - 24 > XS_PAGE - *used)
			return EOVERFLOW;
		memcpy(out + *used, p + 24, n - 24);
		*used += n - 24;
		if (p[3] & 2)
			return 0;
	}
	return EOVERFLOW;
}

/*
 * SMB_COM_TRANSACTION to LANMAN. The SMB header sets FLAGS2_UNICODE,
 * but the RAP parameter descriptors are always single-byte strings.
 * Request one complete reply within the negotiated receive limit.
 */
static int
rap_enum(struct xmount *m, struct xs_result *r, unsigned *used)
{
	static const char params[] = "\0\0WrLeh\0B13BWz";
	unsigned len;
	uint8_t *b = m->body;
	if (m->dialect || m->session.limit < 512)
		return EPROTONOSUPPORT;
	xs_begin(&m->diag, "RAP");
	unsigned cap = MIN(0xff00u, m->session.limit - 128);
	memset(b, 0, 96);
	b[0] = 14;
	le16enc(b + 1, sizeof(params) + 4);
	le16enc(b + 5, 8);
	le16enc(b + 7, cap);
	le16enc(b + 19, sizeof(params) + 4);
	int n = x_utf16(b + 32, (const unsigned char *)"\\PIPE\\LANMAN");
	if (n < 0)
		return -n;
	unsigned pos = roundup2(32u + n + 2, 4);
	le16enc(b + 21, 32 + pos);
	memcpy(b + pos, params, sizeof(params));
	pos += sizeof(params);
	le16enc(b + pos, 1);
	le16enc(b + pos + 2, cap);
	le16enc(b + 29, pos + 4 - 31);
	int e = rpc(m, 0x25, pos + 4, &len);
	if (e)
		return e;
	if (len > sizeof(r->data))
		return EOVERFLOW;
	memcpy(r->data, b, len);
	r->rap = 1;
	*used = len;
	return 0;
}

static int
share_enum(
    struct xmount *m, uint32_t resume, struct xs_result *r, unsigned *used)
{
	/* DCE/RPC bind to srvsvc v3, transfer syntax NDR32 v2. */
	static const uint8_t bind_pdu[72] = { 5, 0, 11, 3, 16, 0, 0, 0, 72, 0,
		0, 0, 1, 0, 0, 0, 0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0,
		0, 0, 0, 1, 0, 0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 1,
		0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88, 3, 0, 0, 0, 4,
		0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0,
		0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0 };
	/* NetrShareEnum, level 1, empty input container and resume handle. */
	uint8_t call[60] = { 5, 0, 0, 3, 16, 0, 0, 0, 60, 0, 0, 0, 2, 0, 0, 0,
		36, 0, 0, 0, 0, 0, 15, 0 };
	le32enc(call + 28, 1);
	le32enc(call + 32, 1);
	le32enc(call + 36, 0x20000);
	le32enc(call + 48, 65536);
	le32enc(call + 52, 0x20004);
	le32enc(call + 56, resume);
	uint8_t *out = r->data;
	bool old = !m->dialect;
	struct xhandle h;
	unsigned len;
	int n = x_open(m->body, old, old ? "\\srvsvc" : "srvsvc", 0x12019f, 1);
	int e = rpc(m, old ? 0xa2 : 5, n, &len);
	/* Only an unavailable pipe allows fallback. Never retry a denial,
	 * a transport failure or a continuation page via another protocol. */
	if (old && !resume && !m->dead &&
	    (e == ENOENT || e == EOPNOTSUPP ||
		(e == EIO &&
		    (m->status == 0xc00000ac || m->status == 0xc0000010))))
		return rap_enum(m, r, used);
	if (!e)
		e = x_opened(m->body, len, old, &h);
	if (!e)
		e = pipe_call(m, &h, bind_pdu, sizeof(bind_pdu), out, used);
	if (!e)
		e = pipe_call(m, &h, call, sizeof(call), out, used);
	return e;
}

static int
discovery_sysctl(SYSCTL_HANDLER_ARGS)
{
	if (!req->newptr)
		return ENOENT;
	int e = priv_check(curthread, PRIV_VFS_MOUNT);
	if (e)
		return e;
	if (req->newlen != sizeof(struct xs_query) || !req->oldptr)
		return EINVAL;
	struct xs_query *q = malloc(sizeof(*q), M_SMBX, M_WAITOK | M_ZERO);
	struct xs_bootstrap *b = &q->config;
	e = SYSCTL_IN(req, q, sizeof(*q));
	if (e)
		goto done;
	if (!((b->peer[1] == AF_INET &&
		  b->peer[0] == sizeof(struct sockaddr_in)) ||
		(b->peer[1] == AF_INET6 &&
		    b->peer[0] == sizeof(struct sockaddr_in6))) ||
	    !b->identity[0] || b->identity[254] || b->identity[255] ||
	    !b->unc[0] || b->unc[sizeof(b->unc) - 1] || b->mode || b->leases ||
	    b->protection > XS_SEAL || b->connections != 1 ||
	    b->offer > X_ALL) {
		e = EINVAL;
		goto done;
	}
	size_t size = strlen(b->unc);
	if (q->enumerate > 3 || (q->enumerate == 3 && b->offer != 1) ||
	    size < 5 ||
	    (q->enumerate != 2 &&
		(size < 8 || strcmp(b->unc + size - 5, "\\IPC$")))) {
		e = EINVAL;
		goto done;
	}
	mtx_lock(&policy_lock);
	unsigned offer = allowed & b->offer;
	mtx_unlock(&policy_lock);
	if (b->protection)
		offer &= b->protection == XS_SEAL ? 0x38 : 0x3e;
	if (!offer) {
		e = EACCES;
		goto done;
	}
	struct xmount *m = new_lane();
	m->recover->config = *b;
	bool retry;
	/* Return operation failures in the private reply, so sysctl
	 * copyout can carry the diagnostic even when login failed. */
	struct xs_result *r = malloc(sizeof(*r), M_SMBX, M_WAITOK | M_ZERO);
	unsigned used = 0;
	e = connect_session(m, m->recover, offer, true, &retry, !q->enumerate);
	if (!e) {
		r->max_read = m->session.max_read;
		r->max_write = m->session.max_write;
		r->max_transact = m->session.max_transact;
		r->dialect = m->dialect;
		r->seal = m->session.seal;
		r->limit = m->session.limit;
		r->multi = m->session.multi;
		r->leases = q->enumerate ? m->ahead_capable : m->session.leases;
		r->persistent = m->session.persistent_cap;
		if (q->enumerate)
			xs_begin(&m->diag,
			    q->enumerate == 2	  ? "CREATE.root" :
				q->enumerate == 3 ? "RAP" :
						    "SRVSVC");
		if (q->enumerate == 2) {
			/* Open the existing root for FILE_LIST_DIRECTORY only.
			 */
			bool old = !m->dialect;
			unsigned len;
			int n = x_open(m->body, old, "", 1, 1);
			struct xhandle root;
			e = rpc(m, old ? 0xa2 : 5, n, &len);
			if (!e)
				e = x_opened(m->body, len, old, &root);
		} else if (q->enumerate == 1)
			e = share_enum(m, q->resume, r, &used);
		else if (q->enumerate == 3)
			e = rap_enum(m, r, &used);
	}
	r->error = e;
	r->status = m->diag.status;
	r->present = m->diag.present;
	r->unverified = m->diag.unverified;
	strlcpy(r->stage, m->diag.stage ? m->diag.stage : "CONNECT",
	    sizeof(r->stage));
	e = SYSCTL_OUT(
	    req, r, offsetof(struct xs_result, data) + (r->error ? 0 : used));
	free(r, M_SMBX);
	release_mount(m);
done:
	explicit_bzero(q, sizeof(*q));
	free(q, M_SMBX);
	return e;
}

SYSCTL_PROC(_vfs_smbxfs, OID_AUTO, discovery116,
    CTLTYPE_OPAQUE | CTLFLAG_RW | CTLFLAG_MPSAFE | CTLFLAG_SKIP, NULL, 0,
    discovery_sysctl, "S,xs_result", "Private smbxutil query");
