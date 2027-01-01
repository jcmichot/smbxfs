/* SPDX-License-Identifier: BSD-2-Clause
 * One privileged query owns one private connection. No published vnode,
 * recovery worker or retained credential. Only the fixed SRVSVC calls
 * below can be sent. User space decodes the untrusted NDR payload.
 */
#include "discovery.h"

static int
pipe_call(struct xmount *mount, struct xhandle *pipe_handle,
    const uint8_t *request, unsigned size, uint8_t *out, unsigned *used)
{
	uint8_t *body = mount->body;
	bool legacy = !mount->dialect;
	unsigned len, start;
	int request_bytes = x_io(body, legacy, pipe_handle, 1, 0, size);
	if (request_bytes < 0)
		return -request_bytes;
	/* Named pipes do not support disk write-through. */
	if (legacy)
		le16enc(body + 15, 8);
	else
		le32enc(body + 44, 0);
	memcpy(body + request_bytes, request, size);
	int error = rpc(mount, legacy ? 0x2f : 9, request_bytes + size, &len);
	if (error)
		return error;
	if (x_done(body, len, legacy, 1, size, &start) != (int)size)
		return EIO;

	*used = 0;
	for (unsigned part = 0; part < 128; part++) {
		request_bytes = x_io(body, legacy, pipe_handle, 0, 0, 8192);
		error = rpc(mount, legacy ? 0x2e : 8, request_bytes, &len);
		if (error)
			return error;
		request_bytes = x_done(body, len, legacy, 0, 8192, &start);
		if (request_bytes < 16)
			return EPROTO;
		const uint8_t *fragment = body + start;
		if (fragment[0] != 5 || fragment[4] != 16 ||
		    le16dec(fragment + 8) != request_bytes ||
		    le16dec(fragment + 10) ||
		    le32dec(fragment + 12) != request[12] ||
		    !!(fragment[3] & 1) != (part == 0))
			return EPROTO;
		if (request[2] == 11) {
			/* Bind ACK has a variable, four-byte aligned address.
			 */
			if (fragment[2] != 12 || request_bytes < 26)
				return EPROTO;
			unsigned pos =
			    roundup2(26u + le16dec(fragment + 24), 4);
			if (pos + 28 > (unsigned)request_bytes ||
			    fragment[pos] != 1 || le16dec(fragment + pos + 4) ||
			    memcmp(fragment + pos + 8, request + 52, 20))
				return EPROTONOSUPPORT;
			return 0;
		}
		if (fragment[2] != 2 || request_bytes < 24 ||
		    le16dec(fragment + 20))
			return EPROTO;
		if ((unsigned)request_bytes - 24 > XS_PAGE - *used)
			return EOVERFLOW;
		memcpy(out + *used, fragment + 24, request_bytes - 24);
		*used += request_bytes - 24;
		if (fragment[3] & 2)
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
enumerate_rap(struct xmount *mount, struct xs_result *result, unsigned *used)
{
	static const char params[] = "\0\0WrLeh\0B13BWz";
	unsigned len;
	uint8_t *body = mount->body;
	if (mount->dialect || mount->session.limit < 512)
		return EPROTONOSUPPORT;
	xs_begin(&mount->diag, "RAP");
	unsigned cap = MIN(0xff00u, mount->session.limit - 128);
	memset(body, 0, 96);
	body[0] = 14;
	le16enc(body + 1, sizeof(params) + 4);
	le16enc(body + 5, 8);
	le16enc(body + 7, cap);
	le16enc(body + 19, sizeof(params) + 4);
	int request_bytes =
	    x_utf16(body + 32, (const unsigned char *)"\\PIPE\\LANMAN");
	if (request_bytes < 0)
		return -request_bytes;
	unsigned pos = roundup2(32u + request_bytes + 2, 4);
	le16enc(body + 21, 32 + pos);
	memcpy(body + pos, params, sizeof(params));
	pos += sizeof(params);
	le16enc(body + pos, 1);
	le16enc(body + pos + 2, cap);
	le16enc(body + 29, pos + 4 - 31);
	int error = rpc(mount, 0x25, pos + 4, &len);
	if (error)
		return error;
	if (len > sizeof(result->data))
		return EOVERFLOW;
	memcpy(result->data, body, len);
	result->rap = 1;
	*used = len;
	return 0;
}

static int
enumerate_srvsvc(struct xmount *mount, uint32_t resume,
    struct xs_result *result, unsigned *used)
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
	uint8_t *out = result->data;
	bool legacy = !mount->dialect;
	struct xhandle pipe_handle;
	unsigned len;
	int request_bytes = x_open(
	    mount->body, legacy, legacy ? "\\srvsvc" : "srvsvc", 0x12019f, 1);
	int error = rpc(mount, legacy ? 0xa2 : 5, request_bytes, &len);
	/* Only an unavailable pipe allows fallback. Never retry a denial,
	 * a transport failure or a continuation page via another protocol. */
	if (legacy && !resume && !mount->dead &&
	    (error == ENOENT || error == EOPNOTSUPP ||
		(error == EIO &&
		    (mount->status == 0xc00000ac ||
			mount->status == 0xc0000010))))
		return enumerate_rap(mount, result, used);
	if (!error)
		error = x_opened(mount->body, len, legacy, &pipe_handle);
	if (!error)
		error = pipe_call(
		    mount, &pipe_handle, bind_pdu, sizeof(bind_pdu), out, used);
	if (!error)
		error = pipe_call(
		    mount, &pipe_handle, call, sizeof(call), out, used);
	return error;
}

static int
discovery_sysctl(SYSCTL_HANDLER_ARGS)
{
	if (!req->newptr)
		return ENOENT;
	int error = priv_check(curthread, PRIV_VFS_MOUNT);
	if (error)
		return error;
	if (req->newlen != sizeof(struct xs_query) || !req->oldptr)
		return EINVAL;
	struct xs_query *query =
	    malloc(sizeof(*query), M_SMBX, M_WAITOK | M_ZERO);
	struct xs_bootstrap *config = &query->config;
	error = SYSCTL_IN(req, query, sizeof(*query));
	if (error)
		goto done;
	if (!((config->peer[1] == AF_INET &&
		  config->peer[0] == sizeof(struct sockaddr_in)) ||
		(config->peer[1] == AF_INET6 &&
		    config->peer[0] == sizeof(struct sockaddr_in6))) ||
	    !config->identity[0] || config->identity[254] ||
	    config->identity[255] || !config->unc[0] ||
	    config->unc[sizeof(config->unc) - 1] || config->mode ||
	    config->leases || config->protection > XS_SEAL ||
	    config->connections != 1 || config->offer > X_ALL) {
		error = EINVAL;
		goto done;
	}
	size_t size = strlen(config->unc);
	if (query->enumerate > 3 ||
	    (query->enumerate == 3 && config->offer != 1) || size < 5 ||
	    (query->enumerate != 2 &&
		(size < 8 || strcmp(config->unc + size - 5, "\\IPC$")))) {
		error = EINVAL;
		goto done;
	}
	mtx_lock(&policy_lock);
	unsigned offer = allowed & config->offer;
	mtx_unlock(&policy_lock);
	if (config->protection)
		offer &= config->protection == XS_SEAL ? 0x38 : 0x3e;
	if (!offer) {
		error = EACCES;
		goto done;
	}
	struct xmount *mount = new_lane();
	mount->recover->config = *config;
	bool retry;
	/* Return operation failures in the private reply, so sysctl
	 * copyout can carry the diagnostic even when login failed. */
	struct xs_result *result =
	    malloc(sizeof(*result), M_SMBX, M_WAITOK | M_ZERO);
	unsigned used = 0;
	error = connect_session(
	    mount, mount->recover, offer, true, &retry, !query->enumerate);
	if (!error) {
		result->max_read = mount->session.max_read;
		result->max_write = mount->session.max_write;
		result->max_transact = mount->session.max_transact;
		result->dialect = mount->dialect;
		result->seal = mount->session.seal;
		result->limit = mount->session.limit;
		result->multi = mount->session.multi;
		result->leases = query->enumerate ? mount->ahead_capable :
						    mount->session.leases;
		result->persistent = mount->session.persistent_cap;
		if (query->enumerate)
			xs_begin(&mount->diag,
			    query->enumerate == 2     ? "CREATE.root" :
				query->enumerate == 3 ? "RAP" :
							"SRVSVC");
		if (query->enumerate == 2) {
			/* Open the existing root for FILE_LIST_DIRECTORY only.
			 */
			bool legacy = !mount->dialect;
			unsigned len;
			int request_bytes =
			    x_open(mount->body, legacy, "", 1, 1);
			struct xhandle root;
			error =
			    rpc(mount, legacy ? 0xa2 : 5, request_bytes, &len);
			if (!error)
				error =
				    x_opened(mount->body, len, legacy, &root);
		} else if (query->enumerate == 1)
			error = enumerate_srvsvc(
			    mount, query->resume, result, &used);
		else if (query->enumerate == 3)
			error = enumerate_rap(mount, result, &used);
	}
	result->error = error;
	result->status = mount->diag.status;
	result->present = mount->diag.present;
	result->unverified = mount->diag.unverified;
	strlcpy(result->stage,
	    mount->diag.stage ? mount->diag.stage : "CONNECT",
	    sizeof(result->stage));
	error = SYSCTL_OUT(req, result,
	    offsetof(struct xs_result, data) + (result->error ? 0 : used));
	free(result, M_SMBX);
	release_mount(mount);
done:
	explicit_bzero(query, sizeof(*query));
	free(query, M_SMBX);
	return error;
}

SYSCTL_PROC(_vfs_smbxfs, OID_AUTO, discovery116,
    CTLTYPE_OPAQUE | CTLFLAG_RW | CTLFLAG_MPSAFE | CTLFLAG_SKIP, NULL, 0,
    discovery_sysctl, "S,xs_result", "Private smbxutil query");
