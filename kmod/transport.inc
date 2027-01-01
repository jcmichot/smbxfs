/* SPDX-License-Identifier: BSD-2-Clause
 * Direct TCP framing shared by both transports. The serial path runs under the
 * mount sx after publication. The multiplexed path in mux.inc has its own send
 * lock and a dedicated receiver.
 */

/*
 * OpenCrypto requires a callback. Only synchronous sessions are accepted, so
 * the dispatching thread examines crp_etype and releases the request.
 */
static int
crypto_sync_complete(struct cryptop *request)
{
	return 0;
}

/*
 * Also used to unwind partial session creation. Stop the receiver or exclude
 * other users before freeing the keys' crypto sessions.
 */
static void
release_crypto(struct xmount *mount)
{
	if (mount->tx)
		crypto_freesession(mount->tx);
	if (mount->rx)
		crypto_freesession(mount->rx);
	mount->rx = mount->tx = NULL;
}

/*
 * SMB1 signs in the serial path. Signed SMB2 uses one digest session in both
 * directions. Sealed SMB3 uses separate receive and transmit keys with the
 * nonce length selected for GCM or CCM.
 */
static int
init_crypto(struct xmount *mount)
{
	struct crypto_session_params params = { 0 };
	int error;
	if (!mount->dialect || (mount->dialect >= 3 && !mount->session.seal))
		return 0;
	if (mount->session.seal) {
		params.csp_mode = CSP_MODE_AEAD;
		params.csp_cipher_alg = mount->session.gcm ?
		    CRYPTO_AES_NIST_GCM_16 :
		    CRYPTO_AES_CCM_16;
		params.csp_ivlen = mount->session.gcm ? 12 : 11;
		params.csp_cipher_klen = 16;
		params.csp_cipher_key = mount->session.rx;
		error = crypto_newsession(
		    &mount->rx, &params, CRYPTOCAP_F_SOFTWARE);
		if (error)
			return error;
		params.csp_cipher_key = mount->session.tx;
	} else {
		params.csp_mode = CSP_MODE_DIGEST;
		params.csp_auth_alg = CRYPTO_SHA2_256_HMAC;
		params.csp_auth_klen = 16;
		params.csp_auth_key = mount->session.sign;
	}
	error = crypto_newsession(&mount->tx, &params, CRYPTOCAP_F_SOFTWARE);
	if (!error &&
	    (!CRYPTO_SESS_SYNC(mount->tx) ||
		(mount->rx && !CRYPTO_SESS_SYNC(mount->rx))))
		error = EOPNOTSUPP;
	return error;
}

/*
 * Protect the record starting at the SMB header. On receive, verify before
 * exposing bytes to the caller. For linear AEAD buffers, the final 32
 * transform bytes are additional authenticated data and the tag occupies
 * temporary space after the payload. An outgoing mbuf chain uses the wire
 * offsets directly.
 */
static int
protect_record(struct xmount *mount, uint8_t *message, unsigned message_size,
    bool sending, struct mbuf *send_chain)
{
	bool seal = mount->session.seal;
	struct cryptop *request;
	uint8_t expected[16];
	if (!mount->dialect) {
		MD5_CTX ctx;
		uint8_t digest[16];
		memcpy(expected, message + 14, 8);
		/*
		 * SMB1 incorporates its signing sequence in the signature field
		 * during digest calculation. Save the original field for the
		 * receive comparison.
		 */
		le64enc(message + 14, mount->seq++);
		MD5Init(&ctx);
		MD5Update(&ctx, mount->session.sign, 16);
		MD5Update(&ctx, message, message_size);
		MD5Final(digest, &ctx);
		if (sending)
			memcpy(message + 14, digest, 8);
		else if (timingsafe_bcmp(expected, digest, 8))
			return EAUTH;
		return 0;
	}
	/* Signed SMB3 records always use the contiguous path. */
	if (!seal && mount->dialect >= 3) {
		uint8_t tag[16];
		if (send_chain || message_size < 64 ||
		    !(le32dec(message + 16) & 8))
			return EAUTH;
		memcpy(expected, message + 48, 16);
		memset(message + 48, 0, 16);
		xs_cmac(mount->session.sign, message, message_size, tag);
		memcpy(message + 48, tag, 16);
		if (!sending && timingsafe_bcmp(expected, tag, 16))
			return EAUTH;
		return 0;
	}
	request =
	    crypto_getreq(seal && !sending ? mount->rx : mount->tx, M_WAITOK);
	request->crp_flags = CRYPTO_F_CBIMM;
	request->crp_callback = crypto_sync_complete;
	request->crp_payload_length = message_size;
	if (seal) {
		uint8_t *header = message - 52;
		if (sending) {
			memset(header, 0, 52);
			memcpy(header, "\xfdSMB", 4);
			le64enc(header + 20, ++mount->nonce);
			le32enc(header + 36, message_size);
			le16enc(header + 42, 1);
			le64enc(header + 44, mount->session.sid);
		} else
			memcpy(message + message_size, header + 4, 16);
		request->crp_aad_length = 32;
		if (send_chain) {
			/* SMB3 send chain starts with TCP length + transform.
			 * The authentication tag occupies its final wire
			 * position. */
			crypto_use_mbuf(request, send_chain);
			request->crp_aad_start = 24;
			request->crp_payload_start = 56;
			request->crp_digest_start = 8;
		} else {
			crypto_use_buf(
			    request, message - 32, message_size + 48);
			request->crp_payload_start = 32;
			request->crp_digest_start = 32 + message_size;
		}
		request->crp_flags |= CRYPTO_F_IV_SEPARATE;
		memcpy(
		    request->crp_iv, header + 20, mount->session.gcm ? 12 : 11);
		request->crp_op = sending ?
		    CRYPTO_OP_ENCRYPT | CRYPTO_OP_COMPUTE_DIGEST :
		    CRYPTO_OP_DECRYPT | CRYPTO_OP_VERIFY_DIGEST;
	} else {
		/*
		 * For a signed SMB2 message the signature field participates as
		 * zeros. Reserve 32 bytes beyond the message for the full HMAC
		 * and transmit or compare the first 16 bytes.
		 */
		memcpy(expected, message + 48, 16);
		memset(message + 48, 0, 16);
		crypto_use_buf(request, message, message_size + 32);
		request->crp_digest_start = message_size;
		request->crp_op = CRYPTO_OP_COMPUTE_DIGEST;
	}
	int error = crypto_dispatch(request);
	if (!error)
		error = request->crp_etype;
	crypto_freereq(request);
	if (error)
		return error;
	if (send_chain)
		return 0;
	if (sending)
		memcpy(seal ? message - 48 : message + 48,
		    message + message_size, 16);
	else if (!seal && timingsafe_bcmp(message + message_size, expected, 16))
		return EAUTH;
	return 0;
}

/*
 * The common contiguous-buffer entry point also handles the handshake's
 * TREE_CONNECT before the receive thread exists.
 */
static int
protect(
    struct xmount *mount, uint8_t *message, unsigned message_size, bool sending)
{
	return protect_record(mount, message, message_size, sending, NULL);
}

/*
 * Translate final server statuses into local errors. Directory enumeration
 * uses ENOATTR for STATUS_NO_MORE_FILES. Callers handle pending requests and
 * streaming EOF separately.
 */
static int
nt_error(uint32_t status)
{
	switch (status) {
	case 0:
		return 0;
	case 0x80000006:
		return ENOATTR;
	case 0xc000000f:
	case 0xc0000034:
	case 0xc000003a:
		return ENOENT;
	case 0xc0000022:
		return EACCES;
	case 0xc0000035:
		return EEXIST;
	case 0xc0000043:
	case 0xc0000054:
	case 0xc0000055:
		return EAGAIN;
	case 0xc00000ba:
		return EISDIR;
	case 0xc0000101:
		return ENOTEMPTY;
	case 0xc0000103:
		return ENOTDIR;
	case 0xc000007f:
		return ENOSPC;
	case 0xc00000bb:
		return EOPNOTSUPP;
	case 0xc000000d:
		return EINVAL;
	case 0xc0000128:
	case 0xc0000203:
		return ESTALE;
	default:
		return EIO;
	}
}

#include "credits.h"

static unsigned peak, batches, multi_requests, pending_count, reordered,
    throttled;
#define XS_STAT(name, desc)                                                    \
	SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, name, CTLFLAG_RD, &name, 0, desc)
XS_STAT(peak, "Maximum simultaneous requests");
XS_STAT(batches, "Windows with multiple outstanding requests");
XS_STAT(multi_requests, "Requests charged multiple credits");
XS_STAT(pending_count, "Interim replies");
XS_STAT(reordered, "Out of order completions");
XS_STAT(throttled, "Windows restricted by available credits");

/*
 * The serial and multiplexed paths use the same standalone SMB2/3 header.
 * Callers reserve credits first. The signature field must initially be zero.
 */
static inline void
smb2_request_header(struct xmount *mount, uint8_t *header, unsigned command,
    unsigned charge, unsigned requested, uint64_t message_id)
{
	memset(header, 0, 64);
	memcpy(header, "\xfeSMB", 4);
	le16enc(header + 4, 64);
	le16enc(header + 6, mount->session.multi ? charge : 0);
	le16enc(header + 12, command);
	le16enc(header + 14, requested);
	le32enc(header + 16, mount->session.seal ? 0 : 8);
	le64enc(header + 24, message_id);
	le32enc(header + 32, 0xfeff);
	le32enc(header + 36, mount->tree);
	le64enc(header + 40, mount->session.sid);
}

/* Both receivers check the record length before inspecting the transform.
 * The size, flags and session must agree before the authentication step. */
static inline bool
valid_transform(struct xmount *mount, const uint8_t *transform, unsigned size)
{
	return !memcmp(transform, "\xfdSMB", 4) &&
	    le32dec(transform + 36) == size && le16dec(transform + 42) == 1 &&
	    le64dec(transform + 44) == mount->session.sid;
}

/*
 * Send one serial request from mount->body. SMB1 uses a 16-bit MID. SMB2
 * reserves an ID range and requests a credit refill in the header. Each caller
 * retains its ticket until collect_one receives the final status.
 */
static int
dispatch_one(struct xmount *mount, unsigned command, unsigned size,
    unsigned charge, struct ticket *ticket)
{
	bool smb1 = !mount->dialect;
	unsigned header_size = smb1 ? 32 : 64,
		 transform_size = mount->session.seal ? 52 : 0;
	uint8_t *header = mount->body - header_size,
		*frame = header - transform_size - 4;
	uint64_t message_id = mount->session.mid;
	XD(mount, XD_RPC, "dispatch cmd=%u mid=%ju bytes=%u", command,
	    (uintmax_t)message_id, size);
	int error;
	memset(header, 0, header_size);
	if (smb1) {
		ticket->mid = mount->session.mid++;
		memcpy(header, "\xffSMB", 4);
		header[4] = command;
		header[9] = 0x18;
		le16enc(header + 10, 0xc80d);
		le16enc(header + 24, mount->tree);
		le16enc(header + 26, 1);
		le16enc(header + 28, mount->session.sid);
		le16enc(header + 30, message_id);
	} else {
		if (mount->nonce == UINT64_MAX)
			return EOVERFLOW;
		error = xs_reserve(&mount->session, charge, ticket);
		if (error)
			return error;
		if (charge > 1)
			atomic_add_int(&multi_requests, 1);
		unsigned requested = mount->session.credits < XS_GOAL ?
		    XS_GOAL - mount->session.credits :
		    1;
		smb2_request_header(
		    mount, header, command, charge, requested, message_id);
	}
	if ((error = protect(mount, header, header_size + size, true)))
		return error;
	be32enc(frame, transform_size + header_size + size);
	return transfer(
	    mount, frame, 4 + transform_size + header_size + size, UIO_WRITE);
}

/* Samba can send a sessionless R-to-none notification even for a
 * sealed tree. Treat it solely as a hint to discard cached state.
 * Never grant credits, satisfy a call, or accept data on this path. */
static bool
discard_hint(const uint8_t *header, unsigned total)
{
	return total == 108 && !memcmp(header, "\xfeSMB", 4) &&
	    le16dec(header + 4) == 64 && !le32dec(header + 8) &&
	    le16dec(header + 12) == 18 && le32dec(header + 16) == 1 &&
	    !le32dec(header + 20) && le64dec(header + 24) == UINT64_MAX &&
	    !le64dec(header + 40) && le16dec(header + 64) == 44 &&
	    !le32dec(header + 68) && !le32dec(header + 92);
}

/*
 * Collect a final serial response into mount->body. Notifications and interim
 * replies may precede it, so bound the number skipped per call. Return the
 * matching ticket index for SMB2 bursts and leave the remote status in
 * mount->status for the caller.
 */
static int
collect_one(struct xmount *mount, unsigned command, struct ticket *jobs,
    unsigned count, unsigned *which, unsigned *length)
{
	bool smb1 = !mount->dialect;
	unsigned header_size = smb1 ? 32 : 64,
		 transform_size = mount->session.seal ? 52 : 0;
	uint8_t *header = mount->body - header_size,
		*frame = header - transform_size - 4;
	int error;
	for (unsigned replies = 0; replies < 32; replies++) {
		if ((error = transfer(mount, frame, 4, UIO_READ)))
			return error;
		unsigned total = be32dec(frame);
		if (total > header_size + transform_size + X_MAX ||
		    (total < header_size + transform_size && total != 108))
			return EPROTO;
		if ((error = transfer(mount, frame + 4, total, UIO_READ)))
			return error;
		if (!smb1 && mount->leasing && discard_hint(frame + 4, total)) {
			mount->valid = 0;
			XD(mount, XD_CACHE, "lease_break");
			mount->broken = true;
			continue;
		}
		if (total < header_size + transform_size)
			return EPROTO;
		*length = total - header_size - transform_size;
		if (transform_size &&
		    !valid_transform(mount, frame + 4, total - transform_size))
			return EPROTO;
		bool interim = !smb1 && !transform_size &&
		    le32dec(header + 8) == 0x103 && (header[16] & 3) == 3;
		if (!interim &&
		    (error = protect(
			 mount, header, total - transform_size, false))) {
			if (command == (smb1 ? 0x75u : 3u)) {
				if (transform_size)
					mount->diag.stage =
					    "TREE_CONNECT.decrypt";
				else if (error == EAUTH)
					xs_rejected_tree(&mount->diag, header,
					    total, !smb1, jobs[0].mid,
					    mount->session.sid);
			}
			return error;
		}
		if (smb1) {
			if (memcmp(header, "\xffSMB", 4) ||
			    header[4] != command || !(header[9] & 0x80) ||
			    le16dec(header + 30) != (uint16_t)jobs[0].mid ||
			    le16dec(header + 28) != mount->session.sid)
				return EPROTO;
			mount->status = le32dec(header + 5);
			if (command == 0x75)
				xs_record_status(&mount->diag, header, 0);
			XD_REPLY(mount, command, le16dec(header + 30),
			    mount->status);
			if (command == 0x75 && !mount->status)
				mount->tree = le16dec(header + 24);
			return 0;
		}
		if (memcmp(header, "\xfeSMB", 4) || le16dec(header + 4) != 64 ||
		    !(header[16] & 1) ||
		    (!transform_size && !interim && !(header[16] & 8)) ||
		    le32dec(header + 20) ||
		    le64dec(header + 40) != mount->session.sid)
			return EPROTO;
		/* An unsolicited READ lease break never requires dirty data
		 * flush. */
		if (!interim && le64dec(header + 24) == UINT64_MAX &&
		    le16dec(header + 12) == 18) {
			XD(mount, XD_CACHE, "lease_break");
			mount->valid = 0;
			mount->broken = true;
			if (*length < 44 || (le32dec(mount->body + 4) & 1))
				return ESTALE;
			continue;
		}
		int index = xs_match(jobs, count, le64dec(header + 24));
		if (index < 0 || le16dec(header + 12) != command)
			return EPROTO;
		mount->status = le32dec(header + 8);
		if (command == 3 && mount->status != 0x103)
			xs_record_status(&mount->diag, header, 1);
		XD_REPLY(mount, command, le64dec(header + 24), mount->status);
		error = xs_response(&mount->session, &jobs[index],
		    le16dec(header + 14), mount->status == 0x103,
		    header[16] & 2, le64dec(header + 32));
		if (error)
			return error;
		if (mount->status == 0x103) {
			atomic_add_int(&pending_count, 1);
			continue;
		}
		*which = index;
		if (command == 3 && !mount->status)
			mount->tree = le32dec(header + 36);
		return 0;
	}
	return EPROTO;
}

#include "mux.inc"

/*
 * The mount lock serializes users of both the request packet and rpc_reply.
 * The reader copies small replies into the dedicated inline area and hands
 * larger records to this caller. Keep the two areas separate until the send
 * has finished. The reply limit remains X_MAX, including for locked reads.
 */
static int
mux_rpc(struct xmount *mount, unsigned command, unsigned body_size,
    unsigned *length)
{
	struct xs_mux *queue = mount->mux;
	struct xs_call call = { .cmd = command,
		.capacity = X_MAX,
		.capture = true,
		.reply = queue->rpc_reply };

	int error = mux_send(mount, &call, mount->body, body_size);
	if (!error)
		error = mux_wait(queue, &call);
	if (!error) {
		/* Skip the private digest and SMB2 header on detached reads. */
		if (call.payload)
			m_copydata(call.payload, 32 + 64, call.len,
			    (caddr_t)mount->body);
		else
			memcpy(mount->body, call.reply, call.len);
		*length = call.len;
	}
	if (call.payload)
		m_freem(call.payload);
	if (call.owned)
		io_release(queue, call.owned, false, call.pooled);
	return error;
}

/*
 * The caller owns the shared scratch packet under mount->lock or during mount
 * setup. On the multiplexed path the reader fills a private reply before the
 * caller replaces mount->body. On the serial path a transport failure marks the
 * session dead and may notify the recovery thread.
 */
static int
rpc(struct xmount *mount, unsigned command, int body_size, unsigned *length)
{
	bool probe = command == X_VALIDATE;
	*length = 0;
	if (body_size < 0 || body_size > X_MAX)
		return body_size < 0 ? -body_size : EINVAL;
	if (mount->dead)
		return ENOTCONN;
	if (probe) {
		command = 13;
		body_size = 4;
		le32enc(mount->body, 4);
	}
	if (mount->mux)
		return mux_rpc(mount, command, body_size, length);
	struct ticket job = { 0 };
	unsigned index;
	int error = dispatch_one(mount, command, body_size, 1, &job);
	if (!error)
		error = collect_one(mount, command, &job, 1, &index, length);
	if (error) {
		mount->dead = true;
		mount->valid = 0;
		request_session(mount);
		printf("smbxfs: transport dialect %u op %u error %d\n",
		    mount->dialect, command, error);
		return error;
	}
	if (mount->status) {
		if (nt_error(mount->status) == EIO)
			printf("smbxfs: op %u status %x\n", command,
			    mount->status);
		return nt_error(mount->status);
	}
	if (probe) {
		mount->body[0] = !mount->broken;
		*length = 1;
	}
	return 0;
}

/*
 * Kernel login authenticated the socket. Initialize packet protection,
 * encode the UNC path, and learn the tree ID from the successful response
 * before exposing the mount to VFS operations.
 */
static int
tree_connect(struct xmount *mount)
{
	uint8_t *body = mount->body;
	unsigned reply_size;
	int error = init_crypto(mount);
	if (error)
		return error;
	mount->seq = 2;
	mount->tree = 0;
	memset(body, 0, 32);
	if (mount->dialect) {
		int path_bytes = x_utf16(
		    body + 8, (const unsigned char *)mount->session.unc);
		if (path_bytes < 0)
			return -path_bytes;
		le16enc(body, 9);
		le16enc(body + 4, 72);
		le16enc(body + 6, path_bytes);
		error = rpc(mount, 3, path_bytes + 8, &reply_size);
		if (error)
			return error;
		if (reply_size < 16 || le16dec(body) != 16)
			return EPROTO;
		/* SMB2_SHAREFLAG_ENCRYPT_DATA forbids plaintext file I/O. */
		if (!mount->session.seal && (le32dec(body + 4) & 0x8000))
			return EACCES;
		/* Both the server and this share must support persistence. */
		mount->ca =
		    mount->session.persistent_cap && (le32dec(body + 8) & 0x10);
		return 0;
	}
	int path_bytes =
	    x_utf16(body + 12, (const unsigned char *)mount->session.unc);
	if (path_bytes < 0)
		return -path_bytes;
	body[0] = 4;
	body[1] = 0xff;
	le16enc(body + 7, 1);
	le16enc(body + 9, path_bytes + 9);
	memset(body + 12 + path_bytes, 0, 2);
	memcpy(body + 14 + path_bytes, "?????", 6);
	return rpc(mount, 0x75, path_bytes + 20, &reply_size);
}
