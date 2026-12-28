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
completed(struct cryptop *request)
{
	return 0;
}

/*
 * Also used to unwind partial session creation. Stop the receiver or exclude
 * other users before freeing the keys' crypto sessions.
 */
static void
release_crypto(struct xmount *m)
{
	if (m->tx)
		crypto_freesession(m->tx);
	if (m->rx)
		crypto_freesession(m->rx);
	m->rx = m->tx = NULL;
}

/*
 * SMB1 signs in the serial path. Signed SMB2 uses one digest session in both
 * directions. Sealed SMB3 uses separate receive and transmit keys with the
 * nonce length selected for GCM or CCM.
 */
static int
init_crypto(struct xmount *m)
{
	struct crypto_session_params params = { 0 };
	int e;
	if (!m->dialect || (m->dialect >= 3 && !m->session.seal))
		return 0;
	if (m->session.seal) {
		params.csp_mode = CSP_MODE_AEAD;
		params.csp_cipher_alg =
		    m->session.gcm ? CRYPTO_AES_NIST_GCM_16 : CRYPTO_AES_CCM_16;
		params.csp_ivlen = m->session.gcm ? 12 : 11;
		params.csp_cipher_klen = 16;
		params.csp_cipher_key = m->session.rx;
		e = crypto_newsession(&m->rx, &params, CRYPTOCAP_F_SOFTWARE);
		if (e)
			return e;
		params.csp_cipher_key = m->session.tx;
	} else {
		params.csp_mode = CSP_MODE_DIGEST;
		params.csp_auth_alg = CRYPTO_SHA2_256_HMAC;
		params.csp_auth_klen = 16;
		params.csp_auth_key = m->session.sign;
	}
	e = crypto_newsession(&m->tx, &params, CRYPTOCAP_F_SOFTWARE);
	if (!e &&
	    (!CRYPTO_SESS_SYNC(m->tx) || (m->rx && !CRYPTO_SESS_SYNC(m->rx))))
		e = EOPNOTSUPP;
	return e;
}

/*
 * Protect n bytes beginning at the SMB header. On receive, verify before
 * exposing bytes to the caller. For linear AEAD buffers, the final 32
 * transform bytes are additional authenticated data and the tag occupies
 * temporary space after the payload. An outgoing mbuf chain uses the wire
 * offsets directly.
 */
static int
protect_record(
    struct xmount *m, uint8_t *p, unsigned n, bool sending, struct mbuf *out)
{
	bool seal = m->session.seal;
	struct cryptop *op;
	uint8_t expected[16];
	if (!m->dialect) {
		MD5_CTX ctx;
		uint8_t digest[16];
		memcpy(expected, p + 14, 8);
		/*
		 * SMB1 incorporates its signing sequence in the signature field
		 * during digest calculation. Save the original field for the
		 * receive comparison.
		 */
		le64enc(p + 14, m->seq++);
		MD5Init(&ctx);
		MD5Update(&ctx, m->session.sign, 16);
		MD5Update(&ctx, p, n);
		MD5Final(digest, &ctx);
		if (sending)
			memcpy(p + 14, digest, 8);
		else if (timingsafe_bcmp(expected, digest, 8))
			return EAUTH;
		return 0;
	}
	/* Signed SMB3 records always use the contiguous path. */
	if (!seal && m->dialect >= 3) {
		uint8_t tag[16];
		if (out || n < 64 || !(le32dec(p + 16) & 8))
			return EAUTH;
		memcpy(expected, p + 48, 16);
		memset(p + 48, 0, 16);
		xs_cmac(m->session.sign, p, n, tag);
		memcpy(p + 48, tag, 16);
		return sending || !timingsafe_bcmp(expected, tag, 16) ? 0 : EAUTH;
	}
	op = crypto_getreq(seal && !sending ? m->rx : m->tx, M_WAITOK);
	op->crp_flags = CRYPTO_F_CBIMM;
	op->crp_callback = completed;
	op->crp_payload_length = n;
	if (seal) {
		uint8_t *header = p - 52;
		if (sending) {
			memset(header, 0, 52);
			memcpy(header, "\xfdSMB", 4);
			le64enc(header + 20, ++m->nonce);
			le32enc(header + 36, n);
			le16enc(header + 42, 1);
			le64enc(header + 44, m->session.sid);
		} else
			memcpy(p + n, header + 4, 16);
		op->crp_aad_length = 32;
		if (out) {
			/* SMB3 send chain starts with TCP length + transform.
			 * The authentication tag occupies its final wire
			 * position. */
			crypto_use_mbuf(op, out);
			op->crp_aad_start = 24;
			op->crp_payload_start = 56;
			op->crp_digest_start = 8;
		} else {
			crypto_use_buf(op, p - 32, n + 48);
			op->crp_payload_start = 32;
			op->crp_digest_start = 32 + n;
		}
		op->crp_flags |= CRYPTO_F_IV_SEPARATE;
		memcpy(op->crp_iv, header + 20, m->session.gcm ? 12 : 11);
		op->crp_op = sending ?
		    CRYPTO_OP_ENCRYPT | CRYPTO_OP_COMPUTE_DIGEST :
		    CRYPTO_OP_DECRYPT | CRYPTO_OP_VERIFY_DIGEST;
	} else {
		/*
		 * For a signed SMB2 message the signature field participates as
		 * zeros. Reserve 32 bytes beyond the message for the full HMAC
		 * and transmit or compare the first 16 bytes.
		 */
		memcpy(expected, p + 48, 16);
		memset(p + 48, 0, 16);
		crypto_use_buf(op, p, n + 32);
		op->crp_digest_start = n;
		op->crp_op = CRYPTO_OP_COMPUTE_DIGEST;
	}
	int e = crypto_dispatch(op);
	if (!e)
		e = op->crp_etype;
	crypto_freereq(op);
	if (e)
		return e;
	if (out)
		return 0;
	if (sending)
		memcpy(seal ? p - 48 : p + 48, p + n, 16);
	else if (!seal && timingsafe_bcmp(p + n, expected, 16))
		return EAUTH;
	return 0;
}

/*
 * The common contiguous-buffer entry point also handles the handshake's
 * TREE_CONNECT before the receive thread exists.
 */
static int
protect(struct xmount *m, uint8_t *p, unsigned n, bool sending)
{
	return protect_record(m, p, n, sending, NULL);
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
 * Send one serial request from m->body. SMB1 uses a 16-bit MID. SMB2 reserves
 * an ID range and requests a credit refill in the header. Each caller retains
 * its ticket until collect_one receives the final status.
 */
static int
dispatch_one(struct xmount *m, unsigned cmd, unsigned size, unsigned cost,
    struct ticket *ticket)
{
	bool old = !m->dialect;
	unsigned h = old ? 32 : 64, tr = m->session.seal ? 52 : 0;
	uint8_t *p = m->body - h, *frame = p - tr - 4;
	uint64_t id = m->session.mid;
	XD(m, XD_RPC, "dispatch cmd=%u mid=%ju bytes=%u", cmd, (uintmax_t)id,
	    size);
	int e;
	memset(p, 0, h);
	if (old) {
		ticket->mid = m->session.mid++;
		memcpy(p, "\xffSMB", 4);
		p[4] = cmd;
		p[9] = 0x18;
		le16enc(p + 10, 0xc80d);
		le16enc(p + 24, m->tree);
		le16enc(p + 26, 1);
		le16enc(p + 28, m->session.sid);
		le16enc(p + 30, id);
	} else {
		if (m->nonce == UINT64_MAX)
			return EOVERFLOW;
		e = xs_reserve(&m->session, cost, ticket);
		if (e)
			return e;
		if (cost > 1)
			atomic_add_int(&multi_requests, 1);
		memcpy(p, "\xfeSMB", 4);
		le16enc(p + 4, 64);
		le16enc(p + 6, m->session.multi ? cost : 0);
		le16enc(p + 12, cmd);
		le16enc(p + 14,
		    m->session.credits < XS_GOAL ?
			XS_GOAL - m->session.credits :
			1);
		le32enc(p + 16, tr ? 0 : 8);
		le64enc(p + 24, id);
		le32enc(p + 32, 0xfeff);
		le32enc(p + 36, m->tree);
		le64enc(p + 40, m->session.sid);
	}
	if ((e = protect(m, p, h + size, true)))
		return e;
	be32enc(frame, tr + h + size);
	return transfer(m, frame, 4 + tr + h + size, UIO_WRITE);
}

/* Samba can send a sessionless R-to-none notification even for a
 * sealed tree. Treat it solely as a hint to discard cached state.
 * Never grant credits, satisfy a call, or accept data on this path. */
static bool
discard_hint(const uint8_t *p, unsigned total)
{
	return total == 108 && !memcmp(p, "\xfeSMB", 4) &&
	    le16dec(p + 4) == 64 && !le32dec(p + 8) && le16dec(p + 12) == 18 &&
	    le32dec(p + 16) == 1 && !le32dec(p + 20) &&
	    le64dec(p + 24) == UINT64_MAX && !le64dec(p + 40) &&
	    le16dec(p + 64) == 44 && !le32dec(p + 68) && !le32dec(p + 92);
}

/*
 * Collect a final serial response into m->body. Notifications and interim
 * replies may precede it, so bound the number skipped per call. Return the
 * matching ticket index for SMB2 bursts and leave the remote status in
 * m->status for the caller.
 */
static int
collect_one(struct xmount *m, unsigned cmd, struct ticket *jobs, unsigned count,
    unsigned *which, unsigned *length)
{
	bool old = !m->dialect;
	unsigned h = old ? 32 : 64, tr = m->session.seal ? 52 : 0;
	uint8_t *p = m->body - h, *frame = p - tr - 4;
	int e;
	for (unsigned replies = 0; replies < 32; replies++) {
		if ((e = transfer(m, frame, 4, UIO_READ)))
			return e;
		unsigned total = be32dec(frame);
		if (total > h + tr + X_MAX || (total < h + tr && total != 108))
			return EPROTO;
		if ((e = transfer(m, frame + 4, total, UIO_READ)))
			return e;
		if (!old && m->leasing && discard_hint(frame + 4, total)) {
			m->valid = 0;
			XD(m, XD_CACHE, "lease_break");
			m->broken = true;
			continue;
		}
		if (total < h + tr)
			return EPROTO;
		*length = total - h - tr;
		if (tr &&
		    (memcmp(frame + 4, "\xfdSMB", 4) ||
			le32dec(frame + 40) != total - tr ||
			le16dec(frame + 46) != 1 ||
			le64dec(frame + 48) != m->session.sid))
			return EPROTO;
		bool interim =
		    !old && !tr && le32dec(p + 8) == 0x103 && (p[16] & 3) == 3;
		if (!interim && (e = protect(m, p, total - tr, false))) {
			if (cmd == (old ? 0x75u : 3u)) {
				if (tr)
					m->diag.stage = "TREE_CONNECT.decrypt";
				else if (e == EAUTH)
					xs_rejected_tree(&m->diag, p, total, !old,
					    jobs[0].mid, m->session.sid);
			}
			return e;
		}
		if (old) {
			if (memcmp(p, "\xffSMB", 4) || p[4] != cmd ||
			    !(p[9] & 0x80) ||
			    le16dec(p + 30) != (uint16_t)jobs[0].mid ||
			    le16dec(p + 28) != m->session.sid)
				return EPROTO;
			m->status = le32dec(p + 5);
			if (cmd == 0x75)
				xs_record_status(&m->diag, p, 0);
			XD_REPLY(m, cmd, le16dec(p + 30), m->status);
			if (cmd == 0x75 && !m->status)
				m->tree = le16dec(p + 24);
			return 0;
		}
		if (memcmp(p, "\xfeSMB", 4) || le16dec(p + 4) != 64 ||
		    !(p[16] & 1) || (!tr && !interim && !(p[16] & 8)) ||
		    le32dec(p + 20) || le64dec(p + 40) != m->session.sid)
			return EPROTO;
		/* An unsolicited READ lease break never requires dirty data
		 * flush. */
		if (!interim && le64dec(p + 24) == UINT64_MAX &&
		    le16dec(p + 12) == 18) {
			XD(m, XD_CACHE, "lease_break");
			m->valid = 0;
			m->broken = true;
			if (*length < 44 || (le32dec(m->body + 4) & 1))
				return ESTALE;
			continue;
		}
		int index = xs_match(jobs, count, le64dec(p + 24));
		if (index < 0 || le16dec(p + 12) != cmd)
			return EPROTO;
		m->status = le32dec(p + 8);
		if (cmd == 3 && m->status != 0x103)
			xs_record_status(&m->diag, p, 1);
		XD_REPLY(m, cmd, le64dec(p + 24), m->status);
		e = xs_response(&m->session, &jobs[index], le16dec(p + 14),
		    m->status == 0x103, p[16] & 2, le64dec(p + 32));
		if (e)
			return e;
		if (m->status == 0x103) {
			atomic_add_int(&pending_count, 1);
			continue;
		}
		*which = index;
		if (cmd == 3 && !m->status)
			m->tree = le32dec(p + 36);
		return 0;
	}
	return EPROTO;
}

#include "mux.inc"

/*
 * The caller owns the shared scratch packet under m->lock or during mount
 * setup. On the multiplexed path the reader fills a private reply before the
 * caller replaces m->body. On the serial path a transport failure marks the
 * session dead and may notify the recovery thread.
 */
static int
rpc(struct xmount *m, unsigned cmd, int n, unsigned *length)
{
	bool probe = cmd == X_VALIDATE;
	*length = 0;
	if (n < 0 || n > X_MAX)
		return n < 0 ? -n : EINVAL;
	if (m->dead)
		return ENOTCONN;
	if (probe) {
		cmd = 13;
		n = 4;
		le32enc(m->body, 4);
	}
	if (m->mux) {
		struct xs_call c = { .cmd = cmd, .capacity = X_MAX };
		c.reply = malloc(X_MAX, M_SMBX, M_WAITOK);
		int error = mux_send(m, &c, m->body, n);
		if (!error)
			error = mux_wait(m->mux, &c);
		if (!error) {
			/*
			 * A signed READ made under a byte-range lock can arrive
			 * as a chain. Rebuild the body after the private digest
			 * and SMB2 header for the serial body decoder.
			 */
			if (c.payload)
				m_copydata(c.payload, 32 + 64, c.len,
				    (caddr_t)m->body);
			else
				memcpy(m->body, c.reply, c.len);
			*length = c.len;
		}
		if (c.payload)
			m_freem(c.payload);
		free(c.reply, M_SMBX);
		return error;
	}
	struct ticket job = { 0 };
	unsigned index;
	int e = dispatch_one(m, cmd, n, 1, &job);
	if (!e)
		e = collect_one(m, cmd, &job, 1, &index, length);
	if (e) {
		m->dead = true;
		m->valid = 0;
		request_session(m);
		printf("smbxfs: transport dialect %u op %u error %d\n",
		    m->dialect, cmd, e);
		return e;
	}
	if (m->status) {
		if (nt_error(m->status) == EIO)
			printf("smbxfs: op %u status %x\n", cmd, m->status);
		return nt_error(m->status);
	}
	if (probe) {
		m->body[0] = !m->broken;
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
tree_connect(struct xmount *m)
{
	uint8_t *b = m->body;
	unsigned len;
	int e = init_crypto(m);
	if (e)
		return e;
	m->seq = 2;
	m->tree = 0;
	memset(b, 0, 32);
	if (m->dialect) {
		int n = x_utf16(b + 8, (const unsigned char *)m->session.unc);
		if (n < 0)
			return -n;
		le16enc(b, 9);
		le16enc(b + 4, 72);
		le16enc(b + 6, n);
		e = rpc(m, 3, n + 8, &len);
		if (e)
			return e;
		if (len < 16 || le16dec(b) != 16)
			return EPROTO;
		/* SMB2_SHAREFLAG_ENCRYPT_DATA forbids plaintext file I/O. */
		if (!m->session.seal && (le32dec(b + 4) & 0x8000))
			return EACCES;
		/* Both the server and this share must support persistence. */
		m->ca = m->session.persistent_cap && (le32dec(b + 8) & 0x10);
		return 0;
	}
	int n = x_utf16(b + 12, (const unsigned char *)m->session.unc);
	if (n < 0)
		return -n;
	b[0] = 4;
	b[1] = 0xff;
	le16enc(b + 7, 1);
	le16enc(b + 9, n + 9);
	memset(b + 12 + n, 0, 2);
	memcpy(b + 14 + n, "?????", 6);
	return rpc(m, 0x75, n + 20, &len);
}
