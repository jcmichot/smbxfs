/* SPDX-License-Identifier: BSD-2-Clause
 * Kernel-only NEGOTIATE and SESSION_SETUP. The mount supplies a response
 * key, never a password. All large packet buffers are allocated off stack.
 */
#include "x.h"
#include "session.h"
#include "diagnostic.h"
#include "ntlm_time.h"
#include <sys/time.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/uio.h>
#include <sys/md5.h>
#include <crypto/sha2/sha256.h>
#include <crypto/sha2/sha512.h>
#include <crypto/rijndael/rijndael.h>

#define CHECK(test)                                                            \
	do {                                                                   \
		if (!(test))                                                   \
			return -1;                                             \
	} while (0)
#define SPACE 65536
#define NEGOTIATE_EOF (-2)
#define NEGOTIATE_SEND_FAILED (-3)

static const uint16_t dialects[] = { 0, 0x202, 0x210, 0x300, 0x302, 0x311 };

static int
transfer_login_bytes(
    struct socket *so, uint8_t *buf, size_t bytes, int send_data)
{
	struct iovec iov = { buf, bytes };
	struct uio cursor = { .uio_iov = &iov,
		.uio_iovcnt = 1,
		.uio_resid = bytes,
		.uio_segflg = UIO_SYSSPACE,
		.uio_rw = send_data ? UIO_WRITE : UIO_READ,
		.uio_td = curthread };
	while (cursor.uio_resid) {
		ssize_t before = cursor.uio_resid;
		int flags = 0;
		int error = send_data ?
		    sosend(so, NULL, &cursor, NULL, NULL, MSG_NOSIGNAL,
			curthread) :
		    soreceive(so, NULL, &cursor, NULL, NULL, &flags);
		if (error || cursor.uio_resid >= before)
			return -1;
	}
	return 0;
}

static int
preauth(uint8_t *hash, const uint8_t *buf, size_t length)
{
	SHA512_CTX ctx;
	SHA512_Init(&ctx);
	SHA512_Update(&ctx, hash, 64);
	SHA512_Update(&ctx, buf, length);
	SHA512_Final(hash, &ctx);
	return 1;
}

/* Both HMAC applications use a 16-byte key and a 64-byte hash block.
 * Use the FreeBSD digest implementations for both passes. */
static void
auth_mac(
    bool sha, const uint8_t *key, const void *buf, size_t length, uint8_t *out)
{
	uint8_t pad[64], inner[32];
	for (unsigned pass = 0; pass < 2; pass++) {
		memset(pad, pass ? 0x5c : 0x36, sizeof(pad));
		for (unsigned i = 0; i < 16; i++)
			pad[i] ^= key[i];
		if (sha) {
			SHA256_CTX ctx;
			SHA256_Init(&ctx);
			SHA256_Update(&ctx, pad, sizeof(pad));
			SHA256_Update(
			    &ctx, pass ? inner : buf, pass ? 32 : length);
			SHA256_Final(pass ? out : inner, &ctx);
		} else {
			MD5_CTX ctx;
			MD5Init(&ctx);
			MD5Update(&ctx, pad, sizeof(pad));
			MD5Update(&ctx, pass ? inner : buf, pass ? 16 : length);
			MD5Final(pass ? out : inner, &ctx);
		}
	}
	explicit_bzero(pad, sizeof(pad));
	explicit_bzero(inner, sizeof(inner));
}

static int
mac16(const uint8_t *key, const void *buf, size_t length, uint8_t *out)
{
	auth_mac(false, key, buf, length, out);
	return 1;
}

/* RFC 4493 subkey doubling for the final AES-CMAC block. */
static void
cmac_double(uint8_t block[16])
{
	unsigned carry = 0;
	for (int i = 15; i >= 0; --i) {
		unsigned shifted = (block[i] << 1) | carry;
		block[i] = shifted;
		carry = shifted >> 8;
	}
	block[15] ^= (uint8_t)(0u - carry) & 0x87;
}

/* SMB3 session setup and signed plaintext records use AES-CMAC. */
void
xs_cmac(
    const uint8_t *key, const uint8_t *input, size_t length, uint8_t out[16])
{
	rijndael_ctx ctx;
	uint8_t subkey[16] = { 0 }, block[16] = { 0 };
	rijndael_set_key(&ctx, key, 128);
	rijndael_encrypt(&ctx, block, subkey);
	cmac_double(subkey);
	while (length > 16) {
		for (unsigned i = 0; i < 16; ++i)
			block[i] ^= input[i];
		rijndael_encrypt(&ctx, block, block);
		input += 16;
		length -= 16;
	}
	if (length < 16) {
		cmac_double(subkey);
		block[length] ^= 0x80;
	}
	for (unsigned i = 0; i < 16; ++i)
		block[i] ^= subkey[i] ^ (i < length ? input[i] : 0);
	rijndael_encrypt(&ctx, block, out);
	explicit_bzero(&ctx, sizeof(ctx));
	explicit_bzero(subkey, sizeof(subkey));
	explicit_bzero(block, sizeof(block));
}

static int
exchange_login_packet(struct socket *socket, uint8_t *packet, int size,
    uint8_t *hash, int last, struct xs_diagnostic *diag)
{
	uint8_t frame_header[4] = { 0, 0, size >> 8, size };
	unsigned cmd = packet[0] == 255 ? packet[4] : le16dec(packet + 12);
	int modern = packet[0] != 255;
	uint64_t mid = modern ? le64dec(packet + 24) : le16dec(packet + 30);
	CHECK(size <= 65535 && (!hash || preauth(hash, packet, size)));
	/* A restarting peer can reset TCP between the prefix and payload.
	 * Retrying this case is safe only before SESSION_SETUP. Keep it
	 * distinct from an EOF so it cannot trigger a dialect downgrade. */
	int negotiating = (modern && cmd == 0) || (!modern && cmd == 0x72);
	if (transfer_login_bytes(socket, frame_header, 4, 1) ||
	    transfer_login_bytes(socket, packet, size, 1))
		return negotiating ? NEGOTIATE_SEND_FAILED : -1;
	/* Only an empty negotiation reply is eligible for a legacy probe.
	 * A partial frame is always a terminal protocol error. */
	if (transfer_login_bytes(socket, frame_header, 1, 0))
		return negotiating ? NEGOTIATE_EOF : -1;
	CHECK(!transfer_login_bytes(socket, frame_header + 1, 3, 0));
	int reply_bytes = frame_header[2] * 256 + frame_header[3];
	CHECK(!frame_header[0] && !frame_header[1] &&
	    reply_bytes >= (modern ? 64 : 32) &&
	    !transfer_login_bytes(socket, packet, reply_bytes, 0));
	if (modern) {
		CHECK(!memcmp(packet, "\xfeSMB", 4) &&
		    le16dec(packet + 4) == 64 && le16dec(packet + 12) == cmd &&
		    le64dec(packet + 24) == mid && !le32dec(packet + 20) &&
		    (le32dec(packet + 16) & 1));
	} else {
		CHECK(!memcmp(packet, "\xffSMB", 4) && packet[4] == cmd &&
		    le16dec(packet + 30) == mid);
	}
	xs_record_status(diag, packet, modern);
	/*
	 * The key derivation transcript ends with the final setup request.
	 * Validate the final response signature separately once keys exist.
	 */
	CHECK(!hash || last || preauth(hash, packet, reply_bytes));
	return reply_bytes;
}

/* DER length prefix, bounded to the small authentication tokens below. */
static size_t
wrap_der(uint8_t *data, size_t size, uint8_t tag)
{
	unsigned header_size = size < 128 ? 2 : (size < 256 ? 3 : 4);
	memmove(data + header_size, data, size);
	data[0] = tag;
	if (header_size > 2)
		data[1] = 0x80 | (header_size - 2);
	if (header_size == 4)
		data[2] = size >> 8;
	data[header_size - 1] = size;
	return header_size + size;
}

/*
 * Build the token from the inside out. NegTokenInit includes the
 * mechanism list and the outer GSS wrapper. The continuation carries
 * only NegTokenResp. Callers must reserve space for all DER prefixes.
 */
static int
wrap_spnego(uint8_t *token, int length, int initial)
{
	static const uint8_t mechanisms[] = { 0xa0, 14, 0x30, 12, 6, 10, 0x2b,
		6, 1, 4, 1, 0x82, 0x37, 2, 2, 10 };
	static const uint8_t oid[] = { 6, 6, 0x2b, 6, 1, 5, 5, 2 };
	length = wrap_der(token, wrap_der(token, length, 4), 0xa2);
	if (initial) {
		memmove(token + sizeof(mechanisms), token, length);
		memcpy(token, mechanisms, sizeof(mechanisms));
		length += sizeof(mechanisms);
	}
	length = wrap_der(
	    token, wrap_der(token, length, 0x30), initial ? 0xa0 : 0xa1);
	if (!initial)
		return length;
	memmove(token + sizeof(oid), token, length);
	memcpy(token, oid, sizeof(oid));
	return wrap_der(token, length + sizeof(oid), 0x60);
}

/*
 * An NTLM security buffer holds length, allocated length and byte
 * offset from the NTLM message start. Neither length counts characters.
 */
static void
encode_security_buffer(uint8_t *descriptor, int length, int offset)
{
	le16enc(descriptor, length);
	le16enc(descriptor + 2, length);
	le32enc(descriptor + 4, offset);
}

/*
 * Consume the raw NTLM challenge and construct an unwrapped Type 3
 * message in out. Return its byte length and supply the session key
 * through key. The caller retains the original Type 1 bytes for the MIC.
 */
static int
build_ntlm_authenticate(uint8_t *out, const uint8_t *type1,
    const uint8_t *challenge, size_t len, const char *identity,
    const uint8_t *response_key, uint8_t *key, uint8_t *scratch,
    struct xs_diagnostic *diag)
{
	uint8_t user[512], domain[512];
	uint8_t digest[16];
	const char *sep = strchr(identity, '\\');
	const char *name = sep ? sep + 1 : identity;
	int domain_length = sep ? (int)(sep - identity) : 0;
	int user_length = strlen(name);
	CHECK(len >= 48 && le32dec(challenge + 8) == 2 &&
	    strlen(identity) < 255 && user_length);
	for (const unsigned char *p = (const unsigned char *)identity; *p; ++p)
		CHECK(*p < 128);
	uint32_t flags = le32dec(challenge + 20);
	CHECK((flags & 0x00880201) == 0x00880201);
	/*
	 * TargetInfo is a sequence of typed, length-prefixed values.
	 * Check the entire descriptor before following the offset, then
	 * bound each value by the remaining bytes in this sequence.
	 */
	unsigned info_size = le16dec(challenge + 40),
		 info_offset = le32dec(challenge + 44);
	CHECK(info_size >= 4 && info_size <= 4096 && info_offset >= 48 &&
	    info_offset <= len && info_size <= len - info_offset);
	const uint8_t *av = challenge + info_offset;
	uint64_t stamp = 0;
	enum xs_time_source source = xs_ntlm_time(av, info_size, &stamp);
	if (source == XS_TIME_INVALID) {
		diag->stage = "SESSION_SETUP.ntlm.target_info";
		return -1;
	}
	if (source == XS_TIME_LOCAL) {
		struct timespec now;

		getnanotime(&now);
		stamp = xs_ntlm_filetime(now.tv_sec, now.tv_nsec);
	}
	for (int i = 0; i < user_length; i++)
		le16enc(user + 2 * i, name[i]);
	for (int i = 0; i < domain_length; i++)
		le16enc(domain + 2 * i, identity[i]);
	/*
	 * Reuse the scratch buffer for the server challenge followed by the
	 * client response blob. The challenge participates in the calculation
	 * but is omitted when copying the blob into the outgoing token.
	 */
	memset(scratch, 0, 16384);
	memcpy(scratch, challenge + 24, 8);
	scratch[8] = scratch[9] = 1;
	le64enc(scratch + 16, stamp);
	arc4random_buf(scratch + 24, 8);
	memcpy(scratch + 36, av, info_size - 4);
	/* Include the MIC-present AV pair, EOL and Reserved4. */
	unsigned pos = 36 + info_size - 4;
	le16enc(scratch + pos, 6);
	le16enc(scratch + pos + 2, 4);
	le32enc(scratch + pos + 4, 2);
	size_t total = pos + 16;
	CHECK(mac16(response_key, scratch, total, digest));
	CHECK(mac16(response_key, digest, 16, key));

	memset(out, 0, 8192);
	memcpy(out, "NTLMSSP", 7);
	le32enc(out + 8, 3);
	/*
	 * The fixed region includes the version and the 16-byte MIC slot.
	 * Append variable fields after it. Keep the existing zero-filled LM
	 * field for timestamped peers. With no timestamp, omit that field
	 * entirely. Only NTLMv2 is used in either case.
	 */
	int cursor = 88;
	encode_security_buffer(out + 28, 2 * domain_length, cursor);
	memcpy(out + cursor, domain, 2 * domain_length);
	cursor += 2 * domain_length;
	encode_security_buffer(out + 36, 2 * user_length, cursor);
	memcpy(out + cursor, user, 2 * user_length);
	cursor += 2 * user_length;
	encode_security_buffer(out + 44, 0, cursor);
	unsigned lm_len = source == XS_TIME_SERVER ? 24 : 0;
	encode_security_buffer(out + 12, lm_len, cursor);
	cursor += lm_len;
	encode_security_buffer(out + 20, total + 8, cursor);
	memcpy(out + cursor, digest, 16);
	memcpy(out + cursor + 16, scratch + 8, total - 8);
	cursor += total + 8;
	encode_security_buffer(out + 52, 0, cursor);
	le32enc(out + 60, flags & le32dec(type1 + 12));
	memcpy(out + 64, type1 + 32, 8);
	/*
	 * Compute the MIC over the three raw NTLM messages in order, while
	 * the outgoing MIC slot is still zero. Exclude all SPNEGO wrappers.
	 */
	CHECK(40 + len + cursor < 16384);
	memcpy(scratch, type1, 40);
	memcpy(scratch + 40, challenge, len);
	memcpy(scratch + 40 + len, out, cursor);
	CHECK(mac16(key, scratch, 40 + len + cursor, out + 72));
	explicit_bzero(scratch, 16384);
	return cursor;
}

/* SP800-108 counter KDF, 128-bit negotiated keys only. */
static int
derive_session_key(uint8_t *dst, const uint8_t *key, const char *label,
    const void *context, int context_size)
{
	uint8_t input[128] = { 0, 0, 0, 1 }, tmp[32];
	/*
	 * The counter and the requested key length in bits are big-endian.
	 * The zero-filled gap includes the label terminator and the KDF
	 * separator. Context lengths are supplied by the dialect-specific
	 * caller.
	 */
	int position = 4 + strlen(label) + 2;
	memcpy(input + 4, label, strlen(label));
	memcpy(input + position, context, context_size);
	input[position + context_size + 3] = 128;
	auth_mac(true, key, input, position + context_size + 4, tmp);
	memcpy(dst, tmp, 16);
	explicit_bzero(tmp, sizeof(tmp));
	return 0;
}

/*
 * Check the last SMB2/3 SESSION_SETUP response before handing the
 * session to the kernel. Signature verification consumes the packet
 * with the signature field zeroed. The caller no longer needs its
 * original bytes after this step.
 */
static int
verify_setup_signature(struct xs_session *session, uint8_t *packet, int length)
{
	uint8_t signature[16], result[32];
	CHECK(le32dec(packet + 16) & 8);
	memcpy(signature, packet + 48, 16);
	memset(packet + 48, 0, 16);
	if (session->seal)
		xs_cmac(session->sign, packet, length, result);
	else
		auth_mac(true, session->sign, packet, length, result);
	int mismatch = timingsafe_bcmp(signature, result, 16);
	explicit_bzero(result, sizeof(result));
	CHECK(!mismatch);
	return 0;
}

/*
 * Start a fresh NEGOTIATE or SESSION_SETUP. These commands happen to
 * have values 0 and 1 in SMB2. SMB1 uses explicit command bytes and
 * narrower identifiers. Preserve the next MessageId for the kernel.
 */
static void
init_login_header(uint8_t *packet, struct xs_session *session, int setup)
{
	memset(packet, 0, SPACE);
	if (session->dialect) {
		memcpy(packet, "\xfeSMB", 4);
		le16enc(packet + 4, 64);
		le16enc(packet + 12, setup);
		if (setup && session->multi)
			le16enc(packet + 6, 1);
		le16enc(packet + 14, 16);
		le64enc(packet + 24, session->mid++);
		le64enc(packet + 40, session->sid);
	} else {
		memcpy(packet, "\xffSMB", 4);
		packet[4] = setup ? 0x73 : 0x72;
		packet[9] = 0x18;
		le16enc(packet + 10, 0xc805);
		le16enc(packet + 26, 1);
		le16enc(packet + 28, session->sid);
		le16enc(packet + 30, session->mid++);
	}
}

/*
 * Offer the allowed modern dialects in one request. Keep the selected transport
 * capabilities and the server limits with the session so the kernel can bound
 * later requests without negotiating again.
 */
static int
negotiate(struct socket *socket, uint8_t *packet, uint8_t *hash,
    struct xs_session *session, unsigned offer, struct xs_diagnostic *diag)
{
	init_login_header(packet, session, 0);
	if (!session->dialect) {
		/* A reset alone does not establish that the peer is legacy.
		 * Include modern markers on that retry. exchange_login_packet()
		 * requires a genuine SMB1 selection before any login is
		 * attempted. */
		static const char nt1[] = "\002NT LM 0.12";
		static const char smb2[] = "\002SMB 2.002";
		static const char wildcard[] = "\002SMB 2.???";
		unsigned bytes = sizeof(nt1);
		memcpy(packet + 35, nt1, bytes);
		if (offer & 2) {
			memcpy(packet + 35 + bytes, smb2, sizeof(smb2));
			bytes += sizeof(smb2);
		}
		if (offer & ~3u) {
			memcpy(packet + 35 + bytes, wildcard, sizeof(wildcard));
			bytes += sizeof(wildcard);
		}
		le16enc(packet + 33, bytes);
		int reply_bytes = exchange_login_packet(
		    socket, packet, 35 + bytes, NULL, 0, diag);
		if (reply_bytes == NEGOTIATE_SEND_FAILED)
			return XS_SEND_FAILED;
		if (reply_bytes == NEGOTIATE_EOF)
			return XS_NO_REPLY;
		CHECK(reply_bytes >= 69 && !le32dec(packet + 5) &&
		    packet[32] == 17 && !le16dec(packet + 33));
		CHECK((packet[35] & 0x0b) == 0x0b &&
		    (le32dec(packet + 52) & 0x80000004) == 0x80000004);
		session->limit = le32dec(packet + 40);
		CHECK(session->limit >= 4096);
		return 0;
	}
	le16enc(packet + 64, 36);
	le16enc(packet + 68, 3);
	if (session->seal)
		le32enc(packet + 72, 0x56);
	else if (session->dialect == 2)
		le32enc(packet + 72, 6); /* Leasing and multi-credit I/O. */
	if (session->dialect >= 2)
		memcpy(packet + 76, session->instance, 16);

	unsigned count = 0;
	for (unsigned i = 1; i < 6; i++) {
		if (offer & (1u << i))
			le16enc(packet + 100 + 2 * count++, dialects[i]);
	}
	le16enc(packet + 66, count);
	unsigned size = 100 + 2 * count;
	if (hash) {
		/* Contexts follow the variable-length list on an eight-byte
		 * boundary. init_login_header() already cleared the alignment
		 * padding. */
		size = (size + 7) & ~7u;
		uint8_t *ctx = packet + size;
		le32enc(packet + 92, size);
		le16enc(packet + 96, 2);
		le16enc(ctx, 1);
		le16enc(ctx + 2, 38);
		le16enc(ctx + 8, 1);
		le16enc(ctx + 10, 32);
		le16enc(ctx + 12, 1);
		arc4random_buf(ctx + 14, 32);
		le16enc(ctx + 48, 2);
		le16enc(ctx + 50, 6);
		le16enc(ctx + 56, 2);
		le16enc(ctx + 58, 2); /* AES-128-GCM */
		le16enc(ctx + 60, 1); /* AES-128-CCM */
		size += 62;
	}
	int reply_bytes =
	    exchange_login_packet(socket, packet, size, hash, 0, diag);
	if (reply_bytes == NEGOTIATE_SEND_FAILED)
		return XS_SEND_FAILED;
	if (reply_bytes == NEGOTIATE_EOF)
		return XS_NO_REPLY;
	if (reply_bytes >= 72 && le32dec(packet + 8) == 0xc00000bb &&
	    le16dec(packet + 64) == 9 &&
	    le32dec(packet + 68) <= (unsigned)reply_bytes - 72)
		return XS_NO_MODERN;
	CHECK(reply_bytes >= 128 && !le32dec(packet + 8) &&
	    le16dec(packet + 64) == 65 && (le16dec(packet + 66) & 1));

	/* Reject unknown and excluded selections before sending credentials. */
	unsigned selected_index = 1;
	while (selected_index < 6 &&
	    dialects[selected_index] != le16dec(packet + 68))
		selected_index++;
	CHECK(selected_index < 6 && (offer & (1u << selected_index)));
	session->dialect = selected_index;
	session->seal = selected_index >= 3;
	session->persistent_cap =
	    session->seal && (le32dec(packet + 88) & 0x10);
	session->credits = le16dec(packet + 14);
	session->max_transact = le32dec(packet + 92);
	session->max_read = le32dec(packet + 96);
	session->max_write = le32dec(packet + 100);
	/* One common ceiling is safe for both reads and writes. */
	session->limit = le32dec(packet + 96) < le32dec(packet + 100) ?
	    le32dec(packet + 96) :
	    le32dec(packet + 100);
	CHECK(session->limit >= 4096 && session->credits);
	session->multi = session->dialect >= 2 && (le32dec(packet + 88) & 4);
	session->leases = session->dialect >= 2 && (le32dec(packet + 88) & 2);
	if (session->dialect == 5) {
		/*
		 * Offsets start at the SMB2 header. DataLength excludes the
		 * context header and padding. Track the hash and cipher
		 * independently so that an unknown context cannot stand in for
		 * either required response.
		 */
		diag->stage = "NEGOTIATE.contexts";
		unsigned pos = le32dec(packet + 124), seen = 0;
		for (int i = 0; i < le16dec(packet + 70); ++i) {
			CHECK(pos >= 128 && pos <= (unsigned)reply_bytes - 8);
			unsigned id = le16dec(packet + pos),
				 len = le16dec(packet + pos + 2);
			CHECK(len <= (unsigned)reply_bytes - pos - 8);
			if (id == 1 || id == 2) {
				CHECK(len >= (id == 1 ? 6u : 4u) &&
				    le16dec(packet + pos + 8) == 1);
				unsigned selected =
				    le16dec(packet + pos + (id == 1 ? 12 : 10));
				CHECK(selected == 1 ||
				    (id == 2 && selected == 2));
				if (id == 2)
					session->gcm = (selected == 2);
				seen |= id;
			}
			pos += (len + 15) & ~7u;
		}
		if (seen != 3) {
			diag->stage = (seen & 1) ? "NEGOTIATE.missing_cipher" :
						   "NEGOTIATE.missing_preauth";
			return -1;
		}
	} else if (session->seal)
		CHECK(le32dec(packet + 88) & 0x40);
	return 0;
}

/*
 * Two SESSION_SETUP exchanges carry the negotiate token and then the
 * authenticate token. The first reply assigns the session identifier
 * and supplies the challenge. The second must complete authentication.
 * The same optional preauthentication state spans both exchanges.
 */
static int
login_session(struct socket *socket, const char *user,
    const uint8_t *response_key, struct xs_session *session, uint8_t *packet,
    uint8_t *token, uint8_t *key, unsigned offer, struct xs_diagnostic *diag)
{
	uint8_t state[64] = { 0 }, type1[40] = { 0 };
	uint8_t *hash = session->dialect == 5 ? state : NULL;
	xs_begin(diag, "NEGOTIATE");
	int result = negotiate(socket, packet, hash, session, offer, diag);
	if (result)
		return result;
	/* Only the negotiated 3.1.1 session uses the transcript. */
	if (session->dialect != 5)
		hash = NULL;
	memcpy(type1, "NTLMSSP", 7);
	le32enc(type1 + 8, 1);
	le32enc(type1 + 12, 0xa2888205);
	type1[32] = 10;
	le16enc(type1 + 34, 19041);
	type1[39] = 15;
	memcpy(token, type1, 40);
	int length = 40;
	for (int step = 0; step < 2; ++step) {
		xs_begin(diag,
		    step ? "SESSION_SETUP.authenticate" :
			   "SESSION_SETUP.challenge");
		length = wrap_spnego(token, length, !step);
		init_login_header(packet, session, 1);
		int size;
		if (session->dialect) {
			le16enc(packet + 64, 25);
			packet[67] = 3;
			le16enc(packet + 76, 88);
			le16enc(packet + 78, length);
			memcpy(packet + 88, token, length);
			size = 88 + length;
		} else {
			packet[32] = 12;
			packet[33] = 255;
			le16enc(packet + 37, 65535);
			le16enc(packet + 39, 2);
			le16enc(packet + 41, 1);
			le16enc(packet + 47, length);
			le32enc(packet + 53, 0x8000c05c);
			memcpy(packet + 59, token, length);
			size = ((59 + length + 1) & ~1) + 4;
			le16enc(packet + 57, size - 59);
		}
		int reply_bytes = exchange_login_packet(
		    socket, packet, size, hash, step, diag);
		CHECK(reply_bytes >= (session->dialect ? 72 : 43));
		uint32_t status = le32dec(packet + (session->dialect ? 8 : 5));
		CHECK(status == (step ? 0 : 0xc0000016u));
		if (session->dialect) {
			/*
			 * Charge one credit per setup and add the response
			 * grant. At least one credit must remain for the next
			 * command on this connection.
			 */
			CHECK(session->credits > 0);
			session->credits += le16dec(packet + 14);
			CHECK(
			    session->credits > 1 && le16dec(packet + 64) == 9);
			--session->credits;
			session->sid = le64dec(packet + 40);
		} else
			session->sid = le16dec(packet + 28);
		if (!step) {
			/*
			 * Restrict the NTLM search to the declared security
			 * buffer. Bound the raw challenge through the end of
			 * TargetInfo so that the MIC does not include trailing
			 * bytes from the SPNEGO envelope.
			 */
			diag->stage = "SESSION_SETUP.spnego";
			unsigned token_offset =
			    session->dialect ? le16dec(packet + 68) : 43;
			unsigned bytes =
			    le16dec(packet + (session->dialect ? 70 : 39));
			CHECK(token_offset <= (unsigned)reply_bytes &&
			    bytes <= (unsigned)reply_bytes - token_offset);
			unsigned end = token_offset + bytes;
			while (token_offset + 48 <= end &&
			    memcmp(packet + token_offset, "NTLMSSP\0", 8))
				token_offset++;
			CHECK(token_offset + 48 <= end);
			const uint8_t *challenge = packet + token_offset;
			unsigned extent = le32dec(challenge + 44);
			CHECK(extent <= end - token_offset &&
			    le16dec(challenge + 40) <=
				end - token_offset - extent);
			diag->stage = "SESSION_SETUP.ntlm";
			length = build_ntlm_authenticate(token, type1,
			    challenge, extent + le16dec(challenge + 40), user,
			    response_key, key, token + 8192, diag);
			CHECK(length > 0);
		} else {
			/*
			 * Reject guest or null sessions. In the SMB 3.0 key
			 * contexts, ServerIn refers to client transmit and
			 * ServerOut to client receive. The fixed context
			 * lengths include the terminating zero byte.
			 */
			diag->stage = "SESSION_SETUP.guest_or_null";
			CHECK(!(le16dec(packet + (session->dialect ? 66 : 37)) &
			    3));
			diag->stage = "SESSION_SETUP.keys";
			if (hash) {
				CHECK(!derive_session_key(session->sign, key,
				    "SMBSigningKey", hash, 64));
				CHECK(!derive_session_key(session->tx, key,
				    "SMBC2SCipherKey", hash, 64));
				CHECK(!derive_session_key(session->rx, key,
				    "SMBS2CCipherKey", hash, 64));
			} else if (session->seal) {
				CHECK(!derive_session_key(session->sign, key,
				    "SMB2AESCMAC", "SmbSign", 8));
				CHECK(!derive_session_key(session->tx, key,
				    "SMB2AESCCM", "ServerIn ", 10));
				CHECK(!derive_session_key(session->rx, key,
				    "SMB2AESCCM", "ServerOut", 10));
			} else
				memcpy(session->sign, key, 16);
			if (session->dialect &&
			    verify_setup_signature(
				session, packet, reply_bytes)) {
				diag->stage = "SESSION_SETUP.signature";
				diag->unverified = 1;
				return -1;
			}
			/* Keep the server encryption requirement until policy
			 * is applied after authenticated SESSION_SETUP. */
			if (session->seal && (le16dec(packet + 66) & 4))
				session->seal = 2;
		}
	}
	return 0;
}

/* A fresh negotiation gets a clean transcript. Only the client instance
 * and the pinned identity survive a session change. */
int
xs_login(struct socket *so, struct xs_session *session,
    const struct xs_bootstrap *config, unsigned offer, bool legacy,
    struct xs_diagnostic *diag)
{
	uint8_t key[16] = { 0 };
	for (unsigned i = 0; i < 6; i++)
		if (offer & (1u << i))
			session->dialect = i;
	if (legacy)
		session->dialect = 0;
	session->seal = session->dialect >= 3;
	session->local = config->local;
	session->mode = config->mode;
	strlcpy(session->unc, config->unc, sizeof(session->unc));
	uint8_t *work = malloc(SPACE + 24576, M_TEMP, M_WAITOK | M_ZERO);
	int result = login_session(so, config->identity, config->response_key,
	    session, work, work + SPACE, key, offer, diag);
	if (!result && session->dialect >= 3 && config->protection == XS_SIGN) {
		if (session->seal == 2) {
			diag->stage = "SESSION_SETUP.encryption_required";
			result = -1;
		} else
			session->seal = 0;
	} else if (session->seal)
		session->seal = 1;
	explicit_bzero(key, sizeof(key));
	explicit_bzero(work, SPACE + 24576);
	free(work, M_TEMP);
	return result;
}
