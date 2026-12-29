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

#define CHECK(test) do { if (!(test)) return -1; } while (0)
#define SPACE 65536
#define NEGOTIATE_EOF (-2)
#define NEGOTIATE_SEND_FAILED (-3)

static const uint16_t dialects[] = { 0, 0x202, 0x210, 0x300, 0x302, 0x311 };

static int
io_all(struct socket *so, uint8_t *buf, size_t n, int send_data)
{
	struct iovec iov = { buf, n };
	struct uio u = { .uio_iov = &iov, .uio_iovcnt = 1,
	    .uio_resid = n, .uio_segflg = UIO_SYSSPACE,
	    .uio_rw = send_data ? UIO_WRITE : UIO_READ, .uio_td = curthread };
	while (u.uio_resid) {
		ssize_t before = u.uio_resid;
		int flags = 0;
		int e = send_data ? sosend(so, NULL, &u, NULL, NULL, MSG_NOSIGNAL, curthread) :
		    soreceive(so, NULL, &u, NULL, NULL, &flags);
		if (e || u.uio_resid >= before)
			return -1;
	}
	return 0;
}

static int
preauth(uint8_t *hash, const uint8_t *buf, size_t n)
{
	SHA512_CTX ctx;
	SHA512_Init(&ctx);
	SHA512_Update(&ctx, hash, 64);
	SHA512_Update(&ctx, buf, n);
	SHA512_Final(hash, &ctx);
	return 1;
}

/* Both HMAC applications use a 16-byte key and a 64-byte hash block.
 * Use the FreeBSD digest implementations for both passes. */
static void
auth_mac(bool sha, const uint8_t *key, const void *buf, size_t n, uint8_t *out)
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
			SHA256_Update(&ctx, pass ? inner : buf, pass ? 32 : n);
			SHA256_Final(pass ? out : inner, &ctx);
		} else {
			MD5_CTX ctx;
			MD5Init(&ctx);
			MD5Update(&ctx, pad, sizeof(pad));
			MD5Update(&ctx, pass ? inner : buf, pass ? 16 : n);
			MD5Final(pass ? out : inner, &ctx);
		}
	}
	explicit_bzero(pad, sizeof(pad));
	explicit_bzero(inner, sizeof(inner));
}

static int
mac16(const uint8_t *key, const void *buf, size_t n, uint8_t *out)
{
	auth_mac(false, key, buf, n, out);
	return 1;
}

/* RFC 4493 subkey doubling for the final AES-CMAC block. */
static void
cmac_double(uint8_t k[16])
{
	unsigned carry = 0;
	for (int i = 15; i >= 0; --i) {
		unsigned v = (k[i] << 1) | carry;
		k[i] = v;
		carry = v >> 8;
	}
	k[15] ^= (uint8_t)(0u - carry) & 0x87;
}

/* SMB3 session setup and signed plaintext records use AES-CMAC. */
void
xs_cmac(const uint8_t *key, const uint8_t *p, size_t n, uint8_t out[16])
{
	rijndael_ctx ctx;
	uint8_t k[16] = {0}, block[16] = {0};
	rijndael_set_key(&ctx, key, 128);
	rijndael_encrypt(&ctx, block, k);
	cmac_double(k);
	while (n > 16) {
		for (unsigned i = 0; i < 16; ++i)
			block[i] ^= p[i];
		rijndael_encrypt(&ctx, block, block);
		p += 16;
		n -= 16;
	}
	if (n < 16) {
		cmac_double(k);
		block[n] ^= 0x80;
	}
	for (unsigned i = 0; i < 16; ++i)
		block[i] ^= k[i] ^ (i < n ? p[i] : 0);
	rijndael_encrypt(&ctx, block, out);
	explicit_bzero(&ctx, sizeof(ctx));
	explicit_bzero(k, sizeof(k));
	explicit_bzero(block, sizeof(block));
}

static int
exchange(struct socket *fd, uint8_t *b, int size, uint8_t *hash, int last,
    struct xs_diagnostic *diag)
{
	uint8_t h[4] = { 0, 0, size >> 8, size };
	unsigned cmd = b[0] == 255 ? b[4] : le16dec(b + 12);
	int modern = b[0] != 255;
	uint64_t mid = modern ? le64dec(b + 24) : le16dec(b + 30);
	CHECK(size <= 65535 && (!hash || preauth(hash, b, size)));
	/* A restarting peer can reset TCP between the prefix and payload.
	 * Retrying this case is safe only before SESSION_SETUP. Keep it
	 * distinct from an EOF so it cannot trigger a dialect downgrade. */
	int negotiating = (modern && cmd == 0) || (!modern && cmd == 0x72);
	if (io_all(fd, h, 4, 1) || io_all(fd, b, size, 1))
		return negotiating ? NEGOTIATE_SEND_FAILED : -1;
	/* Only an empty negotiation reply is eligible for a legacy probe.
	 * A partial frame is always a terminal protocol error. */
	if (io_all(fd, h, 1, 0))
		return negotiating ? NEGOTIATE_EOF : -1;
	CHECK(!io_all(fd, h + 1, 3, 0));
	int n = h[2] * 256 + h[3];
	CHECK(
	    !h[0] && !h[1] && n >= (modern ? 64 : 32) && !io_all(fd, b, n, 0));
	if (modern) {
		CHECK(!memcmp(b, "\xfeSMB", 4) && le16dec(b + 4) == 64 &&
		    le16dec(b + 12) == cmd && le64dec(b + 24) == mid &&
		    !le32dec(b + 20) && (le32dec(b + 16) & 1));
	} else {
		CHECK(!memcmp(b, "\xffSMB", 4) && b[4] == cmd &&
		    le16dec(b + 30) == mid);
	}
	xs_record_status(diag, b, modern);
	/*
	 * The key derivation transcript ends with the final setup request.
	 * Validate the final response signature separately once keys exist.
	 */
	CHECK(!hash || last || preauth(hash, b, n));
	return n;
}

/* DER length prefix, bounded to the small authentication tokens below. */
static size_t
wrap(uint8_t *data, size_t size, uint8_t tag)
{
	unsigned h = size < 128 ? 2 : (size < 256 ? 3 : 4);
	memmove(data + h, data, size);
	data[0] = tag;
	if (h > 2)
		data[1] = 0x80 | (h - 2);
	if (h == 4)
		data[2] = size >> 8;
	data[h - 1] = size;
	return h + size;
}

/*
 * Build the token from the inside out. NegTokenInit includes the
 * mechanism list and the outer GSS wrapper. The continuation carries
 * only NegTokenResp. Callers must reserve space for all DER prefixes.
 */
static int
spnego(uint8_t *p, int n, int initial)
{
	static const uint8_t mechanisms[] = { 0xa0, 14, 0x30, 12, 6, 10, 0x2b,
		6, 1, 4, 1, 0x82, 0x37, 2, 2, 10 };
	static const uint8_t oid[] = { 6, 6, 0x2b, 6, 1, 5, 5, 2 };
	n = wrap(p, wrap(p, n, 4), 0xa2);
	if (initial) {
		memmove(p + sizeof(mechanisms), p, n);
		memcpy(p, mechanisms, sizeof(mechanisms));
		n += sizeof(mechanisms);
	}
	n = wrap(p, wrap(p, n, 0x30), initial ? 0xa0 : 0xa1);
	if (!initial)
		return n;
	memmove(p + sizeof(oid), p, n);
	memcpy(p, oid, sizeof(oid));
	return wrap(p, n + sizeof(oid), 0x60);
}

/*
 * An NTLM security buffer holds length, allocated length and byte
 * offset from the NTLM message start. Neither length counts characters.
 */
static void
field(uint8_t *p, int length, int offset)
{
	le16enc(p, length);
	le16enc(p + 2, length);
	le32enc(p + 4, offset);
}

/*
 * Consume the raw NTLM challenge and construct an unwrapped Type 3
 * message in out. Return its byte length and supply the session key
 * through key. The caller retains the original Type 1 bytes for the MIC.
 */
static int
proof(uint8_t *out, const uint8_t *type1, const uint8_t *c, size_t len,
    const char *identity, const uint8_t *response_key, uint8_t *key, uint8_t *tmp,
    struct xs_diagnostic *diag)
{
	uint8_t user[512], domain[512];
	uint8_t digest[16];
	const char *sep = strchr(identity, '\\');
	const char *name = sep ? sep + 1 : identity;
	int dn = sep ? (int)(sep - identity) : 0;
	int un = strlen(name);
	CHECK(len >= 48 && le32dec(c + 8) == 2 && strlen(identity) < 255 &&
	    un);
	for (const unsigned char *p = (const unsigned char *)identity; *p; ++p)
		CHECK(*p < 128);
	uint32_t flags = le32dec(c + 20);
	CHECK((flags & 0x00880201) == 0x00880201);
	/*
	 * TargetInfo is a sequence of typed, length-prefixed values.
	 * Check the entire descriptor before following the offset, then
	 * bound each value by the remaining bytes in this sequence.
	 */
	unsigned info_n = le16dec(c + 40), off = le32dec(c + 44);
	CHECK(info_n >= 4 && info_n <= 4096 && off >= 48 && off <= len &&
	    info_n <= len - off);
	const uint8_t *av = c + off;
	uint64_t stamp = 0;
	enum xs_time_source source = xs_ntlm_time(av, info_n, &stamp);
	if (source == XS_TIME_INVALID) {
		diag->stage = "SESSION_SETUP.ntlm.target_info";
		return -1;
	}
	if (source == XS_TIME_LOCAL) {
		struct timespec now;

		getnanotime(&now);
		stamp = xs_ntlm_filetime(now.tv_sec, now.tv_nsec);
	}
	for (int i = 0; i < un; i++)
		le16enc(user + 2 * i, name[i]);
	for (int i = 0; i < dn; i++)
		le16enc(domain + 2 * i, identity[i]);
	/*
	 * Reuse the scratch buffer for the server challenge followed by the
	 * client response blob. The challenge participates in the calculation
	 * but is omitted when copying the blob into the outgoing token.
	 */
	memset(tmp, 0, 16384);
	memcpy(tmp, c + 24, 8);
	tmp[8] = tmp[9] = 1;
	le64enc(tmp + 16, stamp);
	arc4random_buf(tmp + 24, 8);
	memcpy(tmp + 36, av, info_n - 4);
	/* Include the MIC-present AV pair, EOL and Reserved4. */
	unsigned pos = 36 + info_n - 4;
	le16enc(tmp + pos, 6);
	le16enc(tmp + pos + 2, 4);
	le32enc(tmp + pos + 4, 2);
	size_t total = pos + 16;
	CHECK(mac16(response_key, tmp, total, digest));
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
	field(out + 28, 2 * dn, cursor);
	memcpy(out + cursor, domain, 2 * dn);
	cursor += 2 * dn;
	field(out + 36, 2 * un, cursor);
	memcpy(out + cursor, user, 2 * un);
	cursor += 2 * un;
	field(out + 44, 0, cursor);
	unsigned lm_len = source == XS_TIME_SERVER ? 24 : 0;
	field(out + 12, lm_len, cursor);
	cursor += lm_len;
	field(out + 20, total + 8, cursor);
	memcpy(out + cursor, digest, 16);
	memcpy(out + cursor + 16, tmp + 8, total - 8);
	cursor += total + 8;
	field(out + 52, 0, cursor);
	le32enc(out + 60, flags & le32dec(type1 + 12));
	memcpy(out + 64, type1 + 32, 8);
	/*
	 * Compute the MIC over the three raw NTLM messages in order, while
	 * the outgoing MIC slot is still zero. Exclude all SPNEGO wrappers.
	 */
	CHECK(40 + len + cursor < 16384);
	memcpy(tmp, type1, 40);
	memcpy(tmp + 40, c, len);
	memcpy(tmp + 40 + len, out, cursor);
	CHECK(mac16(key, tmp, 40 + len + cursor, out + 72));
	explicit_bzero(tmp, 16384);
	return cursor;
}

/* SP800-108 counter KDF, 128-bit negotiated keys only. */
static int
derive(uint8_t *dst, const uint8_t *key, const char *label, const void *context,
    int n)
{
	uint8_t input[128] = { 0, 0, 0, 1 }, tmp[32];
	/*
	 * The counter and the requested key length in bits are big-endian.
	 * The zero-filled gap includes the label terminator and the KDF
	 * separator. Context lengths are supplied by the dialect-specific
	 * caller.
	 */
	int p = 4 + strlen(label) + 2;
	memcpy(input + 4, label, strlen(label));
	memcpy(input + p, context, n);
	input[p + n + 3] = 128;
	auth_mac(true, key, input, p + n + 4, tmp);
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
validate(struct xs_session *s, uint8_t *b, int n)
{
	uint8_t signature[16], result[32];
	CHECK(le32dec(b + 16) & 8);
	memcpy(signature, b + 48, 16);
	memset(b + 48, 0, 16);
	if (s->seal)
		xs_cmac(s->sign, b, n, result);
	else
		auth_mac(true, s->sign, b, n, result);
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
prefix(uint8_t *b, struct xs_session *s, int setup)
{
	memset(b, 0, SPACE);
	if (s->dialect) {
		memcpy(b, "\xfeSMB", 4);
		le16enc(b + 4, 64);
		le16enc(b + 12, setup);
		if (setup && s->multi)
			le16enc(b + 6, 1);
		le16enc(b + 14, 16);
		le64enc(b + 24, s->mid++);
		le64enc(b + 40, s->sid);
	} else {
		memcpy(b, "\xffSMB", 4);
		b[4] = setup ? 0x73 : 0x72;
		b[9] = 0x18;
		le16enc(b + 10, 0xc805);
		le16enc(b + 26, 1);
		le16enc(b + 28, s->sid);
		le16enc(b + 30, s->mid++);
	}
}

/*
 * Offer the allowed modern dialects in one request. Keep the selected transport
 * capabilities and the server limits with the session so the kernel can bound
 * later requests without negotiating again.
 */
static int
negotiate(
    struct socket *fd, uint8_t *b, uint8_t *hash, struct xs_session *s, unsigned offer,
    struct xs_diagnostic *diag)
{
	prefix(b, s, 0);
	if (!s->dialect) {
		/* A reset alone does not establish that the peer is legacy.
		 * Include modern markers on that retry. exchange() requires
		 * a genuine SMB1 selection before any login is attempted. */
		static const char nt1[] = "\002NT LM 0.12";
		static const char smb2[] = "\002SMB 2.002";
		static const char wildcard[] = "\002SMB 2.???";
		unsigned bytes = sizeof(nt1);
		memcpy(b + 35, nt1, bytes);
		if (offer & 2) {
			memcpy(b + 35 + bytes, smb2, sizeof(smb2));
			bytes += sizeof(smb2);
		}
		if (offer & ~3u) {
			memcpy(b + 35 + bytes, wildcard, sizeof(wildcard));
			bytes += sizeof(wildcard);
		}
		le16enc(b + 33, bytes);
		int n = exchange(fd, b, 35 + bytes, NULL, 0, diag);
		if (n == NEGOTIATE_SEND_FAILED)
			return XS_SEND_FAILED;
		if (n == NEGOTIATE_EOF)
			return XS_NO_REPLY;
		CHECK(n >= 69 && !le32dec(b + 5) && b[32] == 17 &&
		    !le16dec(b + 33));
		CHECK((b[35] & 0x0b) == 0x0b &&
		    (le32dec(b + 52) & 0x80000004) == 0x80000004);
		s->limit = le32dec(b + 40);
		CHECK(s->limit >= 4096);
		return 0;
	}
	le16enc(b + 64, 36);
	le16enc(b + 68, 3);
	if (s->seal)
		le32enc(b + 72, 0x56);
	else if (s->dialect == 2)
		le32enc(b + 72, 6); /* Leasing and multi-credit I/O. */
	if (s->dialect >= 2)
		memcpy(b + 76, s->instance, 16);

	unsigned count = 0;
	for (unsigned i = 1; i < 6; i++) {
		if (offer & (1u << i))
			le16enc(b + 100 + 2 * count++, dialects[i]);
	}
	le16enc(b + 66, count);
	unsigned size = 100 + 2 * count;
	if (hash) {
		/* Contexts follow the variable-length list on an eight-byte
		 * boundary. prefix() already cleared the alignment padding. */
		size = (size + 7) & ~7u;
		uint8_t *ctx = b + size;
		le32enc(b + 92, size);
		le16enc(b + 96, 2);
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
	int n = exchange(fd, b, size, hash, 0, diag);
	if (n == NEGOTIATE_SEND_FAILED)
		return XS_SEND_FAILED;
	if (n == NEGOTIATE_EOF)
		return XS_NO_REPLY;
	if (n >= 72 && le32dec(b + 8) == 0xc00000bb && le16dec(b + 64) == 9 &&
	    le32dec(b + 68) <= (unsigned)n - 72)
		return XS_NO_MODERN;
	CHECK(n >= 128 && !le32dec(b + 8) && le16dec(b + 64) == 65 &&
	    (le16dec(b + 66) & 1));

	/* Reject unknown and excluded selections before sending credentials. */
	unsigned selected_index = 1;
	while (
	    selected_index < 6 && dialects[selected_index] != le16dec(b + 68))
		selected_index++;
	CHECK(selected_index < 6 && (offer & (1u << selected_index)));
	s->dialect = selected_index;
	s->seal = selected_index >= 3;
	s->persistent_cap = s->seal && (le32dec(b + 88) & 0x10);
	s->credits = le16dec(b + 14);
	s->max_transact = le32dec(b + 92);
	s->max_read = le32dec(b + 96);
	s->max_write = le32dec(b + 100);
	/* One common ceiling is safe for both reads and writes. */
	s->limit = le32dec(b + 96) < le32dec(b + 100) ? le32dec(b + 96) :
							le32dec(b + 100);
	CHECK(s->limit >= 4096 && s->credits);
	s->multi = s->dialect >= 2 && (le32dec(b + 88) & 4);
	s->leases = s->dialect >= 2 && (le32dec(b + 88) & 2);
	if (s->dialect == 5) {
		/*
		 * Offsets start at the SMB2 header. DataLength excludes the
		 * context header and padding. Track the hash and cipher
		 * independently so that an unknown context cannot stand in for
		 * either required response.
		 */
		diag->stage = "NEGOTIATE.contexts";
		unsigned pos = le32dec(b + 124), seen = 0;
		for (int i = 0; i < le16dec(b + 70); ++i) {
			CHECK(pos >= 128 && pos <= (unsigned)n - 8);
			unsigned id = le16dec(b + pos),
				 len = le16dec(b + pos + 2);
			CHECK(len <= (unsigned)n - pos - 8);
			if (id == 1 || id == 2) {
				CHECK(len >= (id == 1 ? 6u : 4u) &&
				    le16dec(b + pos + 8) == 1);
				unsigned selected =
				    le16dec(b + pos + (id == 1 ? 12 : 10));
				CHECK(selected == 1 ||
				    (id == 2 && selected == 2));
				if (id == 2)
					s->gcm = (selected == 2);
				seen |= id;
			}
			pos += (len + 15) & ~7u;
		}
		if (seen != 3) {
			diag->stage = (seen & 1) ? "NEGOTIATE.missing_cipher" :
			    "NEGOTIATE.missing_preauth";
			return -1;
		}
	} else if (s->seal)
		CHECK(le32dec(b + 88) & 0x40);
	return 0;
}

/*
 * Two SESSION_SETUP exchanges carry the negotiate token and then the
 * authenticate token. The first reply assigns the session identifier
 * and supplies the challenge. The second must complete authentication.
 * The same optional preauthentication state spans both exchanges.
 */
static int
login_session(struct socket *fd, const char *user, const uint8_t *response_key,
    struct xs_session *s, uint8_t *b, uint8_t *token, uint8_t *key,
    unsigned offer, struct xs_diagnostic *diag)
{
	uint8_t state[64] = { 0 }, type1[40] = { 0 };
	uint8_t *hash = s->dialect == 5 ? state : NULL;
	xs_begin(diag, "NEGOTIATE");
	int result = negotiate(fd, b, hash, s, offer, diag);
	if (result)
		return result;
	/* Only the negotiated 3.1.1 session uses the transcript. */
	if (s->dialect != 5)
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
		xs_begin(diag, step ? "SESSION_SETUP.authenticate" :
		    "SESSION_SETUP.challenge");
		length = spnego(token, length, !step);
		prefix(b, s, 1);
		int size;
		if (s->dialect) {
			le16enc(b + 64, 25);
			b[67] = 3;
			le16enc(b + 76, 88);
			le16enc(b + 78, length);
			memcpy(b + 88, token, length);
			size = 88 + length;
		} else {
			b[32] = 12;
			b[33] = 255;
			le16enc(b + 37, 65535);
			le16enc(b + 39, 2);
			le16enc(b + 41, 1);
			le16enc(b + 47, length);
			le32enc(b + 53, 0x8000c05c);
			memcpy(b + 59, token, length);
			size = ((59 + length + 1) & ~1) + 4;
			le16enc(b + 57, size - 59);
		}
		int n = exchange(fd, b, size, hash, step, diag);
		CHECK(n >= (s->dialect ? 72 : 43));
		uint32_t status = le32dec(b + (s->dialect ? 8 : 5));
		CHECK(status == (step ? 0 : 0xc0000016u));
		if (s->dialect) {
			/*
			 * Charge one credit per setup and add the response
			 * grant. At least one credit must remain for the next
			 * command on this connection.
			 */
			CHECK(s->credits > 0);
			s->credits += le16dec(b + 14);
			CHECK(s->credits > 1 && le16dec(b + 64) == 9);
			--s->credits;
			s->sid = le64dec(b + 40);
		} else
			s->sid = le16dec(b + 28);
		if (!step) {
			/*
			 * Restrict the NTLM search to the declared security
			 * buffer. Bound the raw challenge through the end of
			 * TargetInfo so that the MIC does not include trailing
			 * bytes from the SPNEGO envelope.
			 */
			diag->stage = "SESSION_SETUP.spnego";
			unsigned off = s->dialect ? le16dec(b + 68) : 43;
			unsigned bytes = le16dec(b + (s->dialect ? 70 : 39));
			CHECK(off <= (unsigned)n && bytes <= (unsigned)n - off);
			unsigned end = off + bytes;
			while (
			    off + 48 <= end && memcmp(b + off, "NTLMSSP\0", 8))
				off++;
			CHECK(off + 48 <= end);
			const uint8_t *c = b + off;
			unsigned extent = le32dec(c + 44);
			CHECK(extent <= end - off &&
			    le16dec(c + 40) <= end - off - extent);
			diag->stage = "SESSION_SETUP.ntlm";
			length = proof(token, type1, c,
			    extent + le16dec(c + 40), user, response_key,
			    key, token + 8192, diag);
			CHECK(length > 0);
		} else {
			/*
			 * Reject guest or null sessions. In the SMB 3.0 key
			 * contexts, ServerIn refers to client transmit and
			 * ServerOut to client receive. The fixed context
			 * lengths include the terminating zero byte.
			 */
			diag->stage = "SESSION_SETUP.guest_or_null";
			CHECK(!(le16dec(b + (s->dialect ? 66 : 37)) & 3));
			diag->stage = "SESSION_SETUP.keys";
			if (hash) {
				CHECK(!derive(
				    s->sign, key, "SMBSigningKey", hash, 64));
				CHECK(!derive(
				    s->tx, key, "SMBC2SCipherKey", hash, 64));
				CHECK(!derive(
				    s->rx, key, "SMBS2CCipherKey", hash, 64));
			} else if (s->seal) {
				CHECK(!derive(
				    s->sign, key, "SMB2AESCMAC", "SmbSign", 8));
				CHECK(!derive(
				    s->tx, key, "SMB2AESCCM", "ServerIn ", 10));
				CHECK(!derive(
				    s->rx, key, "SMB2AESCCM", "ServerOut", 10));
			} else
				memcpy(s->sign, key, 16);
			if (s->dialect && validate(s, b, n)) {
				diag->stage = "SESSION_SETUP.signature";
				diag->unverified = 1;
				return -1;
			}
			/* Keep the server encryption requirement until policy
			 * is applied after authenticated SESSION_SETUP. */
			if (s->seal && (le16dec(b + 66) & 4))
				s->seal = 2;
		}
	}
	return 0;
}

/* A fresh negotiation gets a clean transcript. Only the client instance
 * and the pinned identity survive a session change. */
int
xs_login(struct socket *so, struct xs_session *s, const struct xs_bootstrap *b,
    unsigned offer, bool legacy, struct xs_diagnostic *diag)
{
	uint8_t key[16] = {0};
	for (unsigned i = 0; i < 6; i++)
		if (offer & (1u << i))
			s->dialect = i;
	if (legacy)
		s->dialect = 0;
	s->seal = s->dialect >= 3;
	s->local = b->local;
	s->mode = b->mode;
	strlcpy(s->unc, b->unc, sizeof(s->unc));
	uint8_t *work = malloc(SPACE + 24576, M_TEMP, M_WAITOK | M_ZERO);
	int result = login_session(so, b->identity, b->response_key, s, work,
	    work + SPACE, key, offer, diag);
	if (!result && s->dialect >= 3 && b->protection == XS_SIGN) {
		if (s->seal == 2) {
			diag->stage = "SESSION_SETUP.encryption_required";
			result = -1;
		} else
			s->seal = 0;
	} else if (s->seal)
		s->seal = 1;
	explicit_bzero(key, sizeof(key));
	explicit_bzero(work, SPACE + 24576);
	free(work, M_TEMP);
	return result;
}
