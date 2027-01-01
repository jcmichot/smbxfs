/* SPDX-License-Identifier: BSD-2-Clause
 * The transport supplies the protocol header. Most wire offsets start there,
 * whereas these helpers receive a pointer to the body. Nested CREATE contexts
 * use their own base for names and data.
 */
#include "x.h"

/*
 * Return the UTF-16LE byte count without a trailing NUL. The caller must bound
 * the input for its destination, allowing two output bytes per UTF-8 byte in
 * the worst case. The lower bound for each sequence length excludes overlong
 * encodings.
 */
int
x_utf16(uint8_t *dst, const unsigned char *input)
{
	int written = 0;
	while (*input) {
		/* Most path components are ASCII. Avoid the multibyte decoder
		 * for these bytes, including separators between components. */
		if (*input < 0x80) {
			if (written > X_MAX - 128)
				return -ENAMETOOLONG;
			le16enc(dst + written, *input++);
			written += 2;
			continue;
		}
		uint32_t codepoint = *input++, minimum = 0;
		int continuations = 0;
		if (codepoint >= 0xf0 && codepoint <= 0xf4) {
			continuations = 3;
			minimum = 65536;
			codepoint &= 7;
		} else if (codepoint >= 0xe0 && codepoint < 0xf0) {
			continuations = 2;
			minimum = 2048;
			codepoint &= 15;
		} else if (codepoint >= 0xc2 && codepoint < 0xe0) {
			continuations = 1;
			minimum = 128;
			codepoint &= 31;
		} else
			return -EILSEQ;
		while (continuations--) {
			if ((*input & 0xc0) != 0x80)
				return -EILSEQ;
			codepoint = (codepoint << 6) | (*input++ & 63);
		}
		if (codepoint < minimum || codepoint > 0x10ffff ||
		    (codepoint >= 0xd800 && codepoint <= 0xdfff))
			return -EILSEQ;
		if (written > X_MAX - 128)
			return -ENAMETOOLONG;
		if (codepoint >= 65536) {
			codepoint -= 65536;
			le16enc(dst + written, 0xd800 | (codepoint >> 10));
			written += 2;
			codepoint = 0xdc00 | (codepoint & 1023);
		}
		le16enc(dst + written, codepoint);
		written += 2;
	}
	return written;
}

/*
 * Encode NT_CREATE_ANDX or CREATE. The access argument is a FILE_* mask.
 * Disposition 1 opens an existing path and 2 requests exclusive creation. SMB1
 * adds a terminator. SMB2 reserves one buffer byte even for the empty name
 * used to open the root.
 */
int
x_open(uint8_t *body, int legacy, const char *path, unsigned access,
    unsigned disposition)
{
	memset(body, 0, 60);
	int name_bytes =
	    x_utf16(body + (legacy ? 52 : 56), (const unsigned char *)path);
	if (name_bytes < 0)
		return name_bytes;
	if (legacy) {
		body[0] = 24;
		body[1] = 0xff;
		le16enc(body + 6, name_bytes);
		le32enc(body + 16, access);
		le32enc(body + 32, 7);
		le32enc(body + 36, disposition);
		le32enc(body + 44, 2);
		body[48] = 3;
		le16enc(body + 49, name_bytes + 3);
		le16enc(body + 52 + name_bytes, 0);
		return 54 + name_bytes;
	}
	le16enc(body, 57);
	le32enc(body + 4, 2);
	le32enc(body + 24, access);
	le32enc(body + 32, 7);
	le32enc(body + 36, disposition);
	le16enc(body + 44, 120);
	le16enc(body + 46, name_bytes);
	return 56 + (name_bytes ? name_bytes : 1);
}

/*
 * Decode the fixed CREATE response before examining any optional contexts.
 * Reject a length outside the range of signed off_t.
 */
int
x_opened(
    const uint8_t *body, size_t body_size, int legacy, struct xhandle *handle)
{
	memset(handle, 0, sizeof(*handle));
	if (legacy) {
		if (body_size < 71 || body[0] < 34)
			return EPROTO;
		memcpy(handle->id, body + 6, 2);
		handle->size = le64dec(body + 56);
		handle->modified = le64dec(body + 28);
		handle->attrs = le32dec(body + 44);
	} else {
		if (body_size < 88 || le16dec(body) != 89)
			return EPROTO;
		memcpy(handle->id, body + 64, 16);
		handle->size = le64dec(body + 48);
		handle->modified = le64dec(body + 24);
		handle->attrs = le32dec(body + 56);
	}
	return handle->size >> 63 ? EOVERFLOW : 0;
}

/*
 * Return the request prefix length. WRITE carries exactly count bytes after
 * the prefix, either inline or in an mbuf chain. The SMB2 data offset of 112
 * includes its 64-byte header. Both dialect families request write-through.
 */
int
x_io(uint8_t *body, int legacy, const struct xhandle *handle, int writing,
    uint64_t offset, unsigned count)
{
	if (!count || count > (legacy ? X_CHUNK : XS_MAX_IO))
		return -EINVAL;
	memset(body, 0, 64);
	if (legacy) {
		body[0] = writing ? 14 : 12;
		body[1] = 0xff;
		memcpy(body + 5, handle->id, 2);
		le32enc(body + 7, offset);
		if (!writing) {
			le16enc(body + 11, count);
			le32enc(body + 21, offset >> 32);
			return 27;
		}
		le16enc(body + 15, 1); /* write through */
		le16enc(body + 21, count);
		le16enc(body + 23, 64);
		le32enc(body + 25, offset >> 32);
		le16enc(body + 29, count + 1);
		return 32;
	}
	le16enc(body, 49);
	le32enc(body + 4, count);
	le64enc(body + 8, offset);
	memcpy(body + 16, handle->id, 16);
	if (writing) {
		le16enc(body + 2, 112);
		le32enc(body + 44, 1);
	}
	return writing ? 48 : 49;
}

/*
 * Translate a READ data offset from header-relative to body-relative. Check
 * the returned count against the request and actual body before the caller
 * copies any bytes. A short transfer is reported to the caller, which decides
 * whether it denotes EOF or a failed write.
 */
int
x_done(const uint8_t *body, size_t body_size, int legacy, int writing,
    unsigned requested, unsigned *start)
{
	unsigned count, offset = 0;
	if (legacy) {
		if (body_size < (writing ? 15u : 27u) ||
		    body[0] != (writing ? 6 : 12))
			return -EPROTO;
		count = le16dec(body + (writing ? 5 : 11));
		if (!writing) {
			offset = le16dec(body + 13);
			if (offset < 59 || le16dec(body + 15))
				return -EPROTO;
			offset -= 32;
		}
	} else {
		if (body_size < 16 || le16dec(body) != 17)
			return -EPROTO;
		count = le32dec(body + 4);
		if (!writing) {
			if (body[2] < 80)
				return -EPROTO;
			offset = body[2] - 64;
		}
	}
	if (count > requested ||
	    (!writing && (offset > body_size || count > body_size - offset)))
		return -EPROTO;
	*start = offset;
	return (int)count;
}

/*
 * CLOSE identifies the server open by its opaque ID. A related SMB2 command
 * can supply the all-ones placeholder for the preceding CREATE.
 */
int
x_close(uint8_t *body, int legacy, const struct xhandle *handle)
{
	memset(body, 0, 24);
	if (legacy) {
		body[0] = 3;
		memcpy(body + 1, handle->id, 2);
		le32enc(body + 3, 0xffffffff);
		return 9;
	}
	le16enc(body, 24);
	memcpy(body + 8, handle->id, 16);
	return 24;
}

/*
 * Append the v1 RqLs context at an eight-byte boundary. CREATE uses a
 * header-relative offset while the name and data offsets are relative to the
 * context itself. Zero the padding because it participates in signing.
 */
int
x_lease(uint8_t *body, int body_size, const uint8_t *key)
{
	if (body_size < 57 || body_size > X_MAX - 64)
		return -EINVAL;
	int context_offset = (body_size + 7) & ~7;
	uint8_t *context = body + context_offset;
	memset(body + body_size, 0, context_offset - body_size + 56);
	body[3] = 0xff;
	le32enc(body + 48, context_offset + 64);
	le32enc(body + 52, 56);
	le16enc(context + 4, 16);
	le16enc(context + 6, 4);
	le16enc(context + 10, 24);
	le32enc(context + 12, 32);
	memcpy(context + 16, "RqLs", 4);
	memcpy(context + 24, key, 16);
	le32enc(context + 40, 1);
	return context_offset + 56;
}

/*
 * Only accept the exact lease key and read-only state requested by x_lease.
 * Each Next value bounds both the name and the data in that record. A
 * malformed or unfamiliar context disables reuse.
 */
int
x_granted(const uint8_t *body, size_t body_size, const uint8_t *key)
{
	if (body_size < 88 || body[2] != 0xff)
		return 0;
	uint32_t offset = le32dec(body + 80), remaining = le32dec(body + 84);
	if (offset < 152 || offset - 64 > body_size ||
	    remaining > body_size - (offset - 64))
		return 0;
	const uint8_t *context = body + offset - 64;
	while (remaining >= 16) {
		uint32_t next = le32dec(context);
		uint32_t limit = next ? next : remaining;
		uint16_t name_offset = le16dec(context + 4),
			 data_offset = le16dec(context + 10);
		if (limit > remaining || limit < 16 || (next & 7))
			return 0;
		if (name_offset >= 16 && name_offset + 4u <= limit &&
		    le16dec(context + 6) == 4 &&
		    !memcmp(context + name_offset, "RqLs", 4) &&
		    data_offset >= 16 && data_offset + 32u <= limit &&
		    le32dec(context + 12) == 32 &&
		    !memcmp(context + data_offset, key, 16) &&
		    le32dec(context + data_offset + 16) == 1)
			return 1;
		if (!next)
			break;
		context += next;
		remaining -= next;
	}
	return 0;
}
