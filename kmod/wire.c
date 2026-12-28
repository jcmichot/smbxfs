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
x_utf16(uint8_t *dst, const unsigned char *s)
{
	int n = 0;
	while (*s) {
		uint32_t c = *s++, min = 0;
		int extra = 0;
		if (c >= 0xf0 && c <= 0xf4) {
			extra = 3;
			min = 65536;
			c &= 7;
		} else if (c >= 0xe0 && c < 0xf0) {
			extra = 2;
			min = 2048;
			c &= 15;
		} else if (c >= 0xc2 && c < 0xe0) {
			extra = 1;
			min = 128;
			c &= 31;
		} else if (c >= 128)
			return -EILSEQ;
		while (extra--) {
			if ((*s & 0xc0) != 0x80)
				return -EILSEQ;
			c = (c << 6) | (*s++ & 63);
		}
		if (c < min || c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff))
			return -EILSEQ;
		if (n > X_MAX - 128)
			return -ENAMETOOLONG;
		if (c >= 65536) {
			c -= 65536;
			le16enc(dst + n, 0xd800 | (c >> 10));
			n += 2;
			c = 0xdc00 | (c & 1023);
		}
		le16enc(dst + n, c);
		n += 2;
	}
	return n;
}

/*
 * Encode NT_CREATE_ANDX or CREATE. The access argument is a FILE_* mask.
 * Disposition 1 opens an existing path and 2 requests exclusive creation. SMB1
 * adds a terminator. SMB2 reserves one buffer byte even for the empty name
 * used to open the root.
 */
int
x_open(uint8_t *b, int legacy, const char *path, unsigned access, unsigned disp)
{
	memset(b, 0, 60);
	int n = x_utf16(b + (legacy ? 52 : 56), (const unsigned char *)path);
	if (n < 0)
		return n;
	if (legacy) {
		b[0] = 24;
		b[1] = 0xff;
		le16enc(b + 6, n);
		le32enc(b + 16, access);
		le32enc(b + 32, 7);
		le32enc(b + 36, disp);
		le32enc(b + 44, 2);
		b[48] = 3;
		le16enc(b + 49, n + 3);
		le16enc(b + 52 + n, 0);
		return 54 + n;
	}
	le16enc(b, 57);
	le32enc(b + 4, 2);
	le32enc(b + 24, access);
	le32enc(b + 32, 7);
	le32enc(b + 36, disp);
	le16enc(b + 44, 120);
	le16enc(b + 46, n);
	return 56 + (n ? n : 1);
}

/*
 * Decode the fixed CREATE response before examining any optional contexts.
 * Reject a length outside the range of signed off_t.
 */
int
x_opened(const uint8_t *b, size_t n, int legacy, struct xhandle *f)
{
	memset(f, 0, sizeof(*f));
	if (legacy) {
		if (n < 71 || b[0] < 34)
			return EPROTO;
		memcpy(f->id, b + 6, 2);
		f->size = le64dec(b + 56);
		f->modified = le64dec(b + 28);
		f->attrs = le32dec(b + 44);
	} else {
		if (n < 88 || le16dec(b) != 89)
			return EPROTO;
		memcpy(f->id, b + 64, 16);
		f->size = le64dec(b + 48);
		f->modified = le64dec(b + 24);
		f->attrs = le32dec(b + 56);
	}
	return f->size >> 63 ? EOVERFLOW : 0;
}

/*
 * Return the request prefix length. WRITE carries exactly count bytes after
 * the prefix, either inline or in an mbuf chain. The SMB2 data offset of 112
 * includes its 64-byte header. Both dialect families request write-through.
 */
int
x_io(uint8_t *b, int legacy, const struct xhandle *f, int wr, uint64_t off,
    unsigned count)
{
	if (!count || count > (legacy ? X_CHUNK : XS_MAX_IO))
		return -EINVAL;
	memset(b, 0, 64);
	if (legacy) {
		b[0] = wr ? 14 : 12;
		b[1] = 0xff;
		memcpy(b + 5, f->id, 2);
		le32enc(b + 7, off);
		if (!wr) {
			le16enc(b + 11, count);
			le32enc(b + 21, off >> 32);
			return 27;
		}
		le16enc(b + 15, 1); /* write through */
		le16enc(b + 21, count);
		le16enc(b + 23, 64);
		le32enc(b + 25, off >> 32);
		le16enc(b + 29, count + 1);
		return 32;
	}
	le16enc(b, 49);
	le32enc(b + 4, count);
	le64enc(b + 8, off);
	memcpy(b + 16, f->id, 16);
	if (wr) {
		le16enc(b + 2, 112);
		le32enc(b + 44, 1);
	}
	return wr ? 48 : 49;
}

/*
 * Translate a READ data offset from header-relative to body-relative. Check
 * the returned count against the request and actual body before the caller
 * copies any bytes. A short transfer is reported to the caller, which decides
 * whether it denotes EOF or a failed write.
 */
int
x_done(const uint8_t *b, size_t n, int legacy, int wr, unsigned requested,
    unsigned *start)
{
	unsigned count, off = 0;
	if (legacy) {
		if (n < (wr ? 15u : 27u) || b[0] != (wr ? 6 : 12))
			return -EPROTO;
		count = le16dec(b + (wr ? 5 : 11));
		if (!wr) {
			off = le16dec(b + 13);
			if (off < 59 || le16dec(b + 15))
				return -EPROTO;
			off -= 32;
		}
	} else {
		if (n < 16 || le16dec(b) != 17)
			return -EPROTO;
		count = le32dec(b + 4);
		if (!wr) {
			if (b[2] < 80)
				return -EPROTO;
			off = b[2] - 64;
		}
	}
	if (count > requested || (!wr && (off > n || count > n - off)))
		return -EPROTO;
	*start = off;
	return (int)count;
}

/*
 * CLOSE identifies the server open by its opaque ID. A related SMB2 command
 * can supply the all-ones placeholder for the preceding CREATE.
 */
int
x_close(uint8_t *b, int legacy, const struct xhandle *f)
{
	memset(b, 0, 24);
	if (legacy) {
		b[0] = 3;
		memcpy(b + 1, f->id, 2);
		le32enc(b + 3, 0xffffffff);
		return 9;
	}
	le16enc(b, 24);
	memcpy(b + 8, f->id, 16);
	return 24;
}

/*
 * Append the v1 RqLs context at an eight-byte boundary. CREATE uses a
 * header-relative offset while the name and data offsets are relative to the
 * context itself. Zero the padding because it participates in signing.
 */
int
x_lease(uint8_t *b, int n, const uint8_t *key)
{
	if (n < 57 || n > X_MAX - 64)
		return -EINVAL;
	int pos = (n + 7) & ~7;
	uint8_t *c = b + pos;
	memset(b + n, 0, pos - n + 56);
	b[3] = 0xff;
	le32enc(b + 48, pos + 64);
	le32enc(b + 52, 56);
	le16enc(c + 4, 16);
	le16enc(c + 6, 4);
	le16enc(c + 10, 24);
	le32enc(c + 12, 32);
	memcpy(c + 16, "RqLs", 4);
	memcpy(c + 24, key, 16);
	le32enc(c + 40, 1);
	return pos + 56;
}

/*
 * Only accept the exact lease key and read-only state requested by x_lease.
 * Each Next value bounds both the name and the data in that record. A
 * malformed or unfamiliar context disables reuse.
 */
int
x_granted(const uint8_t *b, size_t n, const uint8_t *key)
{
	if (n < 88 || b[2] != 0xff)
		return 0;
	uint32_t pos = le32dec(b + 80), len = le32dec(b + 84);
	if (pos < 152 || pos - 64 > n || len > n - (pos - 64))
		return 0;
	const uint8_t *c = b + pos - 64;
	while (len >= 16) {
		uint32_t next = le32dec(c);
		uint32_t limit = next ? next : len;
		uint16_t name = le16dec(c + 4), data = le16dec(c + 10);
		if (limit > len || limit < 16 || (next & 7))
			return 0;
		if (name >= 16 && name + 4u <= limit && le16dec(c + 6) == 4 &&
		    !memcmp(c + name, "RqLs", 4) && data >= 16 &&
		    data + 32u <= limit && le32dec(c + 12) == 32 &&
		    !memcmp(c + data, key, 16) && le32dec(c + data + 16) == 1)
			return 1;
		if (!next)
			break;
		c += next;
		len -= next;
	}
	return 0;
}
