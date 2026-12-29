/* SPDX-License-Identifier: BSD-2-Clause
 * FILE_DIRECTORY_INFORMATION has the same 64-byte prefix for both engines.
 * Convert the length-delimited UTF-16LE name to one FreeBSD dirent.
 */

/*
 * Return the UTF-8 byte length or a negative errno. Reject separators,
 * embedded NULs and unpaired surrogates. Leave a byte for the local terminator
 * even though the wire name has an explicit length.
 */
static int
local_name(const uint8_t *s, unsigned bytes, char *out, bool latin1)
{
	unsigned n = 0;
	if (!bytes || bytes % 2)
		return -EPROTO;
	for (unsigned i = 0; i < bytes; i += 2) {
		uint32_t c = le16dec(s + i);
		if (!c || c == '/' || c == '\\')
			return -EINVAL;
		if (c >= 0xd800 && c < 0xdc00 && i + 4 <= bytes) {
			uint32_t lo = le16dec(s + i + 2);
			if (lo < 0xdc00 || lo >= 0xe000)
				return -EILSEQ;
			c = 65536 + ((c - 0xd800) << 10) + (lo - 0xdc00);
			i += 2;
		} else if (c >= 0xd800 && c <= 0xdfff)
			return -EILSEQ;
		if (latin1) {
			if (c > 255)
				return -EILSEQ;
			if (n >= 255)
				return -ENAMETOOLONG;
			out[n++] = c;
			continue;
		}
		unsigned len =
		    c < 128 ? 1 : (c < 2048 ? 2 : (c < 65536 ? 3 : 4));
		if (n + len > 255)
			return -ENAMETOOLONG;
		for (unsigned k = len - 1; k; --k) {
			out[n + k] = 128 | (c & 63);
			c >>= 6;
		}
		out[n] = c |
		    (len == 1 ? 0 : (len == 2 ? 192 : (len == 3 ? 224 : 240)));
		n += len;
	}
	out[n] = 0;
	return n;
}

/*
 * The SMB1 TRANS2 header occupies 36 bytes including alignment. The parameter
 * block therefore starts at byte 68 of the SMB packet. Only a single fragment
 * is supported.
 */
static void
trans2(uint8_t *b, unsigned sub, unsigned plen, unsigned data, unsigned max)
{
	memset(b, 0, 36);
	b[0] = 15;
	le16enc(b + 1, plen);
	le16enc(b + 3, data);
	le16enc(b + 5, 16);
	le16enc(b + 7, max);
	le16enc(b + 19, plen);
	le16enc(b + 21, 68);
	le16enc(b + 23, data);
	le16enc(b + 25, 68 + plen);
	b[27] = 1;
	le16enc(b + 29, sub);
	le16enc(b + 31, 3 + plen + data);
}

/*
 * Fetch the next directory batch under m->lock. SMB2 uses the open directory's
 * cursor. SMB1 returns a search ID on FIND_FIRST2 and takes that ID on
 * FIND_NEXT2. Expose a checked slice of m->body valid only until the next RPC.
 */
static int
dir_batch(struct xmount *m, struct xhandle *dir, const char *path, bool first,
    bool *end, unsigned *pos, unsigned *count)
{
	uint8_t *b = m->body;
	unsigned n, len;
	int e;
	if (m->dialect) {
		memset(b, 0, 34);
		le16enc(b, 33);
		b[2] = 1;
		memcpy(b + 8, dir->id, 16);
		le16enc(b + 24, 96);
		le16enc(b + 26, 2);
		le32enc(b + 28, MIN(m->session.max_transact, MIN(m->chunk, 32768u)));
		b[32] = '*';
		e = rpc(m, 14, 34, &len);
		if (e)
			return e;
		if (len < 8 || le16dec(b) != 9 || le16dec(b + 2) < 72)
			return EPROTO;
		*pos = le16dec(b + 2) - 64;
		*count = le32dec(b + 4);
	} else {
		uint8_t *params = b + 36;
		memset(params, 0, 14);
		le16enc(params + 2, 200);
		if (first) {
			le16enc(params, 0x16);
			le16enc(params + 4, 2);
			le16enc(params + 6, 0x101);
			int bytes =
			    x_utf16(params + 12, (const unsigned char *)path);
			if (bytes < 0)
				return -bytes;
			n = 12 + bytes;
			if (*path) {
				le16enc(params + n, '\\');
				n += 2;
			}
			le16enc(params + n, '*');
			le16enc(params + n + 2, 0);
			n += 4;
		} else {
			memcpy(params, dir->id, 2);
			le16enc(params + 4, 0x101);
			le16enc(params + 10, 10);
			n = 14;
		}
		trans2(b, first ? 1 : 2, n, 0, MIN(m->chunk, 12288u));
		e = rpc(m, 0x32, 36 + n, &len);
		if (e)
			return e;
		if (len < 23 || b[0] < 10 || le16dec(b + 9) < 32 ||
		    le16dec(b + 15) < 32)
			return EPROTO;
		unsigned off = le16dec(b + 9) - 32;
		if (off + (first ? 6 : 4) > len ||
		    le16dec(b + 3) != le16dec(b + 13))
			return EPROTO;
		if (first)
			memcpy(dir->id, b + off, 2);
		*end = le16dec(b + off + (first ? 4 : 2)) != 0;
		*pos = le16dec(b + 15) - 32;
		*count = le16dec(b + 13);
	}
	return *pos <= len && *count <= len - *pos && *count ? 0 : EPROTO;
}

/*
 * Use uio_offset as an entry ordinal. Each call restarts enumeration and skips
 * previously delivered records. The ordinal is not stable under concurrent
 * directory changes, so exported directory cookies are unsupported.
 */
static int
x_readdir(struct vop_readdir_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct xmount *m = vp->v_mount->mnt_data;
	struct xnode *node = vp->v_data;
	struct uio *u = ap->a_uio;
	struct xhandle dir = { 0 };
	struct dirent d;
	bool end = false, first = true;
	off_t index = 0, skip = u->uio_offset;
	ssize_t initial = u->uio_resid;
	int e = 0;
	if (ap->a_ncookies || skip < 0 || skip > UINT32_MAX)
		return EINVAL;
	if (ap->a_eofflag)
		*ap->a_eofflag = 0;
	sx_xlock(&m->lock);
	if ((e = flush_extent(m)))
		goto out;
	if (m->dialect && (e = remote_open(m, node->path, &dir, 1, 1)))
		goto out;
	while (!end) {
		unsigned pos, left;
		e = dir_batch(m, &dir, node->path, first, &end, &pos, &left);
		if (e == ENOATTR || e == ENOENT) {
			e = 0;
			break;
		}
		if (e)
			goto close;
		first = false;
		while (left) {
			uint8_t *p = m->body + pos;
			if (left < 64) {
				e = EPROTO;
				goto close;
			}
			unsigned next = le32dec(p), bytes = le32dec(p + 60);
			unsigned record = next ? next : left;
			if (record < 64 || record > left ||
			    bytes > record - 64) {
				e = EPROTO;
				goto close;
			}
			left -= record;
			pos += record;
			if (index++ < skip)
				continue;
			memset(&d, 0, sizeof(d));
			int n = local_name(
			    p + 64, bytes, d.d_name, m->local.latin1);
			if (n < 0) {
				e = -n;
				goto close;
			}
			d.d_namlen = n;
			d.d_type = (p[56] & 16) ? DT_DIR : DT_REG;
			d.d_fileno = hash32_str(d.d_name, node->hash) | 1;
			d.d_off = index;
			d.d_reclen = GENERIC_DIRSIZ(&d);
			if (u->uio_resid < d.d_reclen) {
				if (u->uio_resid == initial)
					e = EINVAL;
				goto close;
			}
			e = uiomove(&d, d.d_reclen, u);
			if (e)
				goto close;
			/*
			 * uiomove increments a byte offset. Restore the
			 * directory ordinal only after a complete dirent has
			 * reached the caller.
			 */
			u->uio_offset = index;
		}
	}
	if (ap->a_eofflag)
		*ap->a_eofflag = 1;
close:
	/*
	 * Preserve the enumeration result while releasing the search. SMB1
	 * requested automatic closure at end of search, so an early stop needs
	 * FIND_CLOSE2.
	 */
	if (m->dialect)
		(void)remote_close(m, &dir);
	else if (!first && !end) {
		unsigned len;
		m->body[0] = 1;
		memcpy(m->body + 1, dir.id, 2);
		le16enc(m->body + 3, 0);
		(void)rpc(m, 0x34, 5, &len);
	}
out:
	sx_xunlock(&m->lock);
	return e;
}
