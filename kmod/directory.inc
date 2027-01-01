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
decode_directory_name(
    const uint8_t *source, unsigned bytes, char *out, bool latin1)
{
	unsigned written = 0;
	if (!bytes || bytes % 2)
		return -EPROTO;
	for (unsigned i = 0; i < bytes; i += 2) {
		uint32_t codepoint = le16dec(source + i);
		if (!codepoint || codepoint == '/' || codepoint == '\\')
			return -EINVAL;
		if (codepoint >= 0xd800 && codepoint < 0xdc00 &&
		    i + 4 <= bytes) {
			uint32_t low_surrogate = le16dec(source + i + 2);
			if (low_surrogate < 0xdc00 || low_surrogate >= 0xe000)
				return -EILSEQ;
			codepoint = 65536 + ((codepoint - 0xd800) << 10) +
			    (low_surrogate - 0xdc00);
			i += 2;
		} else if (codepoint >= 0xd800 && codepoint <= 0xdfff)
			return -EILSEQ;
		if (codepoint < 128 || latin1) {
			if (codepoint > 255)
				return -EILSEQ;
			if (written >= 255)
				return -ENAMETOOLONG;
			out[written++] = codepoint;
			continue;
		}
		unsigned len =
		    codepoint < 2048 ? 2 : (codepoint < 65536 ? 3 : 4);
		if (written + len > 255)
			return -ENAMETOOLONG;
		for (unsigned k = len - 1; k; --k) {
			out[written + k] = 128 | (codepoint & 63);
			codepoint >>= 6;
		}
		out[written] =
		    codepoint | (len == 2 ? 192 : (len == 3 ? 224 : 240));
		written += len;
	}
	out[written] = 0;
	return written;
}

/*
 * The SMB1 TRANS2 header occupies 36 bytes including alignment. The parameter
 * block therefore starts at byte 68 of the SMB packet. Only a single fragment
 * is supported.
 */
static void
trans2(uint8_t *body, unsigned subcommand, unsigned parameter_size,
    unsigned data_size, unsigned max_reply)
{
	memset(body, 0, 36);
	body[0] = 15;
	le16enc(body + 1, parameter_size);
	le16enc(body + 3, data_size);
	le16enc(body + 5, 16);
	le16enc(body + 7, max_reply);
	le16enc(body + 19, parameter_size);
	le16enc(body + 21, 68);
	le16enc(body + 23, data_size);
	le16enc(body + 25, 68 + parameter_size);
	body[27] = 1;
	le16enc(body + 29, subcommand);
	le16enc(body + 31, 3 + parameter_size + data_size);
}

/*
 * Fetch the next directory batch under mount->lock. SMB2 uses the open directory's
 * cursor. SMB1 returns a search ID on FIND_FIRST2 and takes that ID on
 * FIND_NEXT2. Expose a checked slice of mount->body valid only until the next RPC.
 */
static int
fetch_directory_batch(struct xmount *mount, struct xhandle *dir,
    const char *path, bool first, bool *end, unsigned *position,
    unsigned *count)
{
	uint8_t *body = mount->body;
	unsigned parameter_bytes, reply_bytes;
	int error;
	if (mount->dialect) {
		memset(body, 0, 34);
		le16enc(body, 33);
		body[2] = 1;
		memcpy(body + 8, dir->id, 16);
		le16enc(body + 24, 96);
		le16enc(body + 26, 2);
		le32enc(body + 28,
		    MIN(mount->session.max_transact,
			MIN(mount->chunk, 32768u)));
		body[32] = '*';
		error = rpc(mount, 14, 34, &reply_bytes);
		if (error)
			return error;
		if (reply_bytes < 8 || le16dec(body) != 9 ||
		    le16dec(body + 2) < 72)
			return EPROTO;
		*position = le16dec(body + 2) - 64;
		*count = le32dec(body + 4);
	} else {
		uint8_t *params = body + 36;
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
			parameter_bytes = 12 + bytes;
			if (*path) {
				le16enc(params + parameter_bytes, '\\');
				parameter_bytes += 2;
			}
			le16enc(params + parameter_bytes, '*');
			le16enc(params + parameter_bytes + 2, 0);
			parameter_bytes += 4;
		} else {
			memcpy(params, dir->id, 2);
			le16enc(params + 4, 0x101);
			le16enc(params + 10, 10);
			parameter_bytes = 14;
		}
		trans2(body, first ? 1 : 2, parameter_bytes, 0,
		    MIN(mount->chunk, 12288u));
		error = rpc(mount, 0x32, 36 + parameter_bytes, &reply_bytes);
		if (error)
			return error;
		if (reply_bytes < 23 || body[0] < 10 ||
		    le16dec(body + 9) < 32 || le16dec(body + 15) < 32)
			return EPROTO;
		unsigned offset = le16dec(body + 9) - 32;
		if (offset + (first ? 6 : 4) > reply_bytes ||
		    le16dec(body + 3) != le16dec(body + 13))
			return EPROTO;
		if (first)
			memcpy(dir->id, body + offset, 2);
		*end = le16dec(body + offset + (first ? 4 : 2)) != 0;
		*position = le16dec(body + 15) - 32;
		*count = le16dec(body + 13);
	}
	return *position <= reply_bytes && *count <= reply_bytes - *position &&
		*count ?
	    0 :
	    EPROTO;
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
	struct xmount *mount = vp->v_mount->mnt_data;
	struct xnode *node = vp->v_data;
	struct uio *uio = ap->a_uio;
	struct xhandle dir = { 0 };
	struct dirent entry;
	bool end = false, first = true;
	off_t ordinal = 0, skip = uio->uio_offset;
	ssize_t initial = uio->uio_resid;
	int error = 0;
	if (ap->a_ncookies || skip < 0 || skip > UINT32_MAX)
		return EINVAL;
	if (ap->a_eofflag)
		*ap->a_eofflag = 0;
	sx_xlock(&mount->lock);
	if ((error = flush_extent(mount)))
		goto out;
	if (mount->dialect &&
	    (error = remote_open(mount, node->path, &dir, 1, 1)))
		goto out;
	while (!end) {
		unsigned position, remaining;
		error = fetch_directory_batch(mount, &dir, node->path, first,
		    &end, &position, &remaining);
		if (error == ENOATTR || error == ENOENT) {
			error = 0;
			break;
		}
		if (error)
			goto close;
		first = false;
		while (remaining) {
			uint8_t *record_start = mount->body + position;
			if (remaining < 64) {
				error = EPROTO;
				goto close;
			}
			unsigned next_offset = le32dec(record_start),
				 wire_name_size = le32dec(record_start + 60);
			unsigned record = next_offset ? next_offset : remaining;
			if (record < 64 || record > remaining ||
			    wire_name_size > record - 64) {
				error = EPROTO;
				goto close;
			}
			remaining -= record;
			position += record;
			if (ordinal++ < skip)
				continue;
			/* Initialize the fixed header now and only the
			 * alignment bytes actually exported to userspace after
			 * the name. */
			memset(&entry, 0, offsetof(struct dirent, d_name));
			int name_bytes = decode_directory_name(
			    record_start + 64, wire_name_size, entry.d_name,
			    mount->local.latin1);
			if (name_bytes < 0) {
				error = -name_bytes;
				goto close;
			}
			entry.d_namlen = name_bytes;
			entry.d_type =
			    (record_start[56] & 16) ? DT_DIR : DT_REG;
			entry.d_fileno =
			    hash32_str(entry.d_name, node->hash) | 1;
			entry.d_off = ordinal;
			entry.d_reclen = GENERIC_DIRSIZ(&entry);
			if (uio->uio_resid < entry.d_reclen) {
				if (uio->uio_resid == initial)
					error = EINVAL;
				goto close;
			}
			size_t name_end =
			    offsetof(struct dirent, d_name) + name_bytes + 1;
			memset((uint8_t *)&entry + name_end, 0,
			    entry.d_reclen - name_end);
			error = uiomove(&entry, entry.d_reclen, uio);
			if (error)
				goto close;
			/*
			 * uiomove increments a byte offset. Restore the
			 * directory ordinal only after a complete dirent has
			 * reached the caller.
			 */
			uio->uio_offset = ordinal;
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
	if (mount->dialect)
		(void)remote_close(mount, &dir);
	else if (!first && !end) {
		unsigned len;
		mount->body[0] = 1;
		memcpy(mount->body + 1, dir.id, 2);
		le16enc(mount->body + 3, 0);
		(void)rpc(mount, 0x34, 5, &len);
	}
out:
	sx_xunlock(&mount->lock);
	return error;
}
