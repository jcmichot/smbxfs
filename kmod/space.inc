/* SPDX-License-Identifier: BSD-2-Clause
 * The mount lock protects the serial RPC buffer. SMB1 uses TRANS2 without
 * a file handle. SMB2/3 query the root of this tree with attribute access.
 */
static int
space_query(struct xmount *m, struct statfs *sb)
{
	uint8_t *b = m->body;
	unsigned len, off;
	bool full = false;
	int e;

	if (!m->dialect) {
		trans2(b, 3, 2, 0, 64); /* TRANS2_QUERY_FS_INFORMATION */
		le16enc(b + 36, 0x103); /* SMB_QUERY_FS_SIZE_INFO */
		e = rpc(m, 0x32, 38, &len);
		if (e)
			return e;
		if (len < 23 || b[0] < 10 || le16dec(b + 15) < 55 ||
		    le16dec(b + 17) || le16dec(b + 13) != 24 ||
		    le16dec(b + 3) != 24)
			return EPROTO;
		off = le16dec(b + 15) - 32;
	} else {
		struct xhandle root;
		int n = x_open(b, 0, "", 0x80, 1);
		e = rpc(m, 5, n, &len);
		if (e || (e = x_opened(b, len, 0, &root)))
			return e;
		/* Prefer quota-aware full size. Older servers may only
		 * implement FileFsSizeInformation. */
		for (int pass = 0; pass < 2; pass++) {
			full = pass == 0;
			memset(b, 0, 41);
			le16enc(b, 41);
			b[2] = 2;
			b[3] = full ? 7 : 3;
			le32enc(b + 4, full ? 32 : 24);
			memcpy(b + 24, root.id, 16);
			e = rpc(m, 16, 41, &len);
			if (!e || m->dead)
				break;
		}
		uint8_t result[32];
		unsigned want = full ? 32 : 24;
		if (!e && (len < 8 + want || le16dec(b) != 9 ||
		    le16dec(b + 2) != 72 || le32dec(b + 4) != want))
			e = EPROTO;
		if (!e)
			memcpy(result, b + 8, want);
		int close_error = remote_close(m, &root);
		if (e || close_error)
			return e ? e : close_error;
		memcpy(b, result, want);
		len = want;
		off = 0;
	}
	if (off > len || len - off < (full ? 32U : 24U))
		return EPROTO;
	b += off;
	uint64_t total = le64dec(b);
	uint64_t avail = le64dec(b + 8);
	uint64_t free_units = full ? le64dec(b + 16) : avail;
	b += full ? 24 : 16;
	uint64_t unit = (uint64_t)le32dec(b) * le32dec(b + 4);
	if (!unit || unit > INT32_MAX || total > INT64_MAX / unit ||
	    avail > total || free_units > INT64_MAX)
		return EOVERFLOW;
	/* A quota can make physical free space exceed the visible volume. */
	sb->f_bsize = unit;
	sb->f_blocks = total;
	sb->f_bfree = MIN(total, free_units);
	sb->f_bavail = MIN(sb->f_bfree, avail);
	return 0;
}

static int
x_statfs(struct mount *mp, struct statfs *sb)
{
	struct xmount *m = mp->mnt_data;
	sb->f_iosize = X_CHUNK;
	sb->f_files = sb->f_ffree = 0;
	sx_xlock(&m->lock);
	int e = space_query(m, sb);
	/* A share can allow data I/O but deny volume queries. Do not
	 * reject that mount. Later explicit queries report the real error. */
	if (e && !m->space_initialized) {
		sb->f_bsize = 4096;
		sb->f_blocks = sb->f_bfree = sb->f_bavail = 0;
		e = 0;
	}
	m->space_initialized = true;
	sx_xunlock(&m->lock);
	return e;
}
