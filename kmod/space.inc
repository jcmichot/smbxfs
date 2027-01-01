/* SPDX-License-Identifier: BSD-2-Clause
 * The mount lock protects the serial RPC buffer. SMB1 uses TRANS2 without
 * a file handle. SMB2/3 query the root of this tree with attribute access.
 */
static int
space_query(struct xmount *mount, struct statfs *stats)
{
	uint8_t *body = mount->body;
	unsigned reply_bytes, offset;
	bool full = false;
	int error;

	if (!mount->dialect) {
		trans2(body, 3, 2, 0, 64); /* TRANS2_QUERY_FS_INFORMATION */
		le16enc(body + 36, 0x103); /* SMB_QUERY_FS_SIZE_INFO */
		error = rpc(mount, 0x32, 38, &reply_bytes);
		if (error)
			return error;
		if (reply_bytes < 23 || body[0] < 10 ||
		    le16dec(body + 15) < 55 || le16dec(body + 17) ||
		    le16dec(body + 13) != 24 || le16dec(body + 3) != 24)
			return EPROTO;
		offset = le16dec(body + 15) - 32;
	} else {
		struct xhandle root;
		int request_bytes = x_open(body, 0, "", 0x80, 1);
		error = rpc(mount, 5, request_bytes, &reply_bytes);
		if (error || (error = x_opened(body, reply_bytes, 0, &root)))
			return error;
		/* Prefer quota-aware full size. Older servers may only
		 * implement FileFsSizeInformation. */
		for (int pass = 0; pass < 2; pass++) {
			full = pass == 0;
			memset(body, 0, 41);
			le16enc(body, 41);
			body[2] = 2;
			body[3] = full ? 7 : 3;
			le32enc(body + 4, full ? 32 : 24);
			memcpy(body + 24, root.id, 16);
			error = rpc(mount, 16, 41, &reply_bytes);
			if (!error || mount->dead)
				break;
		}
		uint8_t result[32];
		unsigned expected = full ? 32 : 24;
		if (!error &&
		    (reply_bytes < 8 + expected || le16dec(body) != 9 ||
			le16dec(body + 2) != 72 ||
			le32dec(body + 4) != expected))
			error = EPROTO;
		if (!error)
			memcpy(result, body + 8, expected);
		int close_error = remote_close(mount, &root);
		if (error || close_error)
			return error ? error : close_error;
		memcpy(body, result, expected);
		reply_bytes = expected;
		offset = 0;
	}
	if (offset > reply_bytes || reply_bytes - offset < (full ? 32U : 24U))
		return EPROTO;
	body += offset;
	uint64_t total = le64dec(body);
	uint64_t avail = le64dec(body + 8);
	uint64_t free_units = full ? le64dec(body + 16) : avail;
	body += full ? 24 : 16;
	uint64_t unit = (uint64_t)le32dec(body) * le32dec(body + 4);
	if (!unit || unit > INT32_MAX || total > INT64_MAX / unit ||
	    avail > total || free_units > INT64_MAX)
		return EOVERFLOW;
	/* A quota can make physical free space exceed the visible volume. */
	stats->f_bsize = unit;
	stats->f_blocks = total;
	stats->f_bfree = MIN(total, free_units);
	stats->f_bavail = MIN(stats->f_bfree, avail);
	return 0;
}

static int
x_statfs(struct mount *mp, struct statfs *stats)
{
	struct xmount *mount = mp->mnt_data;
	stats->f_iosize = X_CHUNK;
	stats->f_files = stats->f_ffree = 0;
	sx_xlock(&mount->lock);
	int error = space_query(mount, stats);
	/* A share can allow data I/O but deny volume queries. Do not
	 * reject that mount. Later explicit queries report the real error. */
	if (error && !mount->space_initialized) {
		stats->f_bsize = 4096;
		stats->f_blocks = stats->f_bfree = stats->f_bavail = 0;
		error = 0;
	}
	mount->space_initialized = true;
	sx_xunlock(&mount->lock);
	return error;
}
