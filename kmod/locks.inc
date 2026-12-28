/* SPDX-License-Identifier: BSD-2-Clause
 * One nonblocking POSIX lock per mount. Bind the lock to a server handle.
 * Never reacquire by pathname after a lost connection. An ordinary reopen
 * could attach the lock to a different file.
 */
static unsigned durable_grants, durable_resumes, durable_failures;
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, durable_failures, CTLFLAG_RD,
    &durable_failures, 0, "Rejected or failed durable reconnect attempts");
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, durable_grants, CTLFLAG_RD, &durable_grants,
    0, "Granted durable handles");
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, durable_resumes, CTLFLAG_RD,
    &durable_resumes, 0, "Successful durable handoffs");

static unsigned v2_grants, persistent_grants, persistent_resumes,
    persistent_skips;
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, v2_grants, CTLFLAG_RD, &v2_grants, 0,
    "Granted SMB3 durable V2 opens");
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, persistent_grants, CTLFLAG_RD,
    &persistent_grants, 0, "Explicit persistent grants");
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, persistent_resumes, CTLFLAG_RD,
    &persistent_resumes, 0, "Successful persistent reconnects");
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, persistent_skips, CTLFLAG_RD,
    &persistent_skips, 0, "Persistent preference on ineligible shares");

/* Parse each context within its own bounds. A CREATE success by itself
 * conveys neither durability nor persistence. */
static bool
durable_reply(const uint8_t *b, unsigned len, bool v2, bool *persistent)
{
	if (len < 88)
		return false;
	unsigned pos = le32dec(b + 80), left = le32dec(b + 84);
	if (pos < 152 || (pos & 7) || pos - 64 > len || left > len - (pos - 64))
		return false;
	const uint8_t *ctx = b + (pos - 64);
	while (left >= 16) {
		unsigned next = le32dec(ctx), name = le16dec(ctx + 4);
		unsigned limit = next ? next : left;
		if (limit > left || limit < 16 || (next & 7))
			return false;
		if (name >= 16 && name + 4 <= limit && le16dec(ctx + 6) == 4 &&
		    !memcmp(ctx + name, v2 ? "DH2Q" : "DHnQ", 4)) {
			unsigned data = le16dec(ctx + 10);
			if (data < name + 4 || (data & 7) || data + 8 > limit ||
			    le32dec(ctx + 12) != 8)
				return false;
			*persistent = v2 && (le32dec(ctx + data + 4) & 2);
			return true;
		}
		if (!next)
			break;
		ctx += next;
		left -= next;
	}
	return false;
}

/* The lock owns its CreateGuid for the entire lifetime of the open.
 * Keep using the original grant on reconnect, even without a new DH2Q. */
static int
lock_open(struct xmount *m, struct xlock *l, bool reconnect)
{
	struct xhandle f;
	if (!m->dialect || !(m->session.mode & XS_DURABLE))
		return remote_open(
		    m, l->path, &l->file, l->exclusive ? 0x83 : 1, 1);
	bool v2 = m->dialect >= 3;
	bool prefer = v2 && m->local.prefer_persistent;
	bool persistent = reconnect ? l->persistent : prefer && m->ca;
	if (persistent && !m->ca)
		return ESTALE;
	if (!reconnect && prefer && !m->ca)
		atomic_add_int(&persistent_skips, 1);
	uint8_t *b = m->body;
	int n = x_open(b, 0, l->path, l->exclusive ? 0x83 : 1, 1);
	if (n < 0)
		return -n;
	unsigned pos = roundup2(n, 8), len;
	unsigned bytes = v2 ? (reconnect ? 36 : 32) : 16;
	unsigned total = roundup2(24 + bytes, 8);
	memset(b + n, 0, pos + total - n);
	b[3] = 9; /* batch oplock */
	le32enc(b + 48, pos + 64);
	le32enc(b + 52, total);
	uint8_t *ctx = b + pos, *data = ctx + 24;
	le16enc(ctx + 4, 16);
	le16enc(ctx + 6, 4);
	le16enc(ctx + 10, 24);
	le32enc(ctx + 12, bytes);
	memcpy(ctx + 16,
	    v2 ? (reconnect ? "DH2C" : "DH2Q") : (reconnect ? "DHnC" : "DHnQ"),
	    4);
	if (reconnect)
		memcpy(data, l->file.id, 16);
	if (v2) {
		if (!reconnect)
			arc4random_buf(l->guid, sizeof(l->guid));
		/* Timeout zero selects the server default. */
		memcpy(data + 16, l->guid, 16);
		le32enc(data + (reconnect ? 32 : 4), persistent ? 2 : 0);
	}
	int e = rpc(m, 5, pos + total, &len);
	if (!e)
		e = x_opened(b, len, 0, &f);
	if (e)
		return e;
	l->file = f;
	if (reconnect) {
		l->generation = m->generation;
		atomic_add_int(&durable_resumes, 1);
		if (persistent)
			atomic_add_int(&persistent_resumes, 1);
	} else if (durable_reply(b, len, v2, &l->persistent)) {
		l->durable = true;
		l->persistent &= persistent;
		atomic_add_int(&durable_grants, 1);
		if (v2)
			atomic_add_int(&v2_grants, 1);
		if (l->persistent)
			atomic_add_int(&persistent_grants, 1);
	}
	return 0;
}

/*
 * Send one shared or exclusive lock with immediate failure on conflict, or
 * release that range. SMB1 large-file ranges split the offset and length into
 * high and low words.
 */
static int
range_op(struct xmount *m, struct xlock *l, bool unlock)
{
	uint8_t *b = m->body;
	unsigned len;
	memset(b, 0, 48);
	if (m->dialect) {
		le16enc(b, 48);
		le16enc(b + 2, 1);
		memcpy(b + 8, l->file.id, 16);
		le64enc(b + 24, l->start);
		le64enc(b + 32, l->length);
		le32enc(b + 40, unlock ? 4 : (l->exclusive ? 18 : 17));
		return rpc(m, 10, 48, &len);
	}
	b[0] = 8;
	b[1] = 0xff;
	memcpy(b + 5, l->file.id, 2);
	b[7] = 0x10 | (l->exclusive ? 0 : 1);
	le16enc(b + (unlock ? 13 : 15), 1);
	le16enc(b + 17, 20);
	le16enc(b + 19, 1);
	le32enc(b + 23, l->start >> 32);
	le32enc(b + 27, l->start);
	le32enc(b + 31, l->length >> 32);
	le32enc(b + 35, l->length);
	return rpc(m, 0x24, 39, &len);
}

/*
 * Track one SEEK_SET range under the mount sx. Zero length extends toward the
 * largest representable offset. Publish the owner only after the server grants
 * the lock, and require an exact or whole-file unlock.
 */
static int
x_advlock(struct vop_advlock_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct xmount *m = vp->v_mount->mnt_data;
	struct xnode *node = vp->v_data;
	struct xlock *l = &m->held;
	struct flock *fl = ap->a_fl;
	int e = 0;
	if (m->dirty || !(ap->a_flags & F_POSIX) || fl->l_whence != SEEK_SET ||
	    (ap->a_op != F_SETLK && ap->a_op != F_UNLCK) || vp->v_type != VREG)
		return EOPNOTSUPP;
	if (fl->l_start < 0 || fl->l_len < 0 ||
	    fl->l_len > INT64_MAX - fl->l_start)
		return EINVAL;
	uint64_t length = fl->l_len ? fl->l_len : INT64_MAX - fl->l_start;
	if (!length)
		return EINVAL;
	sx_xlock(&m->lock);
	forget_handle(m, node);
	if ((e = flush_extent(m)))
		goto out;
	if (ap->a_op == F_UNLCK) {
		if (l->owner != ap->a_id || strcmp(l->path, node->path))
			goto out;
		if ((fl->l_start || fl->l_len) &&
		    (l->start != fl->l_start || l->length != length)) {
			e = EOPNOTSUPP;
			goto out;
		}
		/*
		 * Never send an old FileId to a replacement session. Clear the
		 * local owner even if the remote unlock or close fails.
		 */
		if (l->generation == m->generation) {
			e = range_op(m, l, true);
			int ce = remote_close(m, &l->file);
			if (!e)
				e = ce;
		} else
			e = ESTALE;
		memset(l, 0, sizeof(*l));
	} else {
		if (l->owner) {
			e = EAGAIN;
			goto out;
		}
		drop_window(m);
		l->exclusive = fl->l_type == F_WRLCK;
		if (l->exclusive && (vp->v_mount->mnt_flag & MNT_RDONLY)) {
			e = EROFS;
			goto out;
		}
		l->start = fl->l_start;
		l->length = length;
		strlcpy(l->path, node->path, sizeof(l->path));
		l->generation = m->generation;
		e = lock_open(m, l, false);
		if (!e) {
			e = range_op(m, l, false);
			if (e)
				(void)remote_close(m, &l->file);
			else
				l->owner = ap->a_id;
		}
		if (e)
			memset(l, 0, sizeof(*l));
	}
out:
	sx_xunlock(&m->lock);
	return e;
}
