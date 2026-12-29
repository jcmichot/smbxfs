/* SPDX-License-Identifier: BSD-2-Clause
 * Bind each owner to a server handle for the lifetime of its ranges.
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
		    m, l->path, &l->file, l->writable ? 0x83 : 1, 1);
	bool v2 = m->dialect >= 3;
	bool prefer = v2 && m->local.prefer_persistent;
	bool persistent = reconnect ? l->persistent : prefer && m->ca;
	if (persistent && !m->ca)
		return ESTALE;
	if (!reconnect && prefer && !m->ca)
		atomic_add_int(&persistent_skips, 1);
	uint8_t *b = m->body;
	int n = x_open(b, 0, l->path, l->writable ? 0x83 : 1, 1);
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
range_op(
    struct xmount *m, struct xlock *l, const struct xregion *r, bool unlock)
{
	uint8_t *b = m->body;
	unsigned len;
	memset(b, 0, 48);
	if (m->dialect) {
		le16enc(b, 48);
		le16enc(b + 2, 1);
		memcpy(b + 8, l->file.id, 16);
		le64enc(b + 24, r->start);
		le64enc(b + 32, (r->end - r->start));
		le32enc(b + 40, unlock ? 4 : (r->exclusive ? 18 : 17));
		return rpc(m, 10, 48, &len);
	}
	b[0] = 8;
	b[1] = 0xff;
	memcpy(b + 5, l->file.id, 2);
	b[7] = 0x10 | (r->exclusive ? 0 : 1);
	le16enc(b + (unlock ? 13 : 15), 1);
	le16enc(b + 17, 20);
	le16enc(b + 19, 1);
	le32enc(b + 23, r->start >> 32);
	le32enc(b + 27, r->start);
	le32enc(b + 31, (r->end - r->start) >> 32);
	le32enc(b + 35, (r->end - r->start));
	return rpc(m, 0x24, 39, &len);
}

/* m->lock protects owner lists. Only the admission budget spans mounts. */
static unsigned max_locks = 4096, locks_reserved;
static unsigned locks_active, locks_peak, locks_waiting, locks_conflicts;
static unsigned locks_recovered, locks_lost;
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, max_locks, CTLFLAG_RW, &max_locks, 0,
    "Global range limit, including pending reservations");
XS_STAT(locks_active, "Tracked ranges including stale claims");
XS_STAT(locks_peak, "High water mark of tracked ranges");
XS_STAT(locks_waiting, "Sleeping lock requests");
XS_STAT(locks_conflicts, "Conflicting acquisitions, counted once per call");
XS_STAT(locks_recovered, "Ranges resumed on durable handles");
XS_STAT(locks_lost, "Ranges whose remote protection was lost");

static unsigned
region_count(const struct xregion *r)
{
	unsigned n = 0;
	for (; r; r = r->next)
		n++;
	return n;
}

static void
free_regions(struct xregion *r)
{
	while (r) {
		struct xregion *next = r->next;
		free(r, M_SMBX);
		r = next;
	}
}

static bool
reserve_ranges(unsigned n)
{
	unsigned used, limit;
	do {
		used = atomic_load_acq_int(&locks_reserved);
		limit = atomic_load_acq_int(&max_locks);
		if (used >= limit || n > limit - used)
			return false;
	} while (!atomic_cmpset_int(&locks_reserved, used, used + n));
	return true;
}

static void
commit_ranges(int delta)
{
	if (delta < 0) {
		atomic_subtract_int(&locks_active, -delta);
		atomic_subtract_int(&locks_reserved, -delta);
	} else if (delta > 0) {
		unsigned n = atomic_fetchadd_int(&locks_active, delta) + delta;
		unsigned peak;
		do {
			peak = atomic_load_acq_int(&locks_peak);
		} while (n > peak && !atomic_cmpset_int(&locks_peak, peak, n));
	}
}

static void
mark_lost(struct xlock *l)
{
	if (!l->lost)
		atomic_add_int(&locks_lost, region_count(l->ranges));
	l->lost = true;
	l->durable = false;
}

static void
resume_locks(struct xmount *m)
{
	for (struct xlock *l = m->locks; l; l = l->next) {
		if (l->lost)
			continue;
		if (!l->durable) {
			mark_lost(l);
			continue;
		}
		int e = lock_open(m, l, true);
		if (e) {
			mark_lost(l);
			atomic_add_int(&durable_failures, 1);
			mount_event(m, "durable-lost", e);
		} else {
			atomic_add_int(
			    &locks_recovered, region_count(l->ranges));
			mount_event(m, "durable-resumed", 0);
		}
		wakeup(l->vp);
	}
}

/* Never carry a raw VFS owner pointer beyond final close or reclaim. */
static int
remove_owner(struct xmount *m, struct xlock **link, bool close_file)
{
	struct xlock *l = *link;
	int e = 0;

	*link = l->next;
	if (close_file && !l->lost && l->generation == m->generation)
		e = remote_close(m, &l->file);
	commit_ranges(-(int)region_count(l->ranges));
	free_regions(l->ranges);
	wakeup(l->vp);
	free(l, M_SMBX);
	return e;
}

static void
discard_locks(struct xmount *m, struct vnode *vp)
{
	struct xlock **link = &m->locks;
	while (*link) {
		if (!vp || (*link)->vp == vp)
			(void)remove_owner(m, link, vp != NULL);
		else
			link = &(*link)->next;
	}
}

/* VOP_READ has no descriptor argument. Compare addresses only, never
 * dereference a borrowed file pointer. Duplicates share flock ownership. */
static struct xlock *
io_lock(struct xmount *m, struct vnode *vp, bool writing)
{
	for (struct xlock *l = m->locks; l; l = l->next) {
		if (l->vp != vp)
			continue;
		if (l->flock) {
			struct filedesc *fdp = curproc->p_fd;
			int fd = 0;
			if (!fdp)
				continue;
			while (fd < fdp->fd_nfiles &&
			    fget_noref_unlocked(fdp, fd) != l->owner)
				fd++;
			if (fd >= fdp->fd_nfiles)
				continue;
		} else if (l->owner != curproc->p_leader)
			continue;
		if (l->lost || !writing || l->writable)
			return l;
	}
	return NULL;
}

static struct xregion *
new_region(uint64_t start, uint64_t end, bool exclusive, struct xregion *next)
{
	struct xregion *r = malloc(sizeof(*r), M_SMBX, M_WAITOK);
	r->start = start;
	r->end = end;
	r->exclusive = exclusive;
	r->next = next;
	return r;
}

/* SMB unlock requires an exact match. Replace only intersecting records.
 * Keep the original chain intact until all remote operations succeed.
 * A split can require two retained fragments plus one new interval. */
static int
edit_regions(
    struct xmount *m, struct xlock *l, struct xregion *want, bool unlock)
{
	struct xregion **link = &l->ranges, *first, *last = NULL, *after;
	struct xregion *replacement = NULL, *r, *stop;
	int removed = 0, e = 0;
	bool rollback_failed = false;

	while (*link && (*link)->end <= want->start)
		link = &(*link)->next;
	first = *link;
	for (after = first; after && after->start < want->end;
	    after = after->next) {
		last = after;
		removed++;
	}
	if (!last && unlock)
		return 0;
	if (!unlock && last == first && first && first->start <= want->start &&
	    first->end >= want->end && first->exclusive == want->exclusive)
		return 0;
	if (last && last->end > want->end)
		replacement =
		    new_region(want->end, last->end, last->exclusive, NULL);
	if (!unlock)
		replacement = new_region(
		    want->start, want->end, want->exclusive, replacement);
	if (last && first->start < want->start)
		replacement = new_region(
		    first->start, want->start, first->exclusive, replacement);

	int delta = (int)region_count(replacement) - removed;
	if (delta > 0 && !reserve_ranges(delta)) {
		free_regions(replacement);
		return ENOLCK;
	}
	for (stop = first; stop != after; stop = stop->next) {
		e = range_op(m, l, stop, true);
		if (e)
			goto restore;
	}
	for (r = replacement; r; r = r->next) {
		e = range_op(m, l, r, false);
		if (e) {
			for (struct xregion *a = replacement; a != r;
			    a = a->next)
				if (range_op(m, l, a, true))
					rollback_failed = true;
			goto restore;
		}
	}
	if (last) {
		last->next = NULL;
		free_regions(first);
	}
	*link = replacement;
	while (*link)
		link = &(*link)->next;
	*link = after;
	commit_ranges(delta);
	wakeup(l->vp);
	return 0;

restore:
	for (r = first; r != stop; r = r->next)
		if (range_op(m, l, r, false))
			rollback_failed = true;
	free_regions(replacement);
	if (delta > 0)
		atomic_subtract_int(&locks_reserved, delta);
	if (rollback_failed) {
		(void)remote_close(m, &l->file);
		mark_lost(l);
		return ESTALE;
	}
	return e;
}

/* SMB has no GETLK. Probe an otherwise unowned interval with a temporary
 * nonblocking lock and immediately close the dedicated server handle. */
static int
probe_region(
    struct xmount *m, const char *path, struct xregion *want, struct flock *fl)
{
	struct xlock *probe = malloc(sizeof(*probe), M_SMBX, M_WAITOK | M_ZERO);
	int e =
	    remote_open(m, path, &probe->file, want->exclusive ? 0x83 : 1, 1);
	if (!e) {
		e = range_op(m, probe, want, false);
		if (e == EAGAIN) {
			fl->l_pid = -1;
			fl->l_type = F_WRLCK;
			fl->l_whence = SEEK_SET;
			fl->l_start = want->start;
			fl->l_len = want->end == INT64_MAX ?
			    0 :
			    want->end - want->start;
			e = 0;
		} else if (!e) {
			e = range_op(m, probe, want, true);
			fl->l_type = F_UNLCK;
		}
		int ce = remote_close(m, &probe->file);
		if (!e)
			e = ce;
	}
	free(probe, M_SMBX);
	return e;
}

static int
lock_attempt(
    struct xmount *m, struct vop_advlock_args *ap, struct xregion *want)
{
	struct vnode *vp = ap->a_vp;
	struct xnode *node = vp->v_data;
	struct flock *fl = ap->a_fl;
	bool flock = (ap->a_flags & F_FLOCK) != 0;
	bool query = ap->a_op == F_GETLK;
	bool unlock = ap->a_op == F_UNLCK;
	struct xlock **mine = NULL, *l;
	struct xregion *conflict = NULL;
	pid_t pid = -1;

	for (struct xlock **p = &m->locks; *p; p = &(*p)->next) {
		l = *p;
		if (l->vp != vp)
			continue;
		bool self = l->owner == ap->a_id && l->flock == flock;
		if (self)
			mine = p;
		if (unlock || l->lost)
			continue;
		for (struct xregion *r = l->ranges; r && r->start < want->end;
		    r = r->next) {
			if (r->end <= want->start)
				continue;
			if (!self && (want->exclusive || r->exclusive) &&
			    (!conflict || r->start < conflict->start)) {
				conflict = r;
				pid = l->pid;
			}
		}
	}
	if (mine && (*mine)->lost) {
		if (unlock)
			(void)remove_owner(m, mine, false);
		return ESTALE;
	}
	if (conflict) {
		if (!query)
			return EAGAIN;
		fl->l_type = conflict->exclusive ? F_WRLCK : F_RDLCK;
		fl->l_pid = pid;
		fl->l_whence = SEEK_SET;
		fl->l_start = conflict->start;
		fl->l_len = conflict->end == INT64_MAX ?
		    0 :
		    conflict->end - conflict->start;
		return 0;
	}
	if (query) {
		/* Do not probe a range already locked by this owner through
		 * a different FileId. Check the gaps on both sides instead. */
		struct xregion gap = *want;
		for (struct xregion *r = mine ? (*mine)->ranges : NULL;
		    r && r->start < want->end; r = r->next) {
			if (r->end <= gap.start)
				continue;
			if (gap.start < r->start) {
				gap.end = r->start;
				int e = probe_region(m, node->path, &gap, fl);
				if (e || fl->l_type != F_UNLCK)
					return e;
			}
			gap.start = r->end;
		}
		gap.end = want->end;
		if (gap.start < gap.end)
			return probe_region(m, node->path, &gap, fl);
		fl->l_type = F_UNLCK;
		return 0;
	}
	if (unlock && !mine)
		return 0;
	forget_handle(m, node);
	drop_window(m);
	int e;
	if (!mine) {
		l = malloc(sizeof(*l), M_SMBX, M_WAITOK | M_ZERO);
		l->owner = ap->a_id;
		l->vp = vp;
		l->flock = flock;
		l->pid = flock ? -1 : curproc->p_leader->p_pid;
		l->generation = m->generation;
		l->writable = !(vp->v_mount->mnt_flag & MNT_RDONLY);
		strlcpy(l->path, node->path, sizeof(l->path));
		e = lock_open(m, l, false);
		if (e == EACCES && !want->exclusive && l->writable) {
			l->writable = false;
			e = lock_open(m, l, false);
		}
		if (e) {
			free(l, M_SMBX);
			return e;
		}
		l->next = m->locks;
		m->locks = l;
		mine = &m->locks;
	}
	l = *mine;
	if (want->exclusive && !unlock && !l->writable)
		return EACCES;
	e = edit_regions(m, l, want, unlock);
	/* Close/exit must release the owner even after an uncertain RPC. */
	if (!l->ranges || (unlock && !want->start && want->end == INT64_MAX)) {
		int ce = remove_owner(m, mine, true);
		if (!e)
			e = ce;
	}
	return e;
}

static int
x_advlock(struct vop_advlock_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct xmount *m;
	struct flock *fl = ap->a_fl;
	struct xregion want = { .exclusive = fl->l_type == F_WRLCK };
	bool counted = false;
	int e;

	if (!(ap->a_flags & (F_POSIX | F_FLOCK)) || (ap->a_flags & F_REMOTE) ||
	    (fl->l_whence != SEEK_SET && fl->l_whence != SEEK_CUR &&
	    fl->l_whence != SEEK_END) ||
	    (ap->a_op != F_SETLK && ap->a_op != F_GETLK && ap->a_op != F_UNLCK))
		return EOPNOTSUPP;
	/* FreeBSD resolves SEEK_CUR before VOP_ADVLOCK. For SEEK_END,
	 * bypass cached attributes and sample EOF once per system call.
	 * A blocking retry must keep its original absolute byte range. */
	off_t start = fl->l_start;
	if (fl->l_whence == SEEK_END) {
		struct xhandle info;
		e = vn_lock(vp, LK_SHARED);
		if (e)
			return e;
		struct xnode *node = vp->v_data;
		if (vp->v_type != VREG || !node)
			e = ESTALE;
		else {
			m = vp->v_mount->mnt_data;
			e = m->dirty ? EOPNOTSUPP :
			    metadata(m, node->path, &info, 0);
		}
		VOP_UNLOCK(vp);
		if (e)
			return e;
		if (info.size > INT64_MAX ||
		    start > INT64_MAX - (off_t)info.size)
			return EOVERFLOW;
		start += (off_t)info.size;
	}
	if (start < 0 || fl->l_len < -start)
		return EINVAL;
	if (fl->l_len > INT64_MAX - start)
		return EOVERFLOW;
	want.start = start;
	want.end = fl->l_len ? start + fl->l_len : INT64_MAX;
	if (fl->l_len < 0) {
		want.start = want.end;
		want.end = start;
	}
	if (want.start == want.end)
		return EINVAL;

	/* VOP_ADVLOCK enters with an unlocked vnode. Pin the mount data
	 * only for the attempt. A sleeping waiter must not block reclaim
	 * or keep pointers to a forced-unmounted file system. */
	for (;;) {
		e = vn_lock(vp, LK_SHARED);
		if (e)
			return e;
		if (vp->v_type != VREG || vp->v_data == NULL) {
			VOP_UNLOCK(vp);
			return ESTALE;
		}
		m = vp->v_mount->mnt_data;
		sx_xlock(&m->lock);
		if (m->dirty)
			e = EOPNOTSUPP;
		else if (ap->a_op == F_SETLK && want.exclusive &&
		    (vp->v_mount->mnt_flag & MNT_RDONLY))
			e = EROFS;
		else
			e = lock_attempt(m, ap, &want);
		sx_xunlock(&m->lock);
		VOP_UNLOCK(vp);
		if (e != EAGAIN || ap->a_op != F_SETLK)
			break;
		if (!counted)
			atomic_add_int(&locks_conflicts, 1);
		counted = true;
		if (!(ap->a_flags & F_WAIT))
			break;
		/* Local releases signal immediately. Other clients can only be
		 * observed by retrying the nonblocking SMB request. */
		atomic_add_int(&locks_waiting, 1);
		e = tsleep(vp, PCATCH, "smbxlck", MAX(1, hz / 5));
		atomic_subtract_int(&locks_waiting, 1);
		if (e && e != EWOULDBLOCK)
			break;
	}
	return e;
}
