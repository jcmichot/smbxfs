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
durable_reply(const uint8_t *body, unsigned len, bool v2, bool *persistent)
{
	if (len < 88)
		return false;
	unsigned pos = le32dec(body + 80), left = le32dec(body + 84);
	if (pos < 152 || (pos & 7) || pos - 64 > len || left > len - (pos - 64))
		return false;
	const uint8_t *ctx = body + (pos - 64);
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
open_lock_handle(struct xmount *mount, struct xlock *owner_lock, bool reconnect)
{
	struct xhandle handle;
	if (!mount->dialect || !(mount->session.mode & XS_DURABLE))
		return remote_open(mount, owner_lock->path, &owner_lock->file,
		    owner_lock->writable ? 0x83 : 1, 1);
	bool v2 = mount->dialect >= 3;
	bool prefer = v2 && mount->local.prefer_persistent;
	bool persistent =
	    reconnect ? owner_lock->persistent : prefer && mount->ca;
	if (persistent && !mount->ca)
		return ESTALE;
	if (!reconnect && prefer && !mount->ca)
		atomic_add_int(&persistent_skips, 1);
	uint8_t *body = mount->body;
	int request_bytes = x_open(
	    body, 0, owner_lock->path, owner_lock->writable ? 0x83 : 1, 1);
	if (request_bytes < 0)
		return -request_bytes;
	unsigned pos = roundup2(request_bytes, 8), len;
	unsigned bytes = v2 ? (reconnect ? 36 : 32) : 16;
	unsigned total = roundup2(24 + bytes, 8);
	memset(body + request_bytes, 0, pos + total - request_bytes);
	body[3] = 9; /* batch oplock */
	le32enc(body + 48, pos + 64);
	le32enc(body + 52, total);
	uint8_t *ctx = body + pos, *data = ctx + 24;
	le16enc(ctx + 4, 16);
	le16enc(ctx + 6, 4);
	le16enc(ctx + 10, 24);
	le32enc(ctx + 12, bytes);
	memcpy(ctx + 16,
	    v2 ? (reconnect ? "DH2C" : "DH2Q") : (reconnect ? "DHnC" : "DHnQ"),
	    4);
	if (reconnect)
		memcpy(data, owner_lock->file.id, 16);
	if (v2) {
		if (!reconnect)
			arc4random_buf(
			    owner_lock->guid, sizeof(owner_lock->guid));
		/* Timeout zero selects the server default. */
		memcpy(data + 16, owner_lock->guid, 16);
		le32enc(data + (reconnect ? 32 : 4), persistent ? 2 : 0);
	}
	int error = rpc(mount, 5, pos + total, &len);
	if (!error)
		error = x_opened(body, len, 0, &handle);
	if (error)
		return error;
	owner_lock->file = handle;
	if (reconnect) {
		owner_lock->generation = mount->generation;
		atomic_add_int(&durable_resumes, 1);
		if (persistent)
			atomic_add_int(&persistent_resumes, 1);
	} else if (durable_reply(body, len, v2, &owner_lock->persistent)) {
		owner_lock->durable = true;
		owner_lock->persistent &= persistent;
		atomic_add_int(&durable_grants, 1);
		if (v2)
			atomic_add_int(&v2_grants, 1);
		if (owner_lock->persistent)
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
send_range_lock(struct xmount *mount, struct xlock *owner_lock,
    const struct xregion *region, bool unlock)
{
	uint8_t *body = mount->body;
	unsigned len;
	memset(body, 0, 48);
	if (mount->dialect) {
		le16enc(body, 48);
		le16enc(body + 2, 1);
		memcpy(body + 8, owner_lock->file.id, 16);
		le64enc(body + 24, region->start);
		le64enc(body + 32, (region->end - region->start));
		le32enc(body + 40, unlock ? 4 : (region->exclusive ? 18 : 17));
		return rpc(mount, 10, 48, &len);
	}
	body[0] = 8;
	body[1] = 0xff;
	memcpy(body + 5, owner_lock->file.id, 2);
	body[7] = 0x10 | (region->exclusive ? 0 : 1);
	le16enc(body + (unlock ? 13 : 15), 1);
	le16enc(body + 17, 20);
	le16enc(body + 19, 1);
	le32enc(body + 23, region->start >> 32);
	le32enc(body + 27, region->start);
	le32enc(body + 31, (region->end - region->start) >> 32);
	le32enc(body + 35, (region->end - region->start));
	return rpc(mount, 0x24, 39, &len);
}

/* mount->lock protects owner lists. Only the admission budget spans mounts. */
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
region_count(const struct xregion *region)
{
	unsigned count = 0;
	for (; region; region = region->next)
		count++;
	return count;
}

static void
free_regions(struct xregion *region)
{
	while (region) {
		struct xregion *next = region->next;
		free(region, M_SMBX);
		region = next;
	}
}

static bool
reserve_ranges(unsigned count)
{
	unsigned used, limit;
	do {
		used = atomic_load_acq_int(&locks_reserved);
		limit = atomic_load_acq_int(&max_locks);
		if (used >= limit || count > limit - used)
			return false;
	} while (!atomic_cmpset_int(&locks_reserved, used, used + count));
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
mark_lost(struct xlock *owner_lock)
{
	if (!owner_lock->lost)
		atomic_add_int(&locks_lost, region_count(owner_lock->ranges));
	owner_lock->lost = true;
	owner_lock->durable = false;
}

static void
resume_locks(struct xmount *mount)
{
	for (struct xlock *owner_lock = mount->locks; owner_lock;
	    owner_lock = owner_lock->next) {
		if (owner_lock->lost)
			continue;
		if (!owner_lock->durable) {
			mark_lost(owner_lock);
			continue;
		}
		int error = open_lock_handle(mount, owner_lock, true);
		if (error) {
			mark_lost(owner_lock);
			atomic_add_int(&durable_failures, 1);
			mount_event(mount, "durable-lost", error);
		} else {
			atomic_add_int(
			    &locks_recovered, region_count(owner_lock->ranges));
			mount_event(mount, "durable-resumed", 0);
		}
		wakeup(owner_lock->vp);
	}
}

/* Never carry a raw VFS owner pointer beyond final close or reclaim. */
static int
remove_owner(struct xmount *mount, struct xlock **link, bool close_file)
{
	struct xlock *owner_lock = *link;
	int error = 0;

	*link = owner_lock->next;
	if (close_file && !owner_lock->lost &&
	    owner_lock->generation == mount->generation)
		error = remote_close(mount, &owner_lock->file);
	commit_ranges(-(int)region_count(owner_lock->ranges));
	free_regions(owner_lock->ranges);
	wakeup(owner_lock->vp);
	free(owner_lock, M_SMBX);
	return error;
}

static void
discard_locks(struct xmount *mount, struct vnode *vp)
{
	struct xlock **link = &mount->locks;
	while (*link) {
		if (!vp || (*link)->vp == vp)
			(void)remove_owner(mount, link, vp != NULL);
		else
			link = &(*link)->next;
	}
}

/* VOP_READ has no descriptor argument. Compare addresses only, never
 * dereference a borrowed file pointer. Duplicates share flock ownership. */
static struct xlock *
io_lock(struct xmount *mount, struct vnode *vp, bool writing)
{
	for (struct xlock *owner_lock = mount->locks; owner_lock;
	    owner_lock = owner_lock->next) {
		if (owner_lock->vp != vp)
			continue;
		if (owner_lock->flock) {
			struct filedesc *fdp = curproc->p_fd;
			int fd = 0;
			if (!fdp)
				continue;
			while (fd < fdp->fd_nfiles &&
			    fget_noref_unlocked(fdp, fd) != owner_lock->owner)
				fd++;
			if (fd >= fdp->fd_nfiles)
				continue;
		} else if (owner_lock->owner != curproc->p_leader)
			continue;
		if (owner_lock->lost || !writing || owner_lock->writable)
			return owner_lock;
	}
	return NULL;
}

static struct xregion *
new_region(uint64_t start, uint64_t end, bool exclusive, struct xregion *next)
{
	struct xregion *region = malloc(sizeof(*region), M_SMBX, M_WAITOK);
	region->start = start;
	region->end = end;
	region->exclusive = exclusive;
	region->next = next;
	return region;
}

/* SMB unlock requires an exact match. Replace only intersecting records.
 * Keep the original chain intact until all remote operations succeed.
 * A split can require two retained fragments plus one new interval. */
static int
edit_regions(struct xmount *mount, struct xlock *owner_lock,
    struct xregion *requested, bool unlock)
{
	struct xregion **link = &owner_lock->ranges, *first, *last = NULL,
		       *after;
	struct xregion *replacement = NULL, *region, *stop;
	int removed = 0, error = 0;
	bool rollback_failed = false;

	while (*link && (*link)->end <= requested->start)
		link = &(*link)->next;
	first = *link;
	for (after = first; after && after->start < requested->end;
	    after = after->next) {
		last = after;
		removed++;
	}
	if (!last && unlock)
		return 0;
	if (!unlock && last == first && first &&
	    first->start <= requested->start && first->end >= requested->end &&
	    first->exclusive == requested->exclusive)
		return 0;
	if (last && last->end > requested->end)
		replacement = new_region(
		    requested->end, last->end, last->exclusive, NULL);
	if (!unlock)
		replacement = new_region(requested->start, requested->end,
		    requested->exclusive, replacement);
	if (last && first->start < requested->start)
		replacement = new_region(first->start, requested->start,
		    first->exclusive, replacement);

	int delta = (int)region_count(replacement) - removed;
	if (delta > 0 && !reserve_ranges(delta)) {
		free_regions(replacement);
		return ENOLCK;
	}
	for (stop = first; stop != after; stop = stop->next) {
		error = send_range_lock(mount, owner_lock, stop, true);
		if (error)
			goto restore;
	}
	for (region = replacement; region; region = region->next) {
		error = send_range_lock(mount, owner_lock, region, false);
		if (error) {
			for (struct xregion *applied = replacement;
			    applied != region; applied = applied->next)
				if (send_range_lock(
					mount, owner_lock, applied, true))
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
	wakeup(owner_lock->vp);
	return 0;

restore:
	for (region = first; region != stop; region = region->next)
		if (send_range_lock(mount, owner_lock, region, false))
			rollback_failed = true;
	free_regions(replacement);
	if (delta > 0)
		atomic_subtract_int(&locks_reserved, delta);
	if (rollback_failed) {
		(void)remote_close(mount, &owner_lock->file);
		mark_lost(owner_lock);
		return ESTALE;
	}
	return error;
}

/* SMB has no GETLK. Probe an otherwise unowned interval with a temporary
 * nonblocking lock and immediately close the dedicated server handle. */
static int
probe_region(struct xmount *mount, const char *path, struct xregion *requested,
    struct flock *request)
{
	struct xlock *probe = malloc(sizeof(*probe), M_SMBX, M_WAITOK | M_ZERO);
	int error = remote_open(
	    mount, path, &probe->file, requested->exclusive ? 0x83 : 1, 1);
	if (!error) {
		error = send_range_lock(mount, probe, requested, false);
		if (error == EAGAIN) {
			request->l_pid = -1;
			request->l_type = F_WRLCK;
			request->l_whence = SEEK_SET;
			request->l_start = requested->start;
			request->l_len = requested->end == INT64_MAX ?
			    0 :
			    requested->end - requested->start;
			error = 0;
		} else if (!error) {
			error = send_range_lock(mount, probe, requested, true);
			request->l_type = F_UNLCK;
		}
		int close_error = remote_close(mount, &probe->file);
		if (!error)
			error = close_error;
	}
	free(probe, M_SMBX);
	return error;
}

static int
lock_attempt(struct xmount *mount, struct vop_advlock_args *ap,
    struct xregion *requested)
{
	struct vnode *vp = ap->a_vp;
	struct xnode *node = vp->v_data;
	struct flock *request = ap->a_fl;
	bool flock = (ap->a_flags & F_FLOCK) != 0;
	bool query = ap->a_op == F_GETLK;
	bool unlock = ap->a_op == F_UNLCK;
	struct xlock **owned_link = NULL, *owner_lock;
	struct xregion *conflict = NULL;
	pid_t pid = -1;

	for (struct xlock **link = &mount->locks; *link;
	    link = &(*link)->next) {
		owner_lock = *link;
		if (owner_lock->vp != vp)
			continue;
		bool same_owner =
		    owner_lock->owner == ap->a_id && owner_lock->flock == flock;
		/* An owner cannot conflict with its own ranges. On unlock
		 * only the matching owner has work to do. */
		if (same_owner) {
			owned_link = link;
			if (unlock)
				break;
			continue;
		}
		if (unlock || owner_lock->lost)
			continue;
		for (struct xregion *region = owner_lock->ranges;
		    region && region->start < requested->end;
		    region = region->next) {
			if (region->end <= requested->start)
				continue;
			if ((requested->exclusive || region->exclusive) &&
			    (!conflict || region->start < conflict->start)) {
				conflict = region;
				pid = owner_lock->pid;
				/* Owner ranges are ordered by starting offset.
				 */
				break;
			}
		}
	}
	if (owned_link && (*owned_link)->lost) {
		if (unlock)
			(void)remove_owner(mount, owned_link, false);
		return ESTALE;
	}
	if (conflict) {
		if (!query)
			return EAGAIN;
		request->l_type = conflict->exclusive ? F_WRLCK : F_RDLCK;
		request->l_pid = pid;
		request->l_whence = SEEK_SET;
		request->l_start = conflict->start;
		request->l_len = conflict->end == INT64_MAX ?
		    0 :
		    conflict->end - conflict->start;
		return 0;
	}
	if (query) {
		/* Do not probe a range already locked by this owner through
		 * a different FileId. Check the gaps on both sides instead. */
		struct xregion gap = *requested;
		for (struct xregion *region =
			 owned_link ? (*owned_link)->ranges : NULL;
		    region && region->start < requested->end;
		    region = region->next) {
			if (region->end <= gap.start)
				continue;
			if (gap.start < region->start) {
				gap.end = region->start;
				int error = probe_region(
				    mount, node->path, &gap, request);
				if (error || request->l_type != F_UNLCK)
					return error;
			}
			gap.start = region->end;
		}
		gap.end = requested->end;
		if (gap.start < gap.end)
			return probe_region(mount, node->path, &gap, request);
		request->l_type = F_UNLCK;
		return 0;
	}
	if (unlock && !owned_link)
		return 0;
	forget_handle(mount, node);
	invalidate_read_window(mount);
	int error;
	if (!owned_link) {
		owner_lock =
		    malloc(sizeof(*owner_lock), M_SMBX, M_WAITOK | M_ZERO);
		owner_lock->owner = ap->a_id;
		owner_lock->vp = vp;
		owner_lock->flock = flock;
		owner_lock->pid = flock ? -1 : curproc->p_leader->p_pid;
		owner_lock->generation = mount->generation;
		owner_lock->writable = !(vp->v_mount->mnt_flag & MNT_RDONLY);
		strlcpy(owner_lock->path, node->path, sizeof(owner_lock->path));
		error = open_lock_handle(mount, owner_lock, false);
		if (error == EACCES && !requested->exclusive &&
		    owner_lock->writable) {
			owner_lock->writable = false;
			error = open_lock_handle(mount, owner_lock, false);
		}
		if (error) {
			free(owner_lock, M_SMBX);
			return error;
		}
		owner_lock->next = mount->locks;
		mount->locks = owner_lock;
		owned_link = &mount->locks;
	}
	owner_lock = *owned_link;
	if (requested->exclusive && !unlock && !owner_lock->writable)
		return EACCES;
	error = edit_regions(mount, owner_lock, requested, unlock);
	/* Close/exit must release the owner even after an uncertain RPC. */
	if (!owner_lock->ranges ||
	    (unlock && !requested->start && requested->end == INT64_MAX)) {
		int close_error = remove_owner(mount, owned_link, true);
		if (!error)
			error = close_error;
	}
	return error;
}

static int
x_advlock(struct vop_advlock_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct xmount *mount;
	struct flock *request = ap->a_fl;
	struct xregion requested = { .exclusive = request->l_type == F_WRLCK };
	bool counted = false;
	int error;

	if (!(ap->a_flags & (F_POSIX | F_FLOCK)) || (ap->a_flags & F_REMOTE) ||
	    (request->l_whence != SEEK_SET && request->l_whence != SEEK_CUR &&
		request->l_whence != SEEK_END) ||
	    (ap->a_op != F_SETLK && ap->a_op != F_GETLK && ap->a_op != F_UNLCK))
		return EOPNOTSUPP;
	/* FreeBSD resolves SEEK_CUR before VOP_ADVLOCK. For SEEK_END,
	 * bypass cached attributes and sample EOF once per system call.
	 * A blocking retry must keep its original absolute byte range. */
	off_t start = request->l_start;
	if (request->l_whence == SEEK_END) {
		struct xhandle info;
		error = vn_lock(vp, LK_SHARED);
		if (error)
			return error;
		struct xnode *node = vp->v_data;
		if (vp->v_type != VREG || !node)
			error = ESTALE;
		else {
			mount = vp->v_mount->mnt_data;
			error = mount->dirty ? EOPNOTSUPP :
					       fetch_or_create_attributes(
						   mount, node->path, &info, 0);
		}
		VOP_UNLOCK(vp);
		if (error)
			return error;
		if (info.size > INT64_MAX ||
		    start > INT64_MAX - (off_t)info.size)
			return EOVERFLOW;
		start += (off_t)info.size;
	}
	if (start < 0 || request->l_len < -start)
		return EINVAL;
	if (request->l_len > INT64_MAX - start)
		return EOVERFLOW;
	requested.start = start;
	requested.end = request->l_len ? start + request->l_len : INT64_MAX;
	if (request->l_len < 0) {
		requested.start = requested.end;
		requested.end = start;
	}
	if (requested.start == requested.end)
		return EINVAL;

	/* VOP_ADVLOCK enters with an unlocked vnode. Pin the mount data
	 * only for the attempt. A sleeping waiter must not block reclaim
	 * or keep pointers to a forced-unmounted file system. */
	for (;;) {
		error = vn_lock(vp, LK_SHARED);
		if (error)
			return error;
		if (vp->v_type != VREG || vp->v_data == NULL) {
			VOP_UNLOCK(vp);
			return ESTALE;
		}
		mount = vp->v_mount->mnt_data;
		sx_xlock(&mount->lock);
		if (mount->dirty)
			error = EOPNOTSUPP;
		else if (ap->a_op == F_SETLK && requested.exclusive &&
		    (vp->v_mount->mnt_flag & MNT_RDONLY))
			error = EROFS;
		else
			error = lock_attempt(mount, ap, &requested);
		sx_xunlock(&mount->lock);
		VOP_UNLOCK(vp);
		if (error != EAGAIN || ap->a_op != F_SETLK)
			break;
		if (!counted)
			atomic_add_int(&locks_conflicts, 1);
		counted = true;
		if (!(ap->a_flags & F_WAIT))
			break;
		/* Local releases signal immediately. Other clients can only be
		 * observed by retrying the nonblocking SMB request. */
		atomic_add_int(&locks_waiting, 1);
		error = tsleep(vp, PCATCH, "smbxlck", MAX(1, hz / 5));
		atomic_subtract_int(&locks_waiting, 1);
		if (error && error != EWOULDBLOCK)
			break;
	}
	return error;
}
