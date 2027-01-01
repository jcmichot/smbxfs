/* SPDX-License-Identifier: BSD-2-Clause
 * Vnode I/O dispatch. All paths enter with the mount sx held. The live
 * path consumes the lock, while retained and serial I/O return with it held.
 */

/* Borrow the only unambiguous active FileId across the unlocked transfer.
 * Overlapping opens instead require a private handle on one lane. */
static int
transfer_live(
    struct xmount *mount, struct vnode *vp, struct uio *uio, bool writing)
{
	struct xnode *node = vp->v_data;
	struct xhandle handle;
	int error;

	struct live_file *live = node->live;
	if (live && (live->rights & (writing ? FWRITE : FREAD))) {
		refcount_acquire(&live->refs);
		sx_xunlock(&mount->lock);
		atomic_add_int(writing ? &live_writes : &live_reads, 1);
		/* The CREATE length may predate a truncate or remote
		 * write. Only a separate verified lease allows
		 * retaining data across calls. Ordinary reads determine
		 * EOF. */
		handle = live->file;
		handle.size = INT64_MAX;
		if (!writing && live->rights == FREAD &&
		    (vp->v_mount->mnt_flag & MNT_RDONLY) &&
		    ahead_read(mount, live, node, uio, &error)) {
			/* The sequential window supplied this read. */
		} else if (!writing && live->rights == FREAD &&
		    mount->connections > 1 &&
		    uio->uio_resid >= (ssize_t)(mount->connections * X_CHUNK) &&
		    stripe_ready(mount, live, node->path))
			error = stripe_read(mount, live, uio);
		else
			error = stream_io(live->lane, &handle, uio, writing);
		int close_error = live_drop(mount, live);
		return error ? error : close_error;
	}
	sx_xunlock(&mount->lock);
	/* Overlapping opens have no stable descriptor identity.
	 * Keep this private OPEN, I/O and CLOSE on the same lane. */
	mount = data_peer(mount);
	error =
	    private_rpc(mount, &handle, node->path, writing ? 0x82 : 0x81, 1);
	if (error)
		return error;
	error = stream_io(mount, &handle, uio, writing);
	int close_error = private_rpc(mount, &handle, NULL, 0, 0);
	return error ? error : close_error;
}

/* The optional retained handle belongs to the vnode. Only readers pin it
 * while the mount lock is dropped for a multiplexed request. */
static int
transfer_with_retention(
    struct xmount *mount, struct xnode *node, struct uio *uio, bool writing)
{
	struct xhandle handle;
	int error;

	bool can_retain = !writing && (mount->mode & XS_KEEP) && !mount->locks;
	bool retained = can_retain && retained_handle_valid(mount, node);
	if (!retained)
		forget_handle(mount, node);
	unsigned epoch = atomic_load_acq_int(&mount->mux->epoch);
	if (retained) {
		handle = node->kept;
		atomic_add_int(&kept_hits, 1);
	} else {
		error = remote_open(
		    mount, node->path, &handle, writing ? 0x82 : 0x81, 1);
		if (error)
			return error;
		if (can_retain && !node->keep && mount->read_grant) {
			node->epoch = epoch;
			node->kept = handle;
			node->expires = (unsigned)ticks + MAX(hz / 10, 1);
			node->keep = true;
			retained = true;
		}
	}
	/*
	 * Pin the retained handle until this stream has drained.
	 * Invalidation while readers are active sets discard and defers
	 * CLOSE.
	 */
	if (retained)
		node->readers++;
	handle.generation = mount->generation;
	sx_xunlock(&mount->lock);
	error = stream_io(mount, &handle, uio, writing);
	sx_xlock(&mount->lock);
	if (retained) {
		node->readers--;
		if (error || node->discard)
			forget_handle(mount, node);
	} else {
		int close_error = remote_close(mount, &handle);
		if (!error)
			error = close_error;
	}
	return error;
}

/* The mount's packet buffer is private to this operation until return. */
static int
transfer_serial(struct xmount *mount, struct xnode *node, struct uio *uio,
    bool writing, struct xlock *lock_owner)
{
	struct xhandle handle;
	bool legacy = mount->dialect == 0;
	unsigned reply_bytes, data_offset, requested;
	int error, bytes;

	/*
	 * Use the mount's serial scratch buffer for locked I/O even when the
	 * receive thread routes its responses. Never substitute a reopened
	 * pathname after a failed reconnect.
	 */
	if (lock_owner) {
		if (lock_owner->lost ||
		    lock_owner->generation != mount->generation) {
			return ESTALE;
		}
		handle = lock_owner->file;
		error = 0;
	} else
		error = remote_open(
		    mount, node->path, &handle, writing ? 0x82 : 0x81, 1);
	if (error)
		return error;
	/*
	 * The serial burst path owns the socket until all replies are drained.
	 * SMB1, range locks and an active lease window use the single-request
	 * loop.
	 */
	if (!legacy && !lock_owner && !mount->cached_path[0] &&
	    uio->uio_resid > mount->chunk) {
		error = window_io(mount, &handle, uio, writing);
		int close_error = remote_close(mount, &handle);
		if (!error)
			error = close_error;
		return error;
	}
	while (uio->uio_resid > 0) {
		requested = MIN(uio->uio_resid, mount->chunk);
		if (!writing) {
			if ((uint64_t)uio->uio_offset >= handle.size)
				break;
			if (mount->cached_path[0])
				requested = mount->chunk;
			requested =
			    MIN(requested, handle.size - uio->uio_offset);
		}
		bytes = x_io(mount->body, legacy, &handle, writing,
		    uio->uio_offset, requested);
		if (bytes < 0) {
			error = -bytes;
			break;
		}
		if (writing) {
			/* Advance the original uio only after server
			 * acknowledgement. */
			error = stage_write_bytes(
			    uio, mount->body + bytes, requested);
			if (error)
				break;
			bytes += requested;
		}
		error = rpc(mount,
		    legacy ? (writing ? 0x2f : 0x2e) : (writing ? 9 : 8), bytes,
		    &reply_bytes);
		if (error)
			break;
		bytes = x_done(mount->body, reply_bytes, legacy, writing,
		    requested, &data_offset);
		if (bytes <= 0) {
			error = bytes < 0 ? -bytes : (writing ? EIO : 0);
			break;
		}
		if (writing) {
			advance_write(uio, bytes);
			if (lock_owner &&
			    (uint64_t)uio->uio_offset > lock_owner->file.size)
				lock_owner->file.size = uio->uio_offset;
		} else {
			if (mount->cached_path[0]) {
				memcpy(mount->block, mount->body + data_offset,
				    bytes);
				mount->offset = uio->uio_offset;
				mount->valid = bytes;
			}
			error = uiomove(mount->body + data_offset,
			    MIN(bytes, uio->uio_resid), uio);
			if (error)
				break;
		}
	}
	if (mount->cached_path[0]) {
		if (error)
			invalidate_read_window(mount);
		return error;
	}
	int close_error = lock_owner ? 0 : remote_close(mount, &handle);
	if (!error)
		error = close_error;
	return error;
}

/*
 * Select a data path while holding the mount sx. The optional serial window is
 * checked first. Multiplexed operations can release the sx once the FileId
 * lifetime is secured. A lock owner must keep using the exact server handle
 * that owns the range.
 */
static int
transfer_file_data(struct vnode *vp, struct uio *uio, bool writing)
{
	struct xnode *node = vp->v_data;
	struct xmount *mount = vp->v_mount->mnt_data;
	unsigned reply_bytes;
	int error;
	if (vp->v_type != VREG || uio->uio_offset < 0)
		return EINVAL;
	if (writing && (vp->v_mount->mnt_flag & MNT_RDONLY))
		return EROFS;
	sx_xlock(&mount->lock);
	if ((error = flush_extent(mount)))
		goto done;
	if (!writing && !mount->locks && mount->valid &&
	    !strcmp(node->path, mount->cached_path) &&
	    (uint64_t)uio->uio_offset >= mount->offset &&
	    (uint64_t)uio->uio_offset - mount->offset < mount->valid) {
		/* Order reuse after a signed echo and any pending lease break.
		 */
		memcpy(mount->body, mount->key, 16);
		error = rpc(mount, X_VALIDATE, 16, &reply_bytes);
		if (!error && reply_bytes == 1 && mount->body[0] == 1) {
			unsigned skip =
			    (uint64_t)uio->uio_offset - mount->offset;
			unsigned avail = mount->valid - skip;
			if (uio->uio_resid <= avail ||
			    mount->offset + mount->valid ==
				mount->cached.size) {
				atomic_add_int(&hits, 1);
				error = uiomove(mount->block + skip,
				    MIN(avail, uio->uio_resid), uio);
				goto done;
			}
		} else {
			atomic_add_int(&invalidations, 1);
		}
	}
	invalidate_read_window(mount);
	struct xlock *lock_owner = io_lock(mount, vp, writing);
	if (!mount->mux || lock_owner)
		error = transfer_serial(mount, node, uio, writing, lock_owner);
	else if (mount->mode & XS_KEEP)
		error = transfer_with_retention(mount, node, uio, writing);
	else
		return transfer_live(mount, vp, uio, writing);

done:
	sx_xunlock(&mount->lock);
	return error;
}
