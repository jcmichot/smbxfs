/* SPDX-License-Identifier: BSD-2-Clause
 * Delayed writes are opt-in. Hold a non-shared server handle, never reopen
 * the name to replay data after a lost connection. Only one contiguous
 * extent is buffered for the entire mount. No network I/O in a callout.
 */
static unsigned delayed, flushes, paged;
SYSCTL_UINT(
    _vfs_smbxfs, OID_AUTO, delayed, CTLFLAG_RD, &delayed, 0, "Staged writes");
SYSCTL_UINT(_vfs_smbxfs, OID_AUTO, flushes, CTLFLAG_RD, &flushes, 0,
    "Confirmed flushes");
SYSCTL_UINT(
    _vfs_smbxfs, OID_AUTO, pages, CTLFLAG_RD, &paged, 0, "Pages loaded");

/*
 * Caller holds mount->lock across WRITE and CLOSE. A short WRITE leaves the
 * server state uncertain. Preserve the first failure in extent->error and keep
 * the extent so later flushes report the failure without resending the data.
 */
static int
flush_extent(struct xmount *mount)
{
	struct dirty_extent *extent = mount->dirty;
	if (!extent || !extent->used)
		return 0;
	if (extent->error)
		return extent->error;
	bool legacy = !mount->dialect;
	unsigned reply_bytes, start;
	int bytes = x_io(mount->body, legacy, &extent->file, true,
	    extent->offset, extent->used);
	if (bytes < 0)
		return extent->error = -bytes;
	memcpy(mount->body + bytes, extent->bytes, extent->used);
	int error =
	    rpc(mount, legacy ? 0x2f : 9, bytes + extent->used, &reply_bytes);
	record_local_write(extent->path_hash);
	if (!error &&
	    x_done(mount->body, reply_bytes, legacy, true, extent->used,
		&start) != (int)extent->used)
		error = EIO;
	if (!error)
		error = remote_close(mount, &extent->file);
	XD(mount, XD_RESULT(XD_CACHE, error), "flush bytes=%u errno=%d",
	    (unsigned)extent->used, error);
	if (error)
		return extent->error = error;
	atomic_add_int(&flushes, 1);
	extent->used = 0;
	return 0;
}

/*
 * Append only adjacent bytes for the same path. Flush before changing the
 * target or exceeding the buffer. Reserve an exclusive open for a new extent
 * before accepting any bytes from the caller.
 */
static int
stage_extent(struct xmount *mount, struct xnode *node, struct uio *uio)
{
	struct dirty_extent *extent = mount->dirty;
	int error = 0;
	sx_xlock(&mount->lock);
	if (extent->used &&
	    (strcmp(extent->path, node->path) ||
		extent->offset + extent->used != (uint64_t)uio->uio_offset ||
		extent->used + uio->uio_resid > mount->chunk))
		error = flush_extent(mount);
	if (!error && extent->error)
		error = extent->error;
	if (!error && !extent->used) {
		invalidate_read_window(mount);
		error =
		    remote_open(mount, node->path, &extent->file, 0x100082, 1);
		extent->path_hash = node->hash;
		extent->offset = uio->uio_offset;
		strlcpy(extent->path, node->path, sizeof(extent->path));
	}
	if (!error) {
		unsigned bytes = uio->uio_resid;
		/*
		 * A fault while copying leaves extent->used and the caller's
		 * uio unchanged. Discard a newly opened handle if no bytes were
		 * staged.
		 */
		error =
		    stage_write_bytes(uio, extent->bytes + extent->used, bytes);
		if (!error) {
			extent->used += bytes;
			advance_write(uio, bytes);
			atomic_add_int(&delayed, 1);
		} else if (!extent->used)
			(void)remote_close(mount, &extent->file);
	}
	sx_xunlock(&mount->lock);
	return error;
}

/*
 * The delayed extent belongs to the mount, so fsync on any vnode drains it.
 * Ordinary writes already request write-through on the wire.
 */
static int
x_fsync(struct vop_fsync_args *ap)
{
	struct xmount *mount = ap->a_vp->v_mount->mnt_data;
	sx_xlock(&mount->lock);
	int error = flush_extent(mount);
	sx_xunlock(&mount->lock);
	return error;
}
