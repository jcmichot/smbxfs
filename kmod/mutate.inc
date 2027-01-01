/* SPDX-License-Identifier: BSD-2-Clause
 * FILE_RENAME_INFORMATION, FILE_DISPOSITION_INFORMATION and EOF.
 * Always close the temporary handle, including on server refusal.
 */

/*
 * Serialize path changes with the mount's scratch buffer. Invalidate retained
 * reads and drain delayed writes before the mutation. SMB1 uses pathname
 * commands for rename and deletion and TRANS2 for a size change.
 */
static int
set_remote_file_info(struct vnode *vp, int kind, const char *to, uint64_t size)
{
	struct xmount *mount = vp->v_mount->mnt_data;
	struct xnode *node = vp->v_data;
	struct xhandle handle;
	uint8_t *body = mount->body;
	unsigned len;
	int error;
	if (vp->v_mount->mnt_flag & MNT_RDONLY)
		return EROFS;
	if (!node->path[0])
		return EBUSY;
	sx_xlock(&mount->lock);
	forget_handle(mount, node);
	if ((error = flush_extent(mount)))
		goto out;
	invalidate_read_window(mount);
	if (!mount->dialect && kind != 20) {
		/* Classic path-based commands. A rename cannot replace a
		 * target. */
		int cmd = to ? 7 : (vp->v_type == VDIR ? 1 : 6);
		unsigned pos = cmd == 1 ? 3 : 5;
		memset(body, 0, 8);
		if (cmd != 1) {
			body[0] = 1;
			le16enc(body + 1, 0x16);
		}
		unsigned bc = pos - 2;
		body[pos++] = 4;
		int body_size =
		    x_utf16(body + pos, (const unsigned char *)node->path);
		if (body_size < 0) {
			error = -body_size;
			goto out;
		}
		pos += body_size;
		le16enc(body + pos, 0);
		pos += 2;
		if (to) {
			body[pos++] = 4;
			body[pos++] = 0;
			body_size =
			    x_utf16(body + pos, (const unsigned char *)to);
			if (body_size < 0) {
				error = -body_size;
				goto out;
			}
			pos += body_size;
			le16enc(body + pos, 0);
			pos += 2;
		}
		le16enc(body + bc, pos - bc - 2);
		error = rpc(mount, cmd, pos, &len);
		goto out;
	}
	/*
	 * Only a pre-submission shortage of local slots or credits permits the
	 * individual CREATE, SET_INFO and CLOSE sequence below.
	 */
	if (mount->mux) {
		bool sent;
		error = chain_metadata(mount, node->path,
		    kind == 20 ? 0x82 : 0x10000, 1, &handle, kind, to, size,
		    &sent);
		if (sent || error)
			goto out;
	}
	error = remote_open(
	    mount, node->path, &handle, kind == 20 ? 0x82 : 0x10000, 1);
	if (error)
		goto out;
	if (!mount->dialect) {
		trans2(body, 8, 6, 8, 0);
		memcpy(body + 36, handle.id, 2);
		le16enc(body + 38, 0x104);
		le16enc(body + 40, 0);
		le64enc(body + 42, size);
		error = rpc(mount, 0x32, 50, &len);
	} else {
		int body_size = xs_set_body(body, &handle, kind, to, size);
		error = body_size < 0 ? -body_size :
					rpc(mount, 17, body_size, &len);
	}
	{
		int close_error = remote_close(mount, &handle);
		if (!error)
			error = close_error;
	}
out:
	/* A SET_INFO may have succeeded even if its CLOSE failed. */
	if (kind == 20)
		record_local_write(node->hash);
	sx_xunlock(&mount->lock);
	if (!error && kind != 20)
		cache_purge(vp);
	return error;
}

/* The directory creation mode makes child request FILE_DIRECTORY_FILE. */
static int
x_mkdir(struct vop_mkdir_args *ap)
{
	return lookup_or_create_child(ap->a_dvp, ap->a_cnp, ap->a_vpp, 2);
}

/* Keep unlink and rmdir distinct even though both encode file disposition. */
static int
x_remove(struct vop_remove_args *ap)
{
	if (ap->a_vp->v_type == VDIR)
		return EISDIR;
	return set_remote_file_info(ap->a_vp, 13, NULL, 0);
}

/* The directory itself cannot be its own removal target. */
static int
x_rmdir(struct vop_rmdir_args *ap)
{
	if (ap->a_vp == ap->a_dvp)
		return EINVAL;
	return set_remote_file_info(ap->a_vp, 13, NULL, 0);
}

/*
 * Construct the destination relative to the target directory. Cross-mount
 * moves and unsupported replacement semantics must fail before changing the
 * server. Purge affected name-cache entries only on success.
 */
static int
x_rename(struct vop_rename_args *ap)
{
	struct vnode *src = ap->a_fvp, *dst = ap->a_tvp, *parent = ap->a_tdvp;
	struct componentname *cn = ap->a_tcnp;
	struct xnode *dir = parent->v_data;
	char path[MAXPATHLEN];
	int error = 0;
	if (src->v_mount != parent->v_mount) {
		error = EXDEV;
		goto out;
	}
#if __FreeBSD_version >= 1500000
	if (ap->a_flags) {
		error = EOPNOTSUPP;
		goto out;
	}
#endif
	if (src == dst)
		goto out;
	if (parent == dst || (cn->cn_flags & ISDOTDOT)) {
		error = EINVAL;
		goto out;
	}
	if (dst && !((struct xmount *)src->v_mount->mnt_data)->dialect) {
		error = EEXIST;
		goto out;
	}
	struct xmount *mount = src->v_mount->mnt_data;
	error = build_child_path(path, dir->path, cn, &mount->local);
	if (error)
		goto out;
	error = set_remote_file_info(src, 10, path, 0);
	if (!error) {
		cache_purge(parent);
		cache_purge(ap->a_fdvp);
		if (dst)
			cache_purge(dst);
	}
out:
	/*
	 * The target directory and target vnode can alias. Balance both
	 * references while unlocking the shared vnode only once.
	 */
	if (parent == dst)
		vrele(parent);
	else
		vput(parent);
	if (dst)
		vput(dst);
	vrele(ap->a_fdvp);
	vrele(src);
	return error;
}
