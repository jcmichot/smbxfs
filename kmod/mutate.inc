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
change_file(struct vnode *vp, int kind, const char *to, uint64_t size)
{
	struct xmount *m = vp->v_mount->mnt_data;
	struct xnode *node = vp->v_data;
	struct xhandle f;
	uint8_t *b = m->body;
	unsigned len;
	int e;
	if (vp->v_mount->mnt_flag & MNT_RDONLY)
		return EROFS;
	if (!node->path[0])
		return EBUSY;
	sx_xlock(&m->lock);
	forget_handle(m, node);
	if ((e = flush_extent(m)))
		goto out;
	drop_window(m);
	if (!m->dialect && kind != 20) {
		/* Classic path-based commands. A rename cannot replace a
		 * target. */
		int cmd = to ? 7 : (vp->v_type == VDIR ? 1 : 6);
		unsigned pos = cmd == 1 ? 3 : 5;
		memset(b, 0, 8);
		if (cmd != 1) {
			b[0] = 1;
			le16enc(b + 1, 0x16);
		}
		unsigned bc = pos - 2;
		b[pos++] = 4;
		int n = x_utf16(b + pos, (const unsigned char *)node->path);
		if (n < 0) {
			e = -n;
			goto out;
		}
		pos += n;
		le16enc(b + pos, 0);
		pos += 2;
		if (to) {
			b[pos++] = 4;
			b[pos++] = 0;
			n = x_utf16(b + pos, (const unsigned char *)to);
			if (n < 0) {
				e = -n;
				goto out;
			}
			pos += n;
			le16enc(b + pos, 0);
			pos += 2;
		}
		le16enc(b + bc, pos - bc - 2);
		e = rpc(m, cmd, pos, &len);
		goto out;
	}
	/*
	 * Only a pre-submission shortage of local slots or credits permits the
	 * individual CREATE, SET_INFO and CLOSE sequence below.
	 */
	if (m->mux) {
		bool sent;
		e = chain_metadata(m, node->path, kind == 20 ? 0x82 : 0x10000,
		    1, &f, kind, to, size, &sent);
		if (sent || e)
			goto out;
	}
	e = remote_open(m, node->path, &f, kind == 20 ? 0x82 : 0x10000, 1);
	if (e)
		goto out;
	if (!m->dialect) {
		trans2(b, 8, 6, 8, 0);
		memcpy(b + 36, f.id, 2);
		le16enc(b + 38, 0x104);
		le16enc(b + 40, 0);
		le64enc(b + 42, size);
		e = rpc(m, 0x32, 50, &len);
	} else {
		int n = xs_set_body(b, &f, kind, to, size);
		e = n < 0 ? -n : rpc(m, 17, n, &len);
	}
	{
		int ce = remote_close(m, &f);
		if (!e)
			e = ce;
	}
out:
	sx_xunlock(&m->lock);
	if (!e && kind != 20)
		cache_purge(vp);
	return e;
}

/* The directory creation mode makes child request FILE_DIRECTORY_FILE. */
static int
x_mkdir(struct vop_mkdir_args *ap)
{
	return child(ap->a_dvp, ap->a_cnp, ap->a_vpp, 2);
}

/* Keep unlink and rmdir distinct even though both encode file disposition. */
static int
x_remove(struct vop_remove_args *ap)
{
	if (ap->a_vp->v_type == VDIR)
		return EISDIR;
	return change_file(ap->a_vp, 13, NULL, 0);
}

/* The directory itself cannot be its own removal target. */
static int
x_rmdir(struct vop_rmdir_args *ap)
{
	if (ap->a_vp == ap->a_dvp)
		return EINVAL;
	return change_file(ap->a_vp, 13, NULL, 0);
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
	int e = 0;
	if (src->v_mount != parent->v_mount) {
		e = EXDEV;
		goto out;
	}
#if __FreeBSD_version >= 1500000
	if (ap->a_flags) {
		e = EOPNOTSUPP;
		goto out;
	}
#endif
	if (src == dst)
		goto out;
	if (parent == dst || (cn->cn_flags & ISDOTDOT)) {
		e = EINVAL;
		goto out;
	}
	if (dst && !((struct xmount *)src->v_mount->mnt_data)->dialect) {
		e = EEXIST;
		goto out;
	}
	struct xmount *m = src->v_mount->mnt_data;
	e = component_path(path, dir->path, cn, &m->local);
	if (e)
		goto out;
	e = change_file(src, 10, path, 0);
	if (!e) {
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
	return e;
}
