/* SPDX-License-Identifier: BSD-2-Clause
 * Read-only pager for immutable shares. Remote changes to resident pages
 * are outside this mode's contract. No writable MAP_SHARED support.
 */

/*
 * Regular files on a normal multiplexed mount use live FileIds. Only the
 * read-only mapping mode creates a VM object, sized from a fresh metadata
 * query.
 */
static int
x_vopen(struct vop_open_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct xmount *mount = vp->v_mount->mnt_data;
	if (vp->v_type == VREG && mount->mux && !(mount->mode & ~XS_RECOVER))
		return live_begin(mount, vp->v_data, ap->a_mode);
	if (vp->v_type != VREG || !(mount->mode & XS_MAP))
		return 0;
	struct xhandle handle;
	struct xnode *node = vp->v_data;
	int error = fetch_or_create_attributes(mount, node->path, &handle, 0);
	if (error)
		return error;
	return vnode_create_vobject(vp, handle.size, ap->a_td);
}

/*
 * Map the requested pages into a temporary contiguous kernel range and fill it
 * through the ordinary read path. A partial last page is zero-filled. Missing
 * an entire page fails the request before any page is marked valid.
 */
static int
x_getpages(struct vop_getpages_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct xmount *mount = vp->v_mount->mnt_data;
	if (!(mount->mode & XS_MAP) || !vp->v_object || ap->a_count <= 0)
		return VM_PAGER_ERROR;
	if (ap->a_rbehind)
		*ap->a_rbehind = 0;
	if (ap->a_rahead)
		*ap->a_rahead = 0;
	int pages = ap->a_count;
	vm_size_t size = ptoa((vm_size_t)pages);
	vm_offset_t address = kva_alloc(size);
	if (!address)
		return VM_PAGER_ERROR;
	pmap_qenter(address, ap->a_m, pages);
	struct iovec vec = { (void *)address, size };
	struct uio uio = { .uio_iov = &vec,
		.uio_iovcnt = 1,
		.uio_offset = IDX_TO_OFF(ap->a_m[0]->pindex),
		.uio_resid = size,
		.uio_segflg = UIO_SYSSPACE,
		.uio_rw = UIO_READ,
		.uio_td = curthread };
	int error = transfer_file_data(vp, &uio, false);
	if (uio.uio_resid >= PAGE_SIZE)
		error = EIO;
	if (!error && uio.uio_resid)
		memset(
		    (void *)(address + size - uio.uio_resid), 0, uio.uio_resid);
	/*
	 * Remove mappings before returning the address range to the allocator,
	 * including on short reads and transport errors.
	 */
	pmap_qremove(address, pages);
	kva_free(address, size);
	if (error)
		return VM_PAGER_ERROR;
	VM_OBJECT_WLOCK(vp->v_object);
	for (int i = 0; i < pages; i++)
		vm_page_valid(ap->a_m[i]);
	VM_OBJECT_WUNLOCK(vp->v_object);
	atomic_add_int(&paged, pages);
	return VM_PAGER_OK;
}
