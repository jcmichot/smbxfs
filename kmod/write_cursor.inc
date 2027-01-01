/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Keep the original cursor intact until the server confirms the WRITE.
 * The common single-vector case needs no allocation. For a scatter/gather
 * request, cloneuio also duplicates the mutable vector array.
 */
struct write_cursor {
	struct uio uio;
	struct iovec vector;
};

static inline struct uio *
copy_write_cursor(struct write_cursor *local, struct uio *original)
{
	if (original->uio_iovcnt != 1)
		return cloneuio(original);
	local->uio = *original;
	local->vector = *original->uio_iov;
	local->uio.uio_iov = &local->vector;
	return &local->uio;
}

/* Copy without consuming VOP_WRITE's cursor on a fault or failed RPC. */
static int
stage_write_bytes(struct uio *original, void *destination, int length)
{
	struct write_cursor local;
	struct uio *cursor = copy_write_cursor(&local, original);
	int error = uiomove(destination, length, cursor);
	if (cursor != &local.uio)
		freeuio(cursor);
	return error;
}
