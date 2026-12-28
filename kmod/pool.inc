/* SPDX-License-Identifier: BSD-2-Clause
 * Retain at most one large allocation per direction per mount. Callers
 * must fully initialize the transmitted range, including padding. */
#define XS_POOL_BYTES (XS_MAX_IO + 8192)
static unsigned reused_buffers, targeted, read_eof;
XS_STAT(reused_buffers, "Large buffers reused on this connection");
XS_STAT(targeted, "Individual replies waking a sleeping caller");
XS_STAT(read_eof, "Read completions reporting end of file");

/*
 * Small buffers are exact-size allocations. A pool-eligible request always
 * gets the full pool size, so a later larger request can use the same storage.
 * Take ownership under the queue mutex and allocate outside it.
 */
static void *
io_buffer(struct xs_mux *q, size_t bytes, bool tx, bool *pooled)
{
	*pooled = bytes >= (tx ? 256 : 768) * 1024 && bytes <= XS_POOL_BYTES;
	if (*pooled) {
		mtx_lock(&q->q);
		void *ptr = q->spare[tx];
		q->spare[tx] = NULL;
		mtx_unlock(&q->q);
		if (ptr) {
			atomic_add_int(&reused_buffers, 1);
			return ptr;
		}
		bytes = XS_POOL_BYTES;
	}
	atomic_add_int(&io_allocs, 1);
	return malloc(bytes, M_SMBX, M_WAITOK);
}

/*
 * Return a buffer to its original direction only after the last consumer
 * finishes. If another thread has filled the slot, free the surplus without
 * holding the queue mutex.
 */
static void
io_release(struct xs_mux *q, void *ptr, bool tx, bool pooled)
{
	if (pooled) {
		mtx_lock(&q->q);
		if (!q->spare[tx]) {
			q->spare[tx] = ptr;
			ptr = NULL;
		}
		mtx_unlock(&q->q);
	}
	if (ptr)
		free(ptr, M_SMBX);
}
