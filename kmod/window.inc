/* SPDX-License-Identifier: BSD-2-Clause
 * One owner of the stream, multiple SMB requests in flight. Writes have
 * small replies, reads have small requests. Do not mix the two directions
 * in one burst: both endpoints must be able to finish their sends.
 */

static inline unsigned
session_io_limit(const struct xmount *mount, bool writing)
{
	if (!mount->session.multi)
		return mount->chunk;
	return writing ? mount->session.max_write : mount->session.max_read;
}

/*
 * This bounded burst path is used without a multiplexing reader. The caller
 * retains the mount sx and a valid open for the entire transfer. One linear
 * allocation holds either the staged writes or the reassembled reads.
 */
static int
window_io(
    struct xmount *mount, struct xhandle *handle, struct uio *uio, bool writing)
{
	struct ticket jobs[XS_DEPTH];
	const unsigned command = writing ? 9 : 8;
	const unsigned limit = MIN(session_io_limit(mount, writing), X_LARGE);
	/* Size the staging area to this operation, including the final
	 * read near EOF. Do not allocate an entire burst for a short I/O. */
	if (!uio->uio_resid ||
	    (!writing && (uint64_t)uio->uio_offset >= handle->size))
		return 0;
	unsigned buffer_size = MIN(limit * XS_DEPTH, uio->uio_resid);
	if (!writing)
		buffer_size = MIN(buffer_size, handle->size - uio->uio_offset);
	uint8_t *data = malloc(buffer_size, M_SMBX, M_WAITOK);
	int error = 0;

	while (uio->uio_resid && !error) {
		if (!writing && (uint64_t)uio->uio_offset >= handle->size)
			break;
		unsigned burst_size = MIN(buffer_size, uio->uio_resid);
		if (!writing)
			burst_size =
			    MIN(burst_size, handle->size - uio->uio_offset);
		if (writing) {
			/* Fault in all user bytes before sending the first
			 * write. */
			error = stage_write_bytes(uio, data, burst_size);
			if (error)
				break;
		}

		unsigned sent = 0, count = 0;
		/*
		 * Record byte offsets independently of MessageId. A low credit
		 * balance can reduce the size of the final request or end this
		 * burst early.
		 */
		while (sent < burst_size && count < XS_DEPTH &&
		    mount->session.credits) {
			struct ticket *request = &jobs[count];
			memset(request, 0, sizeof(*request));
			request->offset = sent;
			request->size = MIN(burst_size - sent, limit);
			if (mount->session.credits == 1)
				request->size = MIN(request->size, X_CHUNK);
			int length = x_io(mount->body, 0, handle, writing,
			    uio->uio_offset + sent, request->size);
			if (length < 0) {
				error = -length;
				goto lost;
			}
			if (writing) {
				memcpy(mount->body + length, data + sent,
				    request->size);
				length += request->size;
			}
			error = dispatch_one(mount, command, length,
			    xs_cost(request->size), request);
			if (error)
				goto lost;
			count++;
			sent += request->size;
		}
		if (!count) {
			error = ENOTCONN;
			goto lost;
		}
		if (sent < burst_size && !mount->session.credits)
			atomic_add_int(&throttled, 1);
		if (count > 1)
			atomic_add_int(&batches, 1);
		record_peak(&peak, count);

		/* Drain every final reply, including failures. Do not move the
		 * caller's uio past a hole when replies arrive out of order. */
		for (unsigned i = 0; i < count; i++) {
			unsigned index, reply_size, data_offset;
			error = collect_one(
			    mount, command, jobs, count, &index, &reply_size);
			if (error)
				goto lost;
			if (index != i)
				atomic_add_int(&reordered, 1);
			struct ticket *request = &jobs[index];
			request->error = nt_error(mount->status);
			if (request->error)
				continue;
			int length = x_done(mount->body, reply_size, 0, writing,
			    request->size, &data_offset);
			if (length < 0) {
				error = -length;
				goto lost;
			}
			request->transferred = length;
			if (!writing)
				memcpy(data + request->offset,
				    mount->body + data_offset, length);
		}
		/*
		 * Only the contiguous successful prefix can be reported to VFS.
		 * Later writes may still have reached the server and must never
		 * be resubmitted here.
		 */
		unsigned confirmed = 0;
		for (unsigned i = 0; i < count; i++) {
			struct ticket *request = &jobs[i];
			error = request->error;
			if (error)
				break;
			confirmed += request->transferred;
			if (request->transferred < request->size) {
				if (writing)
					error = EIO;
				break;
			}
		}
		if (writing)
			advance_write(uio, confirmed);
		else if (confirmed) {
			int copy_error = uiomove(data, confirmed, uio);
			if (copy_error)
				error = copy_error;
		}
		if (confirmed != sent)
			break;
	}
	free(data, M_SMBX);
	return error;

lost:
	/* Discard the connection on framing loss. Never retry a write. */
	mount->dead = true;
	mount->valid = 0;
	request_session(mount);
	free(data, M_SMBX);
	return error;
}
