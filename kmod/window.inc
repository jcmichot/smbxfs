/* SPDX-License-Identifier: BSD-2-Clause
 * One owner of the stream, multiple SMB requests in flight. Writes have
 * small replies, reads have small requests. Do not mix the two directions
 * in one burst: both endpoints must be able to finish their sends.
 */

/*
 * This bounded burst path is used without a multiplexing reader. The caller
 * retains the mount sx and a valid open for the entire transfer. One linear
 * allocation holds either the staged writes or the reassembled reads.
 */
static int
window_io(struct xmount *m, struct xhandle *f, struct uio *u, bool wr)
{
	struct ticket jobs[XS_DEPTH];
	const unsigned cmd = wr ? 9 : 8;
	unsigned limit =
	    m->session.multi ? MIN(wr ? m->session.max_write : m->session.max_read, X_LARGE) : m->chunk;
	unsigned window = limit * XS_DEPTH;
	uint8_t *data = malloc(window, M_SMBX, M_WAITOK);
	int e = 0;

	while (u->uio_resid && !e) {
		if (!wr && (uint64_t)u->uio_offset >= f->size)
			break;
		unsigned total = MIN(window, u->uio_resid);
		if (!wr)
			total = MIN(total, f->size - u->uio_offset);
		if (wr) {
			/* Fault in all user bytes before sending the first
			 * write. */
			struct uio *copy = cloneuio(u);
			e = uiomove(data, total, copy);
			freeuio(copy);
			if (e)
				break;
		}
		memset(jobs, 0, sizeof(jobs));
		unsigned sent = 0, count = 0;
		/*
		 * Record byte offsets independently of MessageId. A low credit
		 * balance can reduce the size of the final request or end this
		 * burst early.
		 */
		while (sent < total && count < XS_DEPTH && m->session.credits) {
			struct ticket *t = &jobs[count];
			t->offset = sent;
			t->size = MIN(total - sent, limit);
			if (m->session.credits == 1)
				t->size = MIN(t->size, X_CHUNK);
			int n = x_io(
			    m->body, 0, f, wr, u->uio_offset + sent, t->size);
			if (n < 0) {
				e = -n;
				goto lost;
			}
			if (wr) {
				memcpy(m->body + n, data + sent, t->size);
				n += t->size;
			}
			e = dispatch_one(m, cmd, n, xs_cost(t->size), t);
			if (e)
				goto lost;
			count++;
			sent += t->size;
		}
		if (!count) {
			e = ENOTCONN;
			goto lost;
		}
		if (sent < total && !m->session.credits)
			atomic_add_int(&throttled, 1);
		if (count > 1)
			atomic_add_int(&batches, 1);
		unsigned high = atomic_load_acq_int(&peak);
		while (high < count && !atomic_cmpset_int(&peak, high, count))
			high = atomic_load_acq_int(&peak);

		/* Drain every final reply, including failures. Do not move the
		 * caller's uio past a hole when replies arrive out of order. */
		for (unsigned i = 0; i < count; i++) {
			unsigned index, len, start;
			e = collect_one(m, cmd, jobs, count, &index, &len);
			if (e)
				goto lost;
			if (index != i)
				atomic_add_int(&reordered, 1);
			struct ticket *t = &jobs[index];
			t->error = nt_error(m->status);
			if (t->error)
				continue;
			int n = x_done(m->body, len, 0, wr, t->size, &start);
			if (n < 0) {
				e = -n;
				goto lost;
			}
			t->transferred = n;
			if (!wr)
				memcpy(data + t->offset, m->body + start, n);
		}
		/*
		 * Only the contiguous successful prefix can be reported to VFS.
		 * Later writes may still have reached the server and must never
		 * be resubmitted here.
		 */
		unsigned valid = 0;
		for (unsigned i = 0; i < count; i++) {
			struct ticket *t = &jobs[i];
			e = t->error;
			if (e)
				break;
			valid += t->transferred;
			if (t->transferred < t->size) {
				if (wr)
					e = EIO;
				break;
			}
		}
		if (wr)
			advance_write(u, valid);
		else if (valid) {
			int copyerr = uiomove(data, valid, u);
			if (copyerr)
				e = copyerr;
		}
		if (valid != sent)
			break;
	}
	free(data, M_SMBX);
	return e;

lost:
	/* Discard the connection on framing loss. Never retry a write. */
	m->dead = true;
	m->valid = 0;
	request_session(m);
	free(data, M_SMBX);
	return e;
}
