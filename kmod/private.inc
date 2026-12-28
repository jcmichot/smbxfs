/* SPDX-License-Identifier: BSD-2-Clause
 * Private CREATE/CLOSE packets allow unrelated vnodes to progress while
 * another thread owns the mount scratch area. No shared handle state.
 */

/*
 * A non-NULL path selects CREATE and returns a decoded handle. Otherwise close
 * the supplied handle. The packet holds non-overlapping request and reply
 * storage until the receive thread retires the stack ticket.
 */
static int
private_packet(struct xmount *m, struct xhandle *f, const char *path,
    unsigned access, unsigned disp)
{
	struct xs_mux *q = m->mux;
	unsigned room = path ? 2 * MAXPATHLEN + 256 : 256;
	uint8_t *packet = malloc(room + 256, M_SMBX, M_WAITOK);
	struct xs_call c = {
		.cmd = path ? 5 : 6, .reply = packet + room, .capacity = 256
	};
	uint8_t *b = packet + 120;
	int n = path ? x_open(b, 0, path, access, disp) : x_close(b, 0, f);
	if (disp == 2 && access == 0x100081 && n > 0)
		le32enc(b + 40, 1);
	mtx_lock(&q->q);
	/* Count active callers, including those still waiting for a send slot.
	 */
	record_peak(&meta_peak, ++q->meta);
	mtx_unlock(&q->q);
	int e = n < 0 ? -n : mux_send(m, &c, b, n);
	if (!e)
		e = mux_wait(q, &c);
	if (!e && path) {
		e = x_opened(c.reply, c.len, 0, f);
		if (!e)
			f->generation = m->generation;
	}
	mtx_lock(&q->q);
	q->meta--;
	mtx_unlock(&q->q);
	free(packet, M_SMBX);
	return e;
}

/* CLOSE may run after session replacement. Its old FileId no longer
 * belongs to this tree. Discard it without sending a remote operation. */
static int
private_rpc(struct xmount *m, struct xhandle *f, const char *path,
    unsigned access, unsigned disp)
{
	sx_slock(&m->gate);
	int e = 0;
	if (path || f->generation == m->generation)
		e = private_packet(m, f, path, access, disp);
	sx_sunlock(&m->gate);
	return e;
}
