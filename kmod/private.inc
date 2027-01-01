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
private_packet(struct xmount *mount, struct xhandle *handle, const char *path,
    unsigned access, unsigned disposition)
{
	struct xs_mux *queue = mount->mux;
	/* Reserve framing, CREATE fields, digest scratch and at most
	 * two UTF-16LE bytes per UTF-8 input byte. CLOSE has no name. */
	size_t room = 256 + (path ? 2 * strlen(path) : 0);
	uint8_t *packet = malloc(room + 256, M_SMBX, M_WAITOK);
	struct xs_call call = {
		.cmd = path ? 5 : 6, .reply = packet + room, .capacity = 256
	};
	uint8_t *body = packet + 120;
	int body_size = path ? x_open(body, 0, path, access, disposition) :
			       x_close(body, 0, handle);
	if (disposition == 2 && access == 0x100081 && body_size > 0)
		le32enc(body + 40, 1);
	mtx_lock(&queue->q);
	/* Count active callers, including those still waiting for a send slot.
	 */
	record_peak(&meta_peak, ++queue->meta);
	mtx_unlock(&queue->q);
	int error = body_size < 0 ? -body_size :
				    mux_send(mount, &call, body, body_size);
	if (!error)
		error = mux_wait(queue, &call);
	if (!error && path) {
		error = x_opened(call.reply, call.len, 0, handle);
		if (!error)
			handle->generation = mount->generation;
	}
	mtx_lock(&queue->q);
	queue->meta--;
	mtx_unlock(&queue->q);
	free(packet, M_SMBX);
	return error;
}

/* CLOSE may run after session replacement. Its old FileId no longer
 * belongs to this tree. Discard it without sending a remote operation. */
static int
private_rpc(struct xmount *mount, struct xhandle *handle, const char *path,
    unsigned access, unsigned disposition)
{
	sx_slock(&mount->gate);
	int error = 0;
	if (path || handle->generation == mount->generation)
		error =
		    private_packet(mount, handle, path, access, disposition);
	sx_sunlock(&mount->gate);
	return error;
}
