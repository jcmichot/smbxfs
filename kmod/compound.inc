/* SPDX-License-Identifier: BSD-2-Clause
 * Related CREATE [+ SET_INFO] + CLOSE, MS-SMB2 3.2.4.1.4.
 * A local shortage may select the old path only BEFORE reservation.
 * Once submitted, a mutation is never replayed, even after a timeout.
 */

/*
 * Build the SET_INFO body for FileEndOfFileInformation (20),
 * FileDispositionInformation (13) or FileRenameInformation (10). The file ID
 * may identify an earlier CREATE in this record. Return the body length or a
 * negative conversion error.
 */
static int
xs_set_body(uint8_t *body, const struct xhandle *handle, int kind,
    const char *to, uint64_t size)
{
	memset(body, 0, 52);
	le16enc(body, 33);
	body[2] = 1;
	body[3] = kind;
	le16enc(body + 8, 96);
	memcpy(body + 16, handle->id, 16);
	int payload_size = 1;
	if (kind == 20) {
		le64enc(body + 32, size);
		payload_size = 8;
	} else if (kind == 13)
		body[32] = 1;
	else {
		payload_size = x_utf16(body + 52, (const unsigned char *)to);
		if (payload_size < 0)
			return payload_size;
		body[32] = 1;
		le32enc(body + 48, payload_size);
		payload_size += 20;
	}
	le32enc(body + 4, payload_size);
	return 32 + payload_size;
}

static unsigned cleanup_closes;
XS_STAT(cleanup_closes, "Cleanup CLOSE after a failed related CLOSE");
static unsigned compounds, compound_sets, compound_fallbacks;
XS_STAT(compounds, "Related requests sent");
XS_STAT(compound_sets, "Three-command related requests sent");
XS_STAT(compound_fallbacks,
    "Chains split before submission for lack of slots or credits");

/*
 * Serialize the entire record with the send sx. Under the queue mutex, reserve
 * enough credits and publish one ticket per member together. A zero return
 * with submitted still false allows the caller to use individual requests.
 * Once submitted is set the caller must drain every ticket, even on failure.
 */
static int
chain_send(struct xmount *mount, struct xs_call *calls, unsigned count,
    uint8_t *commands, unsigned *lengths, bool *submitted)
{
	struct xs_mux *queue = mount->mux;
	unsigned transform_size = mount->session.seal ? 52 : 0;
	uint8_t *frame = commands - transform_size - 4;
	uint64_t first_mid;
	unsigned sent_bytes = 0;
	int error = 0;

	sx_xlock(&queue->txlock);
	mtx_lock(&queue->q);
	if (queue->error || mount->nonce == UINT64_MAX) {
		error = queue->error ? queue->error : EOVERFLOW;
		goto out;
	}
	if (queue->active + count > atomic_load_acq_int(&depth) ||
	    mount->session.credits < count) {
		atomic_add_int(&compound_fallbacks, 1);
		goto out;
	}
	error = xs_range(&mount->session, count, &first_mid);
	if (error)
		goto out;
	*submitted = true;
	unsigned goal = mount->session.multi ? 128 : XS_GOAL;
	unsigned requested_credits =
	    mount->session.credits < goal ? goal - mount->session.credits : 1;
	unsigned slot = 0;
	for (unsigned i = 0; i < count; i++) {
		struct xs_call *call = &calls[i];
		call->t.mid = first_mid + i;
		call->related = true;
		call->group = first_mid;
		while (slot < XS_SLOTS && queue->slot[slot])
			slot++;
		KASSERT(slot < XS_SLOTS, ("smbx compound full"));
		queue->slot[slot++] = call;
		record_peak(&peak, ++queue->active);
	}
	if (queue->active == count)
		cv_signal(&queue->event);
	mtx_unlock(&queue->q);

	/*
	 * Sign each cleartext command including its alignment bytes. For a
	 * sealed record, encrypt all commands together under one transform and
	 * nonce.
	 */
	for (unsigned i = 0; i < count; i++) {
		uint8_t *header = commands + sent_bytes;
		memset(header, 0, 64);
		memcpy(header, "\xfeSMB", 4);
		le16enc(header + 4, 64);
		le16enc(header + 6, mount->session.multi ? 1 : 0);
		le16enc(header + 12, calls[i].cmd);
		le16enc(header + 14, i ? 1 : requested_credits);
		le32enc(header + 16, (i ? 4 : 0) | (transform_size ? 0 : 8));
		le32enc(header + 20, i + 1 < count ? lengths[i] : 0);
		le64enc(header + 24, first_mid + i);
		le32enc(header + 32, 0xfeff);
		le32enc(header + 36, mount->tree);
		le64enc(header + 40, mount->session.sid);
		/* Build in order. The digest scratch after this member lies in
		 * the following header, which has not been built yet. */
		if (!transform_size &&
		    (error = protect(mount, header, lengths[i], true)))
			break;
		sent_bytes += lengths[i];
	}
	if (!error && transform_size)
		error = protect(mount, commands, sent_bytes, true);
	if (!error) {
		be32enc(frame, transform_size + sent_bytes);
		error = transfer(
		    mount, frame, transform_size + sent_bytes + 4, UIO_WRITE);
		if (!error) {
			atomic_add_int(&compounds, 1);
			if (count == 3)
				atomic_add_int(&compound_sets, 1);
		}
	}
	mtx_lock(&queue->q);
	if (error)
		mux_fail(queue, error);
out:
	XD(mount, XD_RESULT(XD_CHAIN, error), "compound parts=%u errno=%d",
	    count, error);
	mtx_unlock(&queue->q);
	sx_xunlock(&queue->txlock);
	return error;
}

/* Return the CREATE attributes even though no handle survives the chain.
 * Keep every slot and every reply alive until ALL completions retire. */
static int
chain_metadata(struct xmount *mount, const char *path, unsigned access,
    unsigned disposition, struct xhandle *handle, int kind, const char *to,
    uint64_t size, bool *submitted)
{
	unsigned count = kind ? 3 : 2, lengths[XS_PARTS];
	struct xs_call calls[XS_PARTS] = { 0 };
	struct xhandle inherited;
	/*
	 * Keep the reply area disjoint from the complete signed request.
	 * Allow 56 bytes of framing, 120 for CREATE, 88 for CLOSE and
	 * 32 for digest scratch. Round each command up to eight bytes.
	 * SET_INFO adds at most 116 fixed bytes plus a rename target.
	 * Each input byte expands to at most two UTF-16LE bytes.
	 */
	size_t room = 56 + roundup2(120 + 2 * strlen(path) + 1, 8) + 88 + 32;
	if (kind)
		room += roundup2(116 + (to ? 2 * strlen(to) : 0), 8);
	uint8_t *packet = malloc(room + count * 256, M_SMBX, M_WAITOK | M_ZERO);
	uint8_t *commands = packet + 56;
	int error = 0;

	*submitted = false;
	/*
	 * An all-ones FileId refers to the previous CREATE in a related chain.
	 * Zeroed packet storage also supplies deterministic alignment bytes.
	 */
	memset(inherited.id, 0xff, sizeof(inherited.id));
	int body_size = x_open(commands + 64, 0, path, access, disposition);
	if (body_size < 0) {
		error = -body_size;
		goto done;
	}
	if (disposition == 2 && access == 0x100081)
		le32enc(commands + 64 + 40, 1);
	calls[0].cmd = 5;
	lengths[0] = roundup2(64 + body_size, 8);
	unsigned offset = lengths[0];
	if (kind) {
		body_size = xs_set_body(
		    commands + offset + 64, &inherited, kind, to, size);
		if (body_size < 0) {
			error = -body_size;
			goto done;
		}
		calls[1].cmd = 17;
		lengths[1] = roundup2(64 + body_size, 8);
		offset += lengths[1];
	}
	calls[count - 1].cmd = 6;
	lengths[count - 1] =
	    64 + x_close(commands + offset + 64, 0, &inherited);
	for (unsigned i = 0; i < count; i++) {
		calls[i].reply = packet + room + i * 256;
		calls[i].capacity = 256;
	}
	error = chain_send(mount, calls, count, commands, lengths, submitted);
	if (!*submitted)
		goto done;
	/*
	 * A peer may split replies across records. Retire them in request order
	 * and keep the earliest error while the remaining tickets finish.
	 */
	bool opened = false;
	for (unsigned i = 0; i < count; i++) {
		int status = mux_wait(mount->mux, &calls[i]);
		if (!error)
			error = status;
		if (!error && !i) {
			error =
			    x_opened(calls[i].reply, calls[i].len, 0, handle);
			opened = (error == 0);
		}
		if (!error && i) {
			unsigned minimum = calls[i].cmd == 6 ? 60 : 2;
			if (calls[i].len < minimum ||
			    le16dec(calls[i].reply) != minimum)
				error = EPROTO;
		}
	}
	/* A rejected SET_INFO may also cancel its related CLOSE. A separate
	 * CLOSE can release that FileId on the same connection. Never issue
	 * a second SET_INFO and preserve the original error. */
	if (opened && calls[count - 1].error && calls[count - 1].t.done) {
		atomic_add_int(&cleanup_closes, 1);
		(void)private_packet(mount, handle, NULL, 0, 0);
	}
done:
	free(packet, M_SMBX);
	return error;
}
