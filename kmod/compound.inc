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
xs_set_body(uint8_t *b, const struct xhandle *f, int kind, const char *to,
    uint64_t size)
{
	memset(b, 0, 52);
	le16enc(b, 33);
	b[2] = 1;
	b[3] = kind;
	le16enc(b + 8, 96);
	memcpy(b + 16, f->id, 16);
	int n = 1;
	if (kind == 20) {
		le64enc(b + 32, size);
		n = 8;
	} else if (kind == 13)
		b[32] = 1;
	else {
		n = x_utf16(b + 52, (const unsigned char *)to);
		if (n < 0)
			return n;
		b[32] = 1;
		le32enc(b + 48, n);
		n += 20;
	}
	le32enc(b + 4, n);
	return 32 + n;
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
chain_send(struct xmount *m, struct xs_call *calls, unsigned count, uint8_t *p,
    unsigned *lengths, bool *submitted)
{
	struct xs_mux *q = m->mux;
	unsigned tr = m->session.seal ? 52 : 0;
	uint8_t *frame = p - tr - 4;
	uint64_t first;
	unsigned sum = 0;
	int e = 0;

	sx_xlock(&q->txlock);
	mtx_lock(&q->q);
	if (q->error || m->nonce == UINT64_MAX) {
		e = q->error ? q->error : EOVERFLOW;
		goto out;
	}
	if (q->active + count > atomic_load_acq_int(&depth) ||
	    m->session.credits < count) {
		atomic_add_int(&compound_fallbacks, 1);
		goto out;
	}
	e = xs_range(&m->session, count, &first);
	if (e)
		goto out;
	*submitted = true;
	unsigned goal = m->session.multi ? 128 : XS_GOAL;
	unsigned want =
	    m->session.credits < goal ? goal - m->session.credits : 1;
	unsigned slot = 0;
	for (unsigned i = 0; i < count; i++) {
		struct xs_call *c = &calls[i];
		c->t.mid = first + i;
		c->related = true;
		c->group = first;
		while (slot < XS_SLOTS && q->slot[slot])
			slot++;
		KASSERT(slot < XS_SLOTS, ("smbx compound full"));
		q->slot[slot++] = c;
		record_peak(&peak, ++q->active);
	}
	if (q->active == count)
		cv_signal(&q->event);
	mtx_unlock(&q->q);

	/*
	 * Sign each cleartext command including its alignment bytes. For a
	 * sealed record, encrypt all commands together under one transform and
	 * nonce.
	 */
	for (unsigned i = 0; i < count; i++) {
		uint8_t *h = p + sum;
		memset(h, 0, 64);
		memcpy(h, "\xfeSMB", 4);
		le16enc(h + 4, 64);
		le16enc(h + 6, m->session.multi ? 1 : 0);
		le16enc(h + 12, calls[i].cmd);
		le16enc(h + 14, i ? 1 : want);
		le32enc(h + 16, (i ? 4 : 0) | (tr ? 0 : 8));
		le32enc(h + 20, i + 1 < count ? lengths[i] : 0);
		le64enc(h + 24, first + i);
		le32enc(h + 32, 0xfeff);
		le32enc(h + 36, m->tree);
		le64enc(h + 40, m->session.sid);
		/* Build in order. The digest scratch after this member lies in
		 * the following header, which has not been built yet. */
		if (!tr && (e = protect(m, h, lengths[i], true)))
			break;
		sum += lengths[i];
	}
	if (!e && tr)
		e = protect(m, p, sum, true);
	if (!e) {
		be32enc(frame, tr + sum);
		e = transfer(m, frame, tr + sum + 4, UIO_WRITE);
		if (!e) {
			atomic_add_int(&compounds, 1);
			if (count == 3)
				atomic_add_int(&compound_sets, 1);
		}
	}
	mtx_lock(&q->q);
	if (e)
		mux_fail(q, e);
out:
	XD(m, XD_RESULT(XD_CHAIN, e), "compound parts=%u errno=%d", count, e);
	mtx_unlock(&q->q);
	sx_xunlock(&q->txlock);
	return e;
}

/* Return the CREATE attributes even though no handle survives the chain.
 * Keep every slot and every reply alive until ALL completions retire. */
static int
chain_metadata(struct xmount *m, const char *path, unsigned access,
    unsigned disp, struct xhandle *f, int kind, const char *to, uint64_t size,
    bool *submitted)
{
	unsigned count = kind ? 3 : 2, lengths[XS_PARTS];
	struct xs_call calls[XS_PARTS] = { 0 };
	struct xhandle inherited;
	unsigned room = 4 * MAXPATHLEN + 1024;
	uint8_t *packet = malloc(room + count * 256, M_SMBX, M_WAITOK | M_ZERO);
	uint8_t *p = packet + 56;
	int e = 0;

	*submitted = false;
	/*
	 * An all-ones FileId refers to the previous CREATE in a related chain.
	 * Zeroed packet storage also supplies deterministic alignment bytes.
	 */
	memset(inherited.id, 0xff, sizeof(inherited.id));
	int n = x_open(p + 64, 0, path, access, disp);
	if (n < 0) {
		e = -n;
		goto done;
	}
	if (disp == 2 && access == 0x100081)
		le32enc(p + 64 + 40, 1);
	calls[0].cmd = 5;
	lengths[0] = roundup2(64 + n, 8);
	unsigned offset = lengths[0];
	if (kind) {
		n = xs_set_body(p + offset + 64, &inherited, kind, to, size);
		if (n < 0) {
			e = -n;
			goto done;
		}
		calls[1].cmd = 17;
		lengths[1] = roundup2(64 + n, 8);
		offset += lengths[1];
	}
	calls[count - 1].cmd = 6;
	lengths[count - 1] = 64 + x_close(p + offset + 64, 0, &inherited);
	for (unsigned i = 0; i < count; i++) {
		calls[i].reply = packet + room + i * 256;
		calls[i].capacity = 256;
	}
	e = chain_send(m, calls, count, p, lengths, submitted);
	if (!*submitted)
		goto done;
	/*
	 * A peer may split replies across records. Retire them in request order
	 * and keep the earliest error while the remaining tickets finish.
	 */
	bool opened = false;
	for (unsigned i = 0; i < count; i++) {
		int status = mux_wait(m->mux, &calls[i]);
		if (!e)
			e = status;
		if (!e && !i) {
			e = x_opened(calls[i].reply, calls[i].len, 0, f);
			opened = (e == 0);
		}
		if (!e && i) {
			unsigned min = calls[i].cmd == 6 ? 60 : 2;
			if (calls[i].len < min ||
			    le16dec(calls[i].reply) != min)
				e = EPROTO;
		}
	}
	/* A rejected SET_INFO may also cancel its related CLOSE. A separate
	 * CLOSE can release that FileId on the same connection. Never issue
	 * a second SET_INFO and preserve the original error. */
	if (opened && calls[count - 1].error && calls[count - 1].t.done) {
		atomic_add_int(&cleanup_closes, 1);
		(void)private_packet(m, f, NULL, 0, 0);
	}
done:
	free(packet, M_SMBX);
	return e;
}
