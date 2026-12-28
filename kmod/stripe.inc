/* SPDX-License-Identifier: BSD-2-Clause
 * Independent SMB sessions cannot exchange FileIds. Compare the server's
 * FileInternalInformation index on the same share before mixing ranges.
 * The shared gate pins the session generation for this entire query.
 */
static int
file_index(struct xmount *m, struct xhandle *f, uint64_t *index)
{
	uint8_t packet[224] = { 0 }, reply[256];
	uint8_t *b = packet + 120;
	struct xs_call c = { .cmd = 16, .reply = reply, .capacity = sizeof(reply) };

	sx_slock(&m->gate);
	le16enc(b, 41);
	b[2] = 1; /* SMB2_0_INFO_FILE */
	b[3] = 6; /* FileInternalInformation */
	le32enc(b + 4, 8);
	memcpy(b + 24, f->id, 16);
	int e = f->generation != m->generation ? ESTALE : mux_send(m, &c, b, 41);
	if (!e)
		e = mux_wait(m->mux, &c);
	sx_sunlock(&m->gate);
	if (e)
		return e;
	if (c.len < 16 || le16dec(reply) != 9 || le16dec(reply + 2) != 72 ||
	    le32dec(reply + 4) != 8)
		return EPROTO;
	*index = le64dec(reply + 8);
	return *index && *index != UINT64_MAX ? 0 : EOPNOTSUPP;
}

static struct xmount *
stripe_lane(struct xmount *m, unsigned i)
{
	return i ? m->peer[i - 1] : m;
}

static void
stripe_close(struct xmount *m, struct live_file *lf)
{
	for (unsigned i = 0; i < m->connections; i++) {
		if (lf->extra & (1U << i))
			(void)private_rpc(stripe_lane(m, i), &lf->part[i], NULL, 0, 0);
	}
	lf->extra = 0;
}

/* A live reference protects the whole set through the last completion.
 * One reader initializes it. Concurrent readers can still use the original
 * open while the additional CREATEs are in flight. */
enum { STRIPE_NEW, STRIPE_BUSY, STRIPE_READY, STRIPE_SINGLE };
static unsigned stripe_fallback, stripe_batches;
XS_STAT(stripe_fallback, "Opens unable to verify all secondary handles");
XS_STAT(stripe_batches, "Read batches distributed across sessions");

static bool
stripe_ready(struct xmount *m, struct live_file *lf, const char *path)
{
	uint64_t original, other;

	if (!atomic_cmpset_acq_int(&lf->state, STRIPE_NEW, STRIPE_BUSY))
		return atomic_load_acq_int(&lf->state) == STRIPE_READY;
	if (file_index(lf->lane, &lf->file, &original))
		goto fail;
	for (unsigned i = 0; i < m->connections; i++) {
		struct xmount *lane = stripe_lane(m, i);
		if (lane == lf->lane) {
			lf->part[i] = lf->file;
			continue;
		}
		if (private_rpc(lane, &lf->part[i], path, 0x81, 1))
			goto fail;
		lf->extra |= 1U << i;
		if (file_index(lane, &lf->part[i], &other) || other != original)
			goto fail;
	}
	atomic_store_rel_int(&lf->state, STRIPE_READY);
	return true;
fail:
	stripe_close(m, lf);
	atomic_add_int(&stripe_fallback, 1);
	atomic_store_rel_int(&lf->state, STRIPE_SINGLE);
	return false;
}
