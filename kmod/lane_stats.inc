/* SPDX-License-Identifier: BSD-2-Clause
 * Scheduling uses only the individual session's estimate under q->q.
 * The exported totals combine the same lane index across all mounts.
 * Snapshot 64-bit counters under a short lock, including on 32-bit ARM.
 */
struct lane_stats {
	uint64_t bytes, reads, elapsed_us;
};
static struct lane_stats lane_totals[XS_CONNECTIONS];
static struct mtx lane_lock;
MTX_SYSINIT(smbx_lanes, &lane_lock, "smbx lane totals", MTX_DEF);

static int
lane_stat(SYSCTL_HANDLER_ARGS)
{
	mtx_lock(&lane_lock);
	struct lane_stats s = lane_totals[arg2 / 4];
	mtx_unlock(&lane_lock);
	uint64_t value;
	switch (arg2 % 4) {
	case 0:
		value = s.bytes;
		break;
	case 1:
		value = s.reads;
		break;
	case 2:
		value = s.elapsed_us;
		break;
	default:
		value = s.reads ? s.elapsed_us / s.reads : 0;
		break;
	}
	return sysctl_handle_64(oidp, &value, 0, req);
}

#define LANE_FIELD(i, suffix, field, description)                              \
	SYSCTL_PROC(_vfs_smbxfs, OID_AUTO, lane##i##suffix,                    \
	    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 4 * (i) + field, \
	    lane_stat, "QU", description)
#define LANE_STATS(i)                                                         \
	LANE_FIELD(i, _bytes, 0, "Authenticated READ payload bytes");           \
	LANE_FIELD(i, _reads, 1, "Successful multiplexed READ replies");         \
	LANE_FIELD(i, _total_us, 2, "Cumulative READ latency in microseconds");  \
	LANE_FIELD(i, _latency_us, 3, "Mean READ latency in microseconds")
LANE_STATS(0);
LANE_STATS(1);
LANE_STATS(2);
LANE_STATS(3);
#undef LANE_STATS
#undef LANE_FIELD

/* Called only after final status and transport authentication. Include
 * signing, transmission, server time and reply verification, but exclude
 * application scheduling and uiomove. */
static void
lane_complete(struct xmount *m, struct xs_call *c, uint8_t *body, unsigned len)
{
	unsigned start;
	int bytes = x_done(body, len, 0, 0, c->t.size, &start);
	if (bytes <= 0)
		return;
	uint64_t elapsed = (sbinuptime() - c->sent_at) / SBT_1US;
	struct xs_mux *q = m->mux;
	unsigned sample = MIN(elapsed, 60000000);
	q->latency_us = q->latency_us ?
	    (7 * q->latency_us + sample + 4) / 8 : MAX(1U, sample);
	struct lane_stats *s = &lane_totals[m->index];
	mtx_lock(&lane_lock);
	s->bytes += bytes;
	s->reads++;
	s->elapsed_us += elapsed;
	mtx_unlock(&lane_lock);
}
