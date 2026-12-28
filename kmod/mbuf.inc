/* SPDX-License-Identifier: BSD-2-Clause
 * Network data paths. A private leading mbuf contains fixed headers and
 * digest scratch. The remaining mbufs belong to exactly one SMB record.
 */
CTASSERT(MLEN >= 168);
static unsigned mbuf_reads, mbuf_writes, mbuf_rx_kib, mbuf_tx_kib;
XS_STAT(mbuf_reads, "Signed READ replies verified on receive mbufs");
XS_STAT(mbuf_writes, "WRITE requests sent from private mbuf chains");
XS_STAT(mbuf_rx_kib, "Whole KiB delivered directly from receive mbufs");
XS_STAT(mbuf_tx_kib, "Whole KiB sent without linear staging");

/*
 * Compute SMB2 HMAC over the specified range of the chain. OpenCrypto places
 * the full digest in private headroom. The wire signature uses only the first
 * 16 bytes. The session was checked for synchronous completion at mount time.
 */
static int
chain_digest(struct xmount *m, struct mbuf *head, unsigned start, unsigned n)
{
	struct cryptop *op = crypto_getreq(m->tx, M_WAITOK);
	op->crp_flags = CRYPTO_F_CBIMM;
	op->crp_callback = completed;
	crypto_use_mbuf(op, head);
	op->crp_payload_start = start;
	op->crp_payload_length = n;
	op->crp_digest_start = 0; /* private prefix before the SMB header */
	op->crp_op = CRYPTO_OP_COMPUTE_DIGEST;
	int e = crypto_dispatch(op);
	if (!e)
		e = op->crp_etype;
	crypto_freereq(op);
	return e;
}

/* The receive thread owns q->inbox. Detach exactly one payload, sharing
 * a cluster only if its end also contains the beginning of another frame.
 * Never modify signed payload bytes, which may have other references. */
static int
signed_read(struct xmount *m, uint8_t *p, unsigned total, struct mbuf **out)
{
	struct xs_mux *q = m->mux;
	struct mbuf *head = m_get(M_WAITOK, MT_DATA);
	struct mbuf **tail = &head->m_next;
	unsigned left = total - 80;
	int e = 0;

	uint8_t *h = mtod(head, uint8_t *);
	/*
	 * Keep the received signature in p for comparison. Zero its copy in the
	 * 64-byte header before hashing the header, 16-byte READ body and
	 * remaining payload together.
	 */
	head->m_len = 32 + 80;
	memcpy(h + 32, p, 80);
	memset(h + 32 + 48, 0, 16);
	while (left) {
		if (!q->inbox && (e = mux_fill(m)))
			goto fail;
		struct mbuf *b = q->inbox;
		/*
		 * Split only the final mbuf. m_copym takes its own reference to
		 * any shared external storage, so the reader may advance the
		 * original immediately.
		 */
		if ((unsigned)b->m_len > left) {
			*tail = m_copym(b, 0, left, M_WAITOK);
			if (!*tail) {
				e = ENOBUFS;
				goto fail;
			}
			b->m_data += left;
			b->m_len -= left;
			break;
		}
		left -= b->m_len;
		q->inbox = b->m_next;
		b->m_next = NULL;
		*tail = b;
		tail = &b->m_next;
	}
	e = chain_digest(m, head, 32, total);
	if (!e && timingsafe_bcmp(h, p + 48, 16))
		e = EAUTH;
	if (!e) {
		*out = head;
		atomic_add_int(&mbuf_reads, 1);
		return 0;
	}
fail:
	m_freem(head);
	return e;
}

/* sosend(top) treats a chain as atomic even on a TCP stream. Check the
 * actual send buffer and use the ordinary streaming path if too small. */
static unsigned
send_room(struct socket *so)
{
	int size = 0;
	struct sockopt opt = { .sopt_dir = SOPT_GET,
		.sopt_level = SOL_SOCKET,
		.sopt_name = SO_SNDBUF,
		.sopt_val = &size,
		.sopt_valsize = sizeof(size) };
	if (sogetopt(so, &opt) || size <= 0)
		return 0;
	return (unsigned)size;
}

/* The client never pins caller pages for TCP retransmission. Write data
 * was copied once from the uio into private mbufs before the send lock.
 * HMAC uses a prefix stripped before TCP, AEAD writes its tag in place. */
static int
send_payload(struct xmount *m, struct xs_call *c, uint8_t *p)
{
	struct mbuf *head = m_get(M_WAITOK, MT_DATA);
	uint8_t *h = mtod(head, uint8_t *);
	unsigned n = c->t.size + 112;
	bool seal = m->session.seal;
	/*
	 * The sealed prefix holds a four-byte length and 52-byte transform. The
	 * signed prefix reserves 32 digest bytes before the length, removed
	 * before transmission.
	 */
	unsigned start = seal ? 56 : 36;
	int e;

	head->m_len = start + 112;
	head->m_next = c->payload;
	c->payload = NULL;
	memcpy(h + start, p, 112);
	if (!seal) {
		e = chain_digest(m, head, start, n);
		if (!e)
			memcpy(h + start + 48, h, 16);
		head->m_data += 32;
		head->m_len -= 32;
		be32enc(h + 32, n);
	} else {
		be32enc(h, n + 52);
		e = protect_record(m, h + 56, n, true, head);
	}
	if (e) {
		m_freem(head);
		return e;
	}
	/*
	 * Pass the chain to the socket in one call. Do not retry on a stream
	 * error because an unknown prefix may already have reached the peer.
	 */
	e = sosend(m->so, NULL, NULL, head, NULL, MSG_NOSIGNAL,
	    curthread);
	if (!e) {
		atomic_add_int(&mbuf_writes, 1);
		atomic_add_int(&mbuf_tx_kib, c->t.size / 1024);
	}
	return e;
}
