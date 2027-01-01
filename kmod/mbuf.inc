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
mbuf_hmac(struct xmount *mount, struct mbuf *head, unsigned header_offset,
    unsigned message_size)
{
	struct cryptop *request = crypto_getreq(mount->tx, M_WAITOK);
	request->crp_flags = CRYPTO_F_CBIMM;
	request->crp_callback = crypto_sync_complete;
	crypto_use_mbuf(request, head);
	request->crp_payload_start = header_offset;
	request->crp_payload_length = message_size;
	request->crp_digest_start = 0; /* Private digest prefix. */
	request->crp_op = CRYPTO_OP_COMPUTE_DIGEST;
	int error = crypto_dispatch(request);
	if (!error)
		error = request->crp_etype;
	crypto_freereq(request);
	return error;
}

/* The receive thread owns queue->inbox. Detach exactly one payload, sharing
 * a cluster only if its end also contains the beginning of another frame.
 * Never modify signed payload bytes, which may have other references. */
static int
receive_signed_read(
    struct xmount *mount, uint8_t *header, unsigned total, struct mbuf **out)
{
	struct xs_mux *queue = mount->mux;
	struct mbuf *head = m_get(M_WAITOK, MT_DATA);
	struct mbuf **tail = &head->m_next;
	unsigned remaining = total - 80;
	int error = 0;

	uint8_t *prefix = mtod(head, uint8_t *);
	/*
	 * Keep the original signature for comparison. Zero its copy in the
	 * 64-byte header before hashing the header, 16-byte READ body and
	 * remaining payload together.
	 */
	head->m_len = 32 + 80;
	memcpy(prefix + 32, header, 80);
	memset(prefix + 32 + 48, 0, 16);
	while (remaining) {
		if (!queue->inbox && (error = mux_fill(mount)))
			goto fail;
		struct mbuf *segment = queue->inbox;
		/*
		 * Split only the final mbuf. m_copym takes its own reference to
		 * any shared external storage, so the reader may advance the
		 * original immediately.
		 */
		if ((unsigned)segment->m_len > remaining) {
			*tail = m_copym(segment, 0, remaining, M_WAITOK);
			if (!*tail) {
				error = ENOBUFS;
				goto fail;
			}
			segment->m_data += remaining;
			segment->m_len -= remaining;
			break;
		}
		remaining -= segment->m_len;
		queue->inbox = segment->m_next;
		segment->m_next = NULL;
		*tail = segment;
		tail = &segment->m_next;
	}
	error = mbuf_hmac(mount, head, 32, total);
	if (!error && timingsafe_bcmp(prefix, header + 48, 16))
		error = EAUTH;
	if (!error) {
		*out = head;
		atomic_add_int(&mbuf_reads, 1);
		return 0;
	}
fail:
	m_freem(head);
	return error;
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
send_write_chain(struct xmount *mount, struct xs_call *call, uint8_t *header)
{
	struct mbuf *head = m_get(M_WAITOK, MT_DATA);
	uint8_t *prefix = mtod(head, uint8_t *);
	unsigned message_size = call->t.size + 112;
	bool seal = mount->session.seal;
	/*
	 * The sealed prefix holds a four-byte length and 52-byte transform. The
	 * signed prefix reserves 32 digest bytes before the length, removed
	 * before transmission.
	 */
	unsigned header_offset = seal ? 56 : 36;
	int error;

	head->m_len = header_offset + 112;
	head->m_next = call->payload;
	call->payload = NULL;
	memcpy(prefix + header_offset, header, 112);
	if (!seal) {
		error = mbuf_hmac(mount, head, header_offset, message_size);
		if (!error)
			memcpy(prefix + header_offset + 48, prefix, 16);
		head->m_data += 32;
		head->m_len -= 32;
		be32enc(prefix + 32, message_size);
	} else {
		be32enc(prefix, message_size + 52);
		error = protect_record(
		    mount, prefix + 56, message_size, true, head);
	}
	if (error) {
		m_freem(head);
		return error;
	}
	/*
	 * Pass the chain to the socket in one call. Do not retry on a stream
	 * error because an unknown prefix may already have reached the peer.
	 */
	error =
	    sosend(mount->so, NULL, NULL, head, NULL, MSG_NOSIGNAL, curthread);
	if (!error) {
		atomic_add_int(&mbuf_writes, 1);
		atomic_add_int(&mbuf_tx_kib, call->t.size / 1024);
	}
	return error;
}
