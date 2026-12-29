/* SPDX-License-Identifier: BSD-2-Clause
 * The connected endpoint, original network credential and FIB stay bound
 * to this mount. No process descriptor or user address survives nmount. */
static int
set_option(struct socket *so, int level, int name, void *value, size_t length)
{
	struct sockopt opt = { .sopt_dir = SOPT_SET, .sopt_level = level,
	    .sopt_name = name, .sopt_val = value, .sopt_valsize = length };
	return sosetopt(so, &opt);
}

static int
open_peer(struct xmount *m, struct recover_state *r)
{
	struct sockaddr_storage peer;
	memcpy(&peer, r->config.peer, sizeof(peer));
	int e = socreate(peer.ss_family, &m->so, SOCK_STREAM, IPPROTO_TCP,
	    r->cred, curthread);
	if (e)
		return e;
	struct socket *so = m->so;
	int enabled = 1, capacity = 1536 * 1024;
	struct timeval tv = { atomic_load_acq_int(&socket_timeout.value), 0 };
	if (send_room(so) < (unsigned)capacity)
		(void)set_option(so, SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity));
	if ((e = set_option(so, SOL_SOCKET, SO_SETFIB, &r->fib, sizeof(r->fib))) ||
	    (e = set_option(so, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv))) ||
	    (e = set_option(so, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv))) ||
	    (e = set_option(so, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled))))
		return e;
	e = soconnect(so, (struct sockaddr *)&peer, curthread);
	if (e)
		return e;
	SOCK_LOCK(so);
	while ((so->so_state & SS_ISCONNECTING) && !so->so_error) {
		e = msleep(&so->so_timeo, &so->so_lock, PSOCK, "smbxconn",
		    tv.tv_sec * hz);
		if (e)
			break;
	}
	if (!e)
		e = so->so_error;
	SOCK_UNLOCK(so);
	return e == EWOULDBLOCK ? ETIMEDOUT : e;
}

/* A legacy probe is allowed only on the initial mount. Never downgrade
 * a recovered tree or retry a rejected SESSION_SETUP. */
static int
connect_session(struct xmount *m, struct recover_state *r, unsigned offer,
    bool initial, bool *retry, bool session_only)
{
	bool legacy = false;
	*retry = false;
	for (;;) {
		int e = open_peer(m, r);
		if (e) {
			*retry = true;
			xs_begin(&m->diag, "CONNECT");
			connection_failure(m, e);
			return e;
		}
		memset(&m->session, 0, sizeof(m->session));
		memcpy(m->session.instance, r->instance, 16);
		e = xs_login(m->so, &m->session, &r->config, offer, legacy,
		    &m->diag);
		if (!e)
			break;
		if (initial && !legacy && (offer & 1) && (offer & ~1u) &&
		    (e == XS_NO_REPLY || e == XS_NO_MODERN)) {
			soclose(m->so);
			m->so = NULL;
			if (e == XS_NO_MODERN)
				offer = 1;
			else
				legacy = true;
			continue;
		}
		*retry = e == XS_NO_REPLY || e == XS_SEND_FAILED;
		/* Preserve the mount errno and the recovery retry rules. */
		e = *retry ? ECONNRESET : EAUTH;
		connection_failure(m, e);
		return e;
	}
	m->dialect = m->session.dialect;
	if (session_only) {
		xs_begin(&m->diag, "SESSION_SETUP.complete");
		return 0;
	}
	/* Reapply the original ceilings on each new session. Never carry
	 * a previous server's negotiated sizes across a reconnect. */
	if (m->dialect) {
		struct xs_session *s = &m->session;
		if (r->limits.read)
			s->max_read = MIN(s->max_read, r->limits.read);
		if (r->limits.write)
			s->max_write = MIN(s->max_write, r->limits.write);
		if (r->limits.transact)
			s->max_transact = MIN(s->max_transact, r->limits.transact);
		s->limit = MIN(s->max_read, s->max_write);
	}
	m->local = r->config.local;
	m->mode = r->config.mode;
	if (m->mode & XS_RECOVER)
		m->mode &= ~XS_KEEP;
	m->ahead_capable = m->session.leases;
	m->session.leases &= r->config.leases;
	m->leasing = m->dialect >= 2 && m->session.leases && !(m->mode & XS_KEEP);
	m->chunk = MIN(m->session.limit - (m->dialect ? 0 : 128),
	    m->dialect ? X_CHUNK : 16384u);
	xs_begin(&m->diag, "TREE_CONNECT");
	int error = tree_connect(m);
	if (error)
		connection_failure(m, error);
	return error;
}

/* Mount and recovery always need a connected tree. */
static int
establish(struct xmount *m, struct recover_state *r, unsigned offer,
    bool initial, bool *retry)
{
	return connect_session(m, r, offer, initial, retry, false);
}
