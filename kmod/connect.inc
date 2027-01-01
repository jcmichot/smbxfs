/* SPDX-License-Identifier: BSD-2-Clause
 * The connected endpoint, original network credential and FIB stay bound
 * to this mount. No process descriptor or user address survives nmount. */
static int
set_option(struct socket *so, int level, int name, void *value, size_t length)
{
	struct sockopt opt = { .sopt_dir = SOPT_SET,
		.sopt_level = level,
		.sopt_name = name,
		.sopt_val = value,
		.sopt_valsize = length };
	return sosetopt(so, &opt);
}

static int
open_peer(struct xmount *mount, struct recover_state *recovery)
{
	struct sockaddr_storage peer;
	memcpy(&peer, recovery->config.peer, sizeof(peer));
	int error = socreate(peer.ss_family, &mount->so, SOCK_STREAM,
	    IPPROTO_TCP, recovery->cred, curthread);
	if (error)
		return error;
	struct socket *so = mount->so;
	int enabled = 1, capacity = 1536 * 1024;
	struct timeval timeout = { atomic_load_acq_int(&socket_timeout.value),
		0 };
	if (send_room(so) < (unsigned)capacity)
		(void)set_option(
		    so, SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity));
	if ((error = set_option(so, SOL_SOCKET, SO_SETFIB, &recovery->fib,
		 sizeof(recovery->fib))) ||
	    (error = set_option(
		 so, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) ||
	    (error = set_option(
		 so, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) ||
	    (error = set_option(
		 so, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled))))
		return error;
	error = soconnect(so, (struct sockaddr *)&peer, curthread);
	if (error)
		return error;
	SOCK_LOCK(so);
	while ((so->so_state & SS_ISCONNECTING) && !so->so_error) {
		error = msleep(&so->so_timeo, &so->so_lock, PSOCK, "smbxconn",
		    timeout.tv_sec * hz);
		if (error)
			break;
	}
	if (!error)
		error = so->so_error;
	SOCK_UNLOCK(so);
	return error == EWOULDBLOCK ? ETIMEDOUT : error;
}

/* A legacy probe is allowed only on the initial mount. Never downgrade
 * a recovered tree or retry a rejected SESSION_SETUP. */
static int
connect_session(struct xmount *mount, struct recover_state *recovery,
    unsigned offer, bool initial, bool *retry, bool session_only)
{
	bool legacy = false;
	*retry = false;
	for (;;) {
		int error = open_peer(mount, recovery);
		if (error) {
			*retry = true;
			xs_begin(&mount->diag, "CONNECT");
			connection_failure(mount, error);
			return error;
		}
		memset(&mount->session, 0, sizeof(mount->session));
		memcpy(mount->session.instance, recovery->instance, 16);
		error = xs_login(mount->so, &mount->session, &recovery->config,
		    offer, legacy, &mount->diag);
		if (!error)
			break;
		if (initial && !legacy && (offer & 1) && (offer & ~1u) &&
		    (error == XS_NO_REPLY || error == XS_NO_MODERN)) {
			soclose(mount->so);
			mount->so = NULL;
			if (error == XS_NO_MODERN)
				offer = 1;
			else
				legacy = true;
			continue;
		}
		*retry = error == XS_NO_REPLY || error == XS_SEND_FAILED;
		/* Preserve the mount errno and the recovery retry rules. */
		error = *retry ? ECONNRESET : EAUTH;
		connection_failure(mount, error);
		return error;
	}
	mount->dialect = mount->session.dialect;
	if (session_only) {
		xs_begin(&mount->diag, "SESSION_SETUP.complete");
		return 0;
	}
	/* Reapply the original ceilings on each new session. Never carry
	 * a previous server's negotiated sizes across a reconnect. */
	if (mount->dialect) {
		struct xs_session *session = &mount->session;
		if (recovery->limits.read)
			session->max_read =
			    MIN(session->max_read, recovery->limits.read);
		if (recovery->limits.write)
			session->max_write =
			    MIN(session->max_write, recovery->limits.write);
		if (recovery->limits.transact)
			session->max_transact = MIN(
			    session->max_transact, recovery->limits.transact);
		session->limit = MIN(session->max_read, session->max_write);
	}
	mount->local = recovery->config.local;
	mount->mode = recovery->config.mode;
	if (mount->mode & XS_RECOVER)
		mount->mode &= ~XS_KEEP;
	mount->ahead_capable = mount->session.leases;
	mount->session.leases &= recovery->config.leases;
	mount->leasing = mount->dialect >= 2 && mount->session.leases &&
	    !(mount->mode & XS_KEEP);
	mount->chunk = MIN(mount->session.limit - (mount->dialect ? 0 : 128),
	    mount->dialect ? X_CHUNK : 16384u);
	xs_begin(&mount->diag, "TREE_CONNECT");
	int error = tree_connect(mount);
	if (error)
		connection_failure(mount, error);
	return error;
}

/* Mount and recovery always need a connected tree. */
static int
establish(struct xmount *mount, struct recover_state *recovery, unsigned offer,
    bool initial, bool *retry)
{
	return connect_session(mount, recovery, offer, initial, retry, false);
}
