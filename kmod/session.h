/* SPDX-License-Identifier: BSD-2-Clause */
#pragma once

/*
 * Private native ABI between the helper and the kernel. Both binaries must
 * agree on field layout. The helper supplies a pointer through nmount and
 * keeps the structure valid for copyin. The mount owns its copy and clears the
 * keys on teardown.
 */
/* Local ownership is a projection of one remote identity. */
struct xs_local {
	uint32_t uid, gid;
	uint16_t file_mode, dir_mode;
	uint8_t latin1, prefer_persistent;
};

/* Optional per-mount ceilings in bytes. Zero inherits negotiation. */
struct xs_limits {
	uint32_t read, write, transact;
};

struct xs_session {
	struct xs_local local;
	uint32_t persistent_cap;
	/*
	 * Authentication has already consumed message IDs and credits.
	 * TREE_CONNECT must start with the remaining balance and the next free
	 * ID.
	 */
	uint64_t sid, mid;
	uint32_t credits, limit;
	uint32_t max_read, max_write, max_transact;
	/*
	 * Signing key and directional encryption keys from the client's
	 * perspective.
	 */
	uint8_t sign[16], tx[16], rx[16];
	uint8_t leases, dialect, seal, mode;
	/* LARGE_MTU permits charging multiple credits for one request. */
	uint32_t multi;
	uint32_t gcm;
	/* A reconnect must match both the kernel client instance and the share name.
	 */
	uint8_t instance[16];
	char unc[512];
};

/*
 * These flags select local mount behavior independently of dialect. The
 * multiplexed receiver can coexist with session recovery and durable opens.
 */
#define XS_MAP 1
#define XS_DELAY 2
#define XS_RECOVER 4
#define XS_DURABLE 8
#define XS_KEEP 16

/* Only the one-shot loader and kernel consume this native layout.
 * The NTLMv2 response key is a reusable credential. Never log it. */
#define XS_CONNECTIONS 4
#define XS_SIGN 1
#define XS_SEAL 2
struct xs_bootstrap {
	uint8_t connections, protection;
	/* Zero inherits the corresponding sysctl at window creation. */
	uint16_t read_kib, read_depth;
	struct xs_local local;
	uint32_t offer;
	uint8_t mode, leases;
	uint8_t peer[128];
	char identity[256], unc[512];
	uint8_t response_key[16];
};
#ifdef _KERNEL
struct socket;
struct xs_diagnostic;
void xs_cmac(const uint8_t *, const uint8_t *, size_t, uint8_t *);
int xs_login(struct socket *, struct xs_session *, const struct xs_bootstrap *,
    unsigned, bool, struct xs_diagnostic *);
#define XS_NO_MODERN 1
#define XS_NO_REPLY 2
#define XS_SEND_FAILED 3
#endif
