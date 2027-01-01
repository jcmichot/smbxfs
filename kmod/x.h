/* SPDX-License-Identifier: BSD-2-Clause */
#pragma once
/*
 * The codec is shared with the mount helper and user-space tests. Use
 * byte-order helpers for every wire field. Offsets can be unaligned and the
 * local CPU may be big-endian.
 */
#ifdef _KERNEL
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/endian.h>
#else
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>

/* Portable little-endian accessors for the protocol tests. */
static inline void
le16enc(void *p, uint16_t x)
{
	uint8_t *b = p;
	b[0] = x;
	b[1] = x >> 8;
}

static inline uint16_t
le16dec(const void *p)
{
	const uint8_t *b = p;
	return b[0] | b[1] << 8;
}

static inline void
le32enc(uint8_t *p, uint32_t x)
{
	le16enc(p, x);
	le16enc(p + 2, x >> 16);
}

static inline void
le64enc(uint8_t *p, uint64_t x)
{
	le32enc(p, x);
	le32enc(p + 4, x >> 32);
}

static inline uint32_t
le32dec(const uint8_t *p)
{
	return le16dec(p) | (uint32_t)le16dec(p + 2) << 16;
}

static inline uint64_t
le64dec(const uint8_t *p)
{
	return le32dec(p) | (uint64_t)le32dec(p + 4) << 32;
}
#endif

/*
 * One SMB2 credit covers up to X_CHUNK bytes. XS_MAX_IO caps a single
 * streaming request. X_LARGE bounds the smaller bursts' individual requests,
 * and X_MAX leaves room for protocol fields in the shared mount buffer.
 */
#define X_CHUNK 65536
#define XS_MAX_IO (16 * X_CHUNK)
#define X_LARGE (2 * X_CHUNK)
#define X_MAX (X_LARGE + 4096)
#define X_LIST 0xfe
#define X_HELLO 0xfd
#define X_ALL 63
#define X_NAMES 64

/*
 * A handle identifies an open on the current session. Preserve FileId bytes
 * verbatim. SMB1 uses only the first two bytes. Size and attributes describe
 * the CREATE response and may change while the file remains open.
 */
struct xhandle {
	/* Local session identity, never serialized onto the wire. */
	uint64_t generation;
	uint8_t id[16];
	uint64_t size, modified;
	uint32_t attrs;
};

/*
 * Wire builders and x_done return a byte count or a negative errno. x_opened
 * and policy changes use positive errno values. x_granted returns a predicate,
 * so an unrecognized lease is a cache miss.
 */
/* Dialect policy. active contains one mount count per dialect. */
int x_parse(const char *input, unsigned *mask);
void x_format(unsigned mask, char *output);
int x_change(unsigned *current, unsigned requested, const unsigned *active);

/* All body pointers exclude the transport and SMB headers. */
int x_open(uint8_t *body, int legacy, const char *path, unsigned access,
    unsigned disposition);
int x_opened(const uint8_t *body, size_t body_size, int legacy,
    struct xhandle *handle);
int x_io(uint8_t *body, int legacy, const struct xhandle *handle, int writing,
    uint64_t offset, unsigned count);
int x_done(const uint8_t *body, size_t body_size, int legacy, int writing,
    unsigned requested, unsigned *start);
int x_close(uint8_t *body, int legacy, const struct xhandle *handle);

/*
 * Internal request for a cache validation barrier. rpc() sends an SMB2 ECHO in
 * its place.
 */
#define X_VALIDATE 0xfc
int x_lease(uint8_t *body, int body_size, const uint8_t *key);
int x_granted(const uint8_t *body, size_t body_size, const uint8_t *key);
int x_utf16(uint8_t *dst, const unsigned char *input);
