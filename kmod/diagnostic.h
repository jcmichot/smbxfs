/* SPDX-License-Identifier: BSD-2-Clause */
#pragma once

/* Private to one connection attempt. Only constant stage names and a
 * numeric wire status may reach the log. Never retain a packet pointer. */
struct xs_diagnostic {
	const char *stage;
	uint32_t status;
	unsigned present, unverified;
};

static inline void
xs_begin(struct xs_diagnostic *d, const char *stage)
{
	*d = (struct xs_diagnostic){ .stage = stage };
}

/* Caller checked the header length, command and message ID. SMB1 may
 * return an old DOS error instead of a 32-bit NTSTATUS. */
static inline void
xs_record_status(struct xs_diagnostic *d, const uint8_t *p, int modern)
{
	d->present = modern || (le16dec(p + 10) & 0x4000);
	d->status = d->present ? le32dec(p + (modern ? 8 : 5)) : 0;
}

/* A rejected plaintext reply may still explain a signing failure. Check
 * correlation before reporting it. Never feed this value back into RPC. */
static inline void
xs_rejected_tree(struct xs_diagnostic *d, const uint8_t *p, unsigned n,
    int modern, uint64_t mid, uint64_t sid)
{
	d->stage = "TREE_CONNECT.signature";
	d->unverified = 1;
	if (modern) {
		if (n < 64 || memcmp(p, "\xfeSMB", 4) || le16dec(p + 4) != 64 ||
		    !(p[16] & 1) || le16dec(p + 12) != 3 ||
		    le64dec(p + 24) != mid || le64dec(p + 40) != sid)
			return;
	} else if (n < 32 || memcmp(p, "\xffSMB", 4) || !(p[9] & 0x80) ||
	    p[4] != 0x75 || le16dec(p + 30) != (uint16_t)mid ||
	    le16dec(p + 28) != (uint16_t)sid)
		return;
	xs_record_status(d, p, modern);
}

static inline void
xs_status_text(const struct xs_diagnostic *d, char out[11])
{
	if (d->present)
		snprintf(out, 11, "0x%08x", (unsigned)d->status);
	else
		memcpy(out, "none", 5);
}
