/* SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#define XS_DISCOVERY "vfs.smbxfs.discovery116"
#define XS_PAGE 262144

struct xs_query {
	struct xs_bootstrap config;
	uint32_t enumerate, resume;
};

struct xs_result {
	uint32_t dialect, seal, limit, multi, leases, persistent;
	uint32_t rap;
	uint32_t max_read, max_write, max_transact;
	uint32_t error, status, present, unverified;
	char stage[64];
	uint8_t data[XS_PAGE];
};
