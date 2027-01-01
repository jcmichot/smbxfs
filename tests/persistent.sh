#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Run from the source root. Compile the actual open_lock_handle implementation
# against a deterministic CREATE responder, without kernel dependencies.
set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cat >"$dir/test.c" <<'C'
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include "x.h"
#include "session.h"
#define SYSCTL_UINT(...)
#define atomic_add_int(p, n) (*(p) += (n))
#define roundup2(n, a) (((n) + (a) - 1) & ~((a) - 1))
#define MAXPATHLEN 1024
struct xmount {
    unsigned dialect, generation;
    bool ca;
    struct xs_local local;
    struct xs_session session;
    uint8_t body[X_MAX];
};
C
sed -n '/^struct xlock {/,/^};/p' kmod/vfs.c >>"$dir/test.c"
cat >>"$dir/test.c" <<'C'
#define remote_open(...) EINVAL
static unsigned calls;
static bool grant;
static uint8_t guid[16];

/* Verify the outgoing fields before replacing the request buffer. */
static int
rpc(struct xmount *m, int op, unsigned size, unsigned *len)
{
    uint8_t *b = m->body;
    unsigned pos = le32dec(b + 48) - 64;
    assert(op == 5 && pos < size && pos + le32dec(b + 52) == size);
    uint8_t *ctx = b + pos, *data = ctx + 24;
    if (!calls++) {
        assert(!memcmp(ctx + 16, "DH2Q", 4));
        assert(le32dec(ctx + 12) == 32 && le32dec(data + 4) == 2);
        memcpy(guid, data + 16, 16);
    } else {
        assert(!memcmp(ctx + 16, "DH2C", 4));
        assert(le32dec(ctx + 12) == 36 && le32dec(data + 32) == (grant ? 2 : 0));
        assert(!memcmp(guid, data + 16, 16));
        for (int i = 0; i < 16; i++)
            assert(data[i] == 0x55);
    }
    memset(b, 0, 120);
    le16enc(b, 89);
    memset(b + 64, 0x55, 16);
    *len = 88;
    if (calls == 1) {
        le32enc(b + 80, 152);
        le32enc(b + 84, 32);
        ctx = b + 88;
        le16enc(ctx + 4, 16);
        le16enc(ctx + 6, 4);
        le16enc(ctx + 10, 24);
        le32enc(ctx + 12, 8);
        memcpy(ctx + 16, "DH2Q", 4);
        le32enc(ctx + 28, grant ? 2 : 0);
        *len += 32;
    }
    return 0;
}
C
sed '/^ \* Send one shared/,$d' kmod/locks.inc | sed '$d' >>"$dir/test.c"
cat >>"$dir/test.c" <<'C'
int
main(void)
{
    for (int i = 0; i < 2; i++) {
        struct xmount m = { .dialect = 5, .ca = true };
        struct xlock l = { .path = "fixture" };
        m.session.mode = XS_DURABLE;
        m.local.prefer_persistent = true;
        grant = i;
        calls = 0;
        assert(!open_lock_handle(&m, &l, false));
        assert(l.durable && l.persistent == grant);
        bool flag = false;
        assert(!durable_reply(m.body, 119, true, &flag));
        if (grant) {
            m.ca = false;
            assert(open_lock_handle(&m, &l, true) == ESTALE && calls == 1);
            m.ca = true;
        }
        m.generation++;
        assert(!open_lock_handle(&m, &l, true) && l.generation == 1);
    }
    assert(v2_grants == 2 && persistent_grants == 1 && persistent_resumes == 1);
    puts("PASS simulated DH2Q/DH2C grant, downgrade, bounds and CA loss");
    return 0;
}
C
${CC:-cc} -Ikmod "$dir/test.c" kmod/wire.c -o "$dir/test"
"$dir/test"
