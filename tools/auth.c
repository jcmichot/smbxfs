/* SPDX-License-Identifier: BSD-2-Clause
 * One-shot credential import. Derive ResponseKeyNT before nmount so the
 * kernel never receives the cleartext password or raw NT hash. */
#include <sys/types.h>
#include <ctype.h>
#include <md4.h>
#include <openssl/hmac.h>
#include "auth.h"
#include "../kmod/x.h"

int
xs_prepare_key(struct xs_bootstrap *b, const char *password)
{
	const char *sep = strchr(b->identity, '\\');
	const char *user = sep ? sep + 1 : b->identity;
	unsigned dn = sep ? (unsigned)(sep - b->identity) : 0;
	unsigned un = strlen(user);
	if (!un || un + dn >= 255 || strlen(password) >= 1024)
		return EINVAL;
	for (const unsigned char *p = (const unsigned char *)b->identity; *p; p++)
		if (*p >= 128)
			return EINVAL;
	uint8_t name[512], pw[2048], nt[16];
	for (unsigned i = 0; i < un; i++)
		le16enc(name + 2*i, toupper((unsigned char)user[i]));
	for (unsigned i = 0; i < dn; i++)
		le16enc(name + 2*(un+i), b->identity[i]);
	int len = x_utf16(pw, (const unsigned char *)password);
	if (len < 0) {
		explicit_bzero(pw, sizeof(pw));
		return -len;
	}
	MD4_CTX ctx;
	MD4Init(&ctx);
	MD4Update(&ctx, pw, len);
	MD4Final(nt, &ctx);
	explicit_bzero(&ctx, sizeof(ctx));
	explicit_bzero(pw, sizeof(pw));
	unsigned size;
	int ok = HMAC(EVP_md5(), nt, 16, name, 2*(un+dn), b->response_key,
	    &size) != NULL && size == 16;
	explicit_bzero(nt, sizeof(nt));
	return ok ? 0 : EIO;
}
