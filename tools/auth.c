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
xs_prepare_key(struct xs_bootstrap *config, const char *password)
{
	const char *separator = strchr(config->identity, '\\');
	const char *user = separator ? separator + 1 : config->identity;
	unsigned domain_length =
	    separator ? (unsigned)(separator - config->identity) : 0;
	unsigned user_length = strlen(user);
	if (!user_length || user_length + domain_length >= 255 ||
	    strlen(password) >= 1024)
		return EINVAL;
	for (const unsigned char *p = (const unsigned char *)config->identity;
	    *p; p++)
		if (*p >= 128)
			return EINVAL;
	/* NTLMv2 concatenates the uppercased account with the original
	 * domain. Both components use UTF-16LE without a separator. */
	uint8_t identity_utf16[512], password_utf16[2048], nt_hash[16];
	for (unsigned i = 0; i < user_length; i++)
		le16enc(
		    identity_utf16 + 2 * i, toupper((unsigned char)user[i]));
	for (unsigned i = 0; i < domain_length; i++)
		le16enc(identity_utf16 + 2 * (user_length + i),
		    config->identity[i]);
	int password_bytes =
	    x_utf16(password_utf16, (const unsigned char *)password);
	if (password_bytes < 0) {
		explicit_bzero(password_utf16, sizeof(password_utf16));
		return -password_bytes;
	}
	MD4_CTX digest;
	MD4Init(&digest);
	MD4Update(&digest, password_utf16, password_bytes);
	MD4Final(nt_hash, &digest);
	explicit_bzero(&digest, sizeof(digest));
	explicit_bzero(password_utf16, sizeof(password_utf16));
	unsigned key_bytes;
	int derived = HMAC(EVP_md5(), nt_hash, 16, identity_utf16,
			  2 * (user_length + domain_length),
			  config->response_key, &key_bytes) != NULL &&
	    key_bytes == 16;
	explicit_bzero(nt_hash, sizeof(nt_hash));
	return derived ? 0 : EIO;
}
