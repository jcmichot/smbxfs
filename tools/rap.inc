/* SPDX-License-Identifier: BSD-2-Clause
 * Validate the entire TRANS response before displaying any share.
 * RAP has no resume token. Reject truncated replies, including MORE_DATA.
 * A server OEM code page is not negotiated. Never reinterpret an OEM
 * name as UTF-8 and probe a different share by mistake.
 */
static int
decode_rap(const uint8_t *b, size_t len, void (*show)(const struct share *))
{
	if (len < 23 || b[0] != 10 || b[19] || le16dec(b + 21) != len - 23)
		return EPROTO;
	unsigned pc = le16dec(b + 7), po = le16dec(b + 9);
	unsigned dc = le16dec(b + 13), off = le16dec(b + 15);
	if (pc != le16dec(b + 1) || dc != le16dec(b + 3) ||
	    le16dec(b + 11) || le16dec(b + 17))
		return EOVERFLOW;
	if (pc < 4 || po < 55 || po - 32 + pc > len)
		return EPROTO;
	const uint8_t *p = b + (po - 32);
	switch (le16dec(p)) {
	case 0: break;
	case 5: return EACCES;
	case 234: return EOVERFLOW;
	default: return EIO;
	}
	if (pc < 8)
		return EPROTO;
	unsigned count = le16dec(p + 4), converter = le16dec(p + 2);
	if (count < le16dec(p + 6))
		return EOVERFLOW;
	if (count != le16dec(p + 6) || count > dc / 20 ||
	    (dc && (off < po + pc || off - 32 + dc > len)))
		return EPROTO;
	if (!count)
		return 0;
	const uint8_t *data = b + (off - 32);
	struct share *rows = calloc(count, sizeof(*rows));
	if (!rows)
		return ENOMEM;
	int e = EPROTO;
	for (unsigned i = 0; i < count; i++) {
		const uint8_t *row = data + 20*i;
		const uint8_t *end = memchr(row, 0, 13);
		if (!end || end == row)
			goto done;
		for (const uint8_t *c = row; c < end; c++)
			if (*c >= 128) {
				e = EILSEQ;
				goto done;
			}
		rows[i].name = (char *)row;
		rows[i].type = le16dec(row + 14);
		if (rows[i].type & 0x8000)
			rows[i].type = (rows[i].type & 0x7fff) | 0x80000000u;
		if (le32dec(row + 16)) {
			uint16_t pos = le16dec(row + 16) - converter;
			if (pos < count * 20 || pos >= dc || !memchr(data + pos, 0, dc - pos))
				goto done;
			rows[i].comment = (char *)data + pos;
		}
	}
	for (unsigned i = 0; i < count; i++)
		show(&rows[i]);
	e = 0;
done:
	free(rows);
	return e;
}
