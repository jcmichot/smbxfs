/* SPDX-License-Identifier: BSD-2-Clause
 * Validate the entire TRANS response before displaying any share.
 * RAP has no resume token. Reject truncated replies, including MORE_DATA.
 * A server OEM code page is not negotiated. Never reinterpret an OEM
 * name as UTF-8 and probe a different share by mistake.
 */
static int
decode_rap(const uint8_t *reply, size_t reply_bytes,
    void (*show)(const struct share *))
{
	if (reply_bytes < 23 || reply[0] != 10 || reply[19] ||
	    le16dec(reply + 21) != reply_bytes - 23)
		return EPROTO;
	/* The wire offsets include the 32-byte SMB1 header, while the
	 * input span starts immediately after that header. */
	unsigned parameter_bytes = le16dec(reply + 7),
		 parameter_offset = le16dec(reply + 9);
	unsigned data_bytes = le16dec(reply + 13),
		 data_offset = le16dec(reply + 15);
	if (parameter_bytes != le16dec(reply + 1) ||
	    data_bytes != le16dec(reply + 3) || le16dec(reply + 11) ||
	    le16dec(reply + 17))
		return EOVERFLOW;
	if (parameter_bytes < 4 || parameter_offset < 55 ||
	    parameter_offset - 32 + parameter_bytes > reply_bytes)
		return EPROTO;
	const uint8_t *parameters = reply + (parameter_offset - 32);
	switch (le16dec(parameters)) {
	case 0:
		break;
	case 5:
		return EACCES;
	case 234:
		return EOVERFLOW;
	default:
		return EIO;
	}
	if (parameter_bytes < 8)
		return EPROTO;
	unsigned count = le16dec(parameters + 4),
		 converter = le16dec(parameters + 2);
	if (count < le16dec(parameters + 6))
		return EOVERFLOW;
	if (count != le16dec(parameters + 6) || count > data_bytes / 20 ||
	    (data_bytes &&
		(data_offset < parameter_offset + parameter_bytes ||
		    data_offset - 32 + data_bytes > reply_bytes)))
		return EPROTO;
	if (!count)
		return 0;
	const uint8_t *data = reply + (data_offset - 32);
	struct share *rows = calloc(count, sizeof(*rows));
	if (!rows)
		return ENOMEM;
	int error = EPROTO;
	for (unsigned i = 0; i < count; i++) {
		const uint8_t *row = data + 20 * i;
		const uint8_t *name_end = memchr(row, 0, 13);
		if (!name_end || name_end == row)
			goto done;
		for (const uint8_t *byte = row; byte < name_end; byte++)
			if (*byte >= 128) {
				error = EILSEQ;
				goto done;
			}
		rows[i].name = (char *)row;
		rows[i].type = le16dec(row + 14);
		if (rows[i].type & 0x8000)
			rows[i].type = (rows[i].type & 0x7fff) | 0x80000000u;
		if (le32dec(row + 16)) {
			/* RAP relocates a 16-bit pointer relative to converter.
			 * Its target must follow the fixed array of share
			 * records. */
			uint16_t comment_offset = le16dec(row + 16) - converter;
			if (comment_offset < count * 20 ||
			    comment_offset >= data_bytes ||
			    !memchr(data + comment_offset, 0,
				data_bytes - comment_offset))
				goto done;
			rows[i].comment = (char *)data + comment_offset;
		}
	}
	for (unsigned i = 0; i < count; i++)
		show(&rows[i]);
	error = 0;
done:
	free(rows);
	return error;
}
