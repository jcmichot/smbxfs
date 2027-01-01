/* SPDX-License-Identifier: BSD-2-Clause
 * Validate a full level-1 NDR page before invoking any callback.
 * Each non-null name/comment pointer refers to a deferred UTF-16 string.
 */
struct share {
	char *name, *comment;
	uint32_t type;
};

static int
ndr_text(const uint8_t **cursor, const uint8_t *end, char **dest)
{
	const uint8_t *input = *cursor;
	if (end - input < 12)
		return -1;
	/* The header fits, so the remaining byte count is non-negative. */
	const size_t available = (size_t)(end - input) - 12;
	/* NDR string counts include the last UTF-16 NUL. Each string
	 * ends on a four-byte boundary, even with an odd unit count. */
	size_t units = le32dec(input + 8);
	if (!units || units > le32dec(input) || le32dec(input + 4) ||
	    units > available / 2)
		return -1;
	input += 12;
	size_t padded_bytes = (units + (units & 1)) * 2;
	if (le16dec(input + (units - 1) * 2) || available < padded_bytes)
		return -1;
	/* One UTF-16 unit needs at most three UTF-8 bytes. A surrogate
	 * pair needs four bytes for two units. The page owns this buffer. */
	char *output = *dest = malloc(3 * units);
	if (!output)
		return -1;
	for (unsigned i = 0; i < units - 1; i++) {
		uint32_t codepoint = le16dec(input + 2 * i);
		if (!codepoint)
			return -1;
		if (codepoint >= 0xd800 && codepoint <= 0xdfff) {
			if (codepoint >= 0xdc00 || ++i >= units - 1)
				return -1;
			unsigned low_surrogate = le16dec(input + 2 * i);
			if (low_surrogate < 0xdc00 || low_surrogate > 0xdfff)
				return -1;
			codepoint = 0x10000 + (codepoint - 0xd800) * 1024 +
			    low_surrogate - 0xdc00;
		}
		if (codepoint < 128) {
			*output++ = codepoint;
			continue;
		}
		if (codepoint < 2048)
			*output++ = 0xc0 | (codepoint >> 6);
		else {
			if (codepoint < 65536)
				*output++ = 0xe0 | (codepoint >> 12);
			else {
				*output++ = 0xf0 | (codepoint >> 18);
				*output++ = 0x80 | ((codepoint >> 12) & 63);
			}
			*output++ = 0x80 | ((codepoint >> 6) & 63);
		}
		*output++ = 0x80 | (codepoint & 63);
	}
	*output = 0;
	*cursor = input + padded_bytes;
	return 0;
}

static int
decode_page(const uint8_t *cursor, size_t page_bytes, uint32_t *resume,
    void (*show)(const struct share *))
{
	const uint8_t *end = cursor + page_bytes;
	if (page_bytes < 32 || le32dec(cursor) != 1 ||
	    le32dec(cursor + 4) != 1 || !le32dec(cursor + 8))
		return EPROTO;
	unsigned share_count = le32dec(cursor + 12);
	int has_array = le32dec(cursor + 16) != 0;
	cursor += 20;
	if (has_array) {
		if (le32dec(cursor) != share_count)
			return EPROTO;
		cursor += 4;
	}
	if ((!has_array && share_count) ||
	    share_count > (size_t)(end - cursor) / 12)
		return EPROTO;
	/* Fixed records precede all deferred strings. Consume the variable
	 * section with a separate cursor while walking the fixed records. */
	const uint8_t *row = cursor;
	cursor += share_count * 12;
	struct share *shares = calloc(share_count + 1, sizeof(*shares));
	if (!shares)
		return ENOMEM;
	int error = EPROTO;
	for (unsigned i = 0; i < share_count; i++, row += 12) {
		shares[i].type = le32dec(row + 4);
		if (!le32dec(row) || ndr_text(&cursor, end, &shares[i].name) ||
		    (le32dec(row + 8) &&
			ndr_text(&cursor, end, &shares[i].comment)))
			goto done;
	}
	if (end - cursor < 12 ||
	    end - cursor != (le32dec(cursor + 4) ? 16 : 12))
		goto done;
	uint32_t status = le32dec(end - 4);
	if (status != 0 && status != 234) {
		error = status == 5 ? EACCES : EIO;
		goto done;
	}
	/* ERROR_MORE_DATA requires a different, nonzero resume handle. */
	uint32_t next_resume =
	    status && le32dec(cursor + 4) ? le32dec(cursor + 8) : 0;
	if (status && (!next_resume || next_resume == *resume || !share_count))
		goto done;
	*resume = next_resume;
	for (unsigned i = 0; i < share_count; i++)
		show(&shares[i]);
	error = 0;
done:
	for (unsigned i = 0; i < share_count; i++) {
		free(shares[i].name);
		free(shares[i].comment);
	}
	free(shares);
	return error;
}
