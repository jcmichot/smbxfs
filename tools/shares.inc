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
	const uint8_t *p = *cursor;
	if (end - p < 12)
		return -1;
	/* The header fits, so the remaining byte count is non-negative. */
	const size_t available = (size_t)(end - p) - 12;
	uint32_t n = le32dec(p + 8);
	if (!n || n > le32dec(p) || le32dec(p + 4) || n > available / 2)
		return -1;
	p += 12;
	if (le16dec(p + (n - 1) * 2) || available < (n + (n & 1)) * 2)
		return -1;
	char *s = *dest = malloc(3 * n);
	if (!s)
		return -1;
	for (unsigned i = 0; i < n - 1; i++) {
		uint32_t c = le16dec(p + 2 * i);
		if (!c)
			return -1;
		if (c >= 0xd800 && c <= 0xdfff) {
			if (c >= 0xdc00 || ++i >= n - 1)
				return -1;
			unsigned low = le16dec(p + 2 * i);
			if (low < 0xdc00 || low > 0xdfff)
				return -1;
			c = 0x10000 + (c - 0xd800) * 1024 + low - 0xdc00;
		}
		if (c < 128) {
			*s++ = c;
			continue;
		}
		if (c < 2048)
			*s++ = 0xc0 | (c >> 6);
		else {
			if (c < 65536)
				*s++ = 0xe0 | (c >> 12);
			else {
				*s++ = 0xf0 | (c >> 18);
				*s++ = 0x80 | ((c >> 12) & 63);
			}
			*s++ = 0x80 | ((c >> 6) & 63);
		}
		*s++ = 0x80 | (c & 63);
	}
	*s = 0;
	*cursor = p + (n + (n & 1)) * 2;
	return 0;
}

static int
decode_page(const uint8_t *p, size_t len, uint32_t *resume,
    void (*show)(const struct share *))
{
	const uint8_t *end = p + len;
	if (len < 32 || le32dec(p) != 1 || le32dec(p + 4) != 1 ||
	    !le32dec(p + 8))
		return EPROTO;
	unsigned count = le32dec(p + 12);
	int present = le32dec(p + 16) != 0;
	p += 20;
	if (present) {
		if (le32dec(p) != count)
			return EPROTO;
		p += 4;
	}
	if ((!present && count) || count > (size_t)(end - p) / 12)
		return EPROTO;
	const uint8_t *row = p;
	p += count * 12;
	struct share *list = calloc(count + 1, sizeof(*list));
	if (!list)
		return ENOMEM;
	int e = EPROTO;
	for (unsigned i = 0; i < count; i++, row += 12) {
		list[i].type = le32dec(row + 4);
		if (!le32dec(row) || ndr_text(&p, end, &list[i].name) ||
		    (le32dec(row + 8) && ndr_text(&p, end, &list[i].comment)))
			goto done;
	}
	if (end - p < 12 || end - p != (le32dec(p + 4) ? 16 : 12))
		goto done;
	uint32_t status = le32dec(end - 4);
	if (status != 0 && status != 234) {
		e = status == 5 ? EACCES : EIO;
		goto done;
	}
	uint32_t next = status && le32dec(p + 4) ? le32dec(p + 8) : 0;
	if (status && (!next || next == *resume || !count))
		goto done;
	*resume = next;
	for (unsigned i = 0; i < count; i++)
		show(&list[i]);
	e = 0;
done:
	for (unsigned i = 0; i < count; i++) {
		free(list[i].name);
		free(list[i].comment);
	}
	free(list);
	return e;
}
