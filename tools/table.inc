/* SPDX-License-Identifier: BSD-2-Clause
 * Keep display rows until the final server has replied. The input values
 * have already passed safe(), so only our separators can contain tabs.
 */
#include <locale.h>
#include <stdarg.h>
#include <wchar.h>

struct display_row {
	struct display_row *next;
	char *text;
};

static struct display_row *first_row, **next_row = &first_row;
static size_t widths[16], buffered;
static int tsv;

/* Measure terminal cells, including wide and combining characters. */
static size_t
cells(const char *s)
{
	mbstate_t state = { 0 };
	size_t left = strlen(s), width = 0;
	while (left) {
		wchar_t c;
		size_t n = mbrtowc(&c, s, left, &state);
		if (n == (size_t)-1 || n == (size_t)-2 || !n) {
			memset(&state, 0, sizeof(state));
			width++;
			n = 1;
		} else {
			int w = wcwidth(c);
			width += w < 0 ? 1 : w;
		}
		s += n;
		left -= n;
	}
	return width;
}

static void
table_add(const char *fmt, ...)
{
	va_list ap;
	char *line;
	va_start(ap, fmt);
	int n = vasprintf(&line, fmt, ap);
	va_end(ap);
	if (n < 0)
		err(1, "vasprintf");
	if (tsv) {
		puts(line);
		free(line);
		return;
	}
	/* Bound memory even for a very large remote directory service. */
	buffered += sizeof(struct display_row) + (size_t)n + 1;
	if (buffered > 64u * 1024 * 1024)
		errx(1, "display exceeds 64 MiB; select fewer servers");
	struct display_row *row = calloc(1, sizeof(*row));
	if (!row)
		err(1, "calloc");
	row->text = line;
	*next_row = row;
	next_row = &row->next;
	for (unsigned i = 0;; i++) {
		char *end = strchr(line, '\t');
		if (!end)
			break;
		if (i >= sizeof(widths) / sizeof(widths[0]))
			errx(1, "too many columns");
		*end = 0;
		size_t w = cells(line);
		if (w > widths[i])
			widths[i] = w;
		*end = '\t';
		line = end + 1;
	}
}

static void
table_print(void)
{
	while (first_row) {
		struct display_row *row = first_row;
		char *line = row->text, *field;
		unsigned i = 0;
		while ((field = strsep(&line, "\t")) != NULL) {
			fputs(field, stdout);
			if (line && *line)
				printf("%*s",
				    (int)(widths[i] - cells(field)) + 2, "");
			i++;
		}
		putchar('\n');
		first_row = row->next;
		free(row->text);
		free(row);
	}
	next_row = &first_row;
	buffered = 0;
	memset(widths, 0, sizeof(widths));
	if (fflush(stdout) || ferror(stdout))
		err(1, "stdout");
}
