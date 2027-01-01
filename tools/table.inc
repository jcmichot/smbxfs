/* SPDX-License-Identifier: BSD-2-Clause
 * Keep display rows until the final server has replied. The input values
 * have already passed printable_text(), so only our separators contain tabs.
 */
#include <langinfo.h>
#include <locale.h>
#include <stdarg.h>
#include <wchar.h>

enum { MAX_PADDED_COLUMNS = 16, MAX_TABLE_BYTES = 64 * 1024 * 1024 };

struct display_row {
	struct display_row *next;
	char *text, *end;
	/* The unpadded last column needs no width measurement. */
	unsigned column_width[];
};

static struct display_row *first_row, **next_row = &first_row;
static size_t widths[MAX_PADDED_COLUMNS], buffered;
static int tsv;

/* Measure terminal cells, including wide and combining characters.
 * In UTF-8, consecutive printable ASCII bytes each occupy one cell.
 * Leave other locales and malformed sequences to the multibyte decoder. */
static size_t
cells(const char *text)
{
	mbstate_t state = { 0 };
	size_t remaining = strlen(text), width = 0;
	int utf8 = !strcmp(nl_langinfo(CODESET), "UTF-8");
	while (remaining) {
		if (utf8) {
			while (*text >= ' ' && *text <= '~') {
				width++;
				text++;
				remaining--;
			}
			if (!remaining)
				break;
		}
		wchar_t character;
		size_t bytes = mbrtowc(&character, text, remaining, &state);
		if (bytes == (size_t)-1 || bytes == (size_t)-2 || !bytes) {
			memset(&state, 0, sizeof(state));
			width++;
			bytes = 1;
		} else {
			int span = wcwidth(character);
			width += span < 0 ? 1 : span;
		}
		text += bytes;
		remaining -= bytes;
	}
	return width;
}

static void
table_add(const char *format, ...)
{
	va_list arguments;
	char *line;
	va_start(arguments, format);
	int length = vasprintf(&line, format, arguments);
	va_end(arguments);
	if (length < 0)
		err(1, "vasprintf");
	if (tsv) {
		puts(line);
		free(line);
		return;
	}

	/* Split fields once in place. Keep their widths beside the row so
	 * printing never needs to decode the same multibyte text twice. */
	unsigned measured[MAX_PADDED_COLUMNS];
	unsigned columns = 0;
	char *start = line;
	char *separator;
	while ((separator = strchr(start, '\t')) != NULL) {
		if (columns >= MAX_PADDED_COLUMNS)
			errx(1, "too many columns");
		*separator = '\0';
		measured[columns] = cells(start);
		if (measured[columns] > widths[columns])
			widths[columns] = measured[columns];
		columns++;
		start = separator + 1;
	}

	size_t width_bytes = columns * sizeof(measured[0]);
	size_t row_bytes = sizeof(struct display_row) + width_bytes;
	buffered += row_bytes + (size_t)length + 1;
	if (buffered > MAX_TABLE_BYTES)
		errx(1, "display exceeds 64 MiB; select fewer servers");
	struct display_row *row = malloc(row_bytes);
	if (!row)
		err(1, "malloc");
	row->next = NULL;
	row->text = line;
	row->end = line + length;
	memcpy(row->column_width, measured, width_bytes);
	*next_row = row;
	next_row = &row->next;
}

static void
table_print(void)
{
	while (first_row) {
		struct display_row *row = first_row;
		char *field = row->text;
		unsigned column = 0;
		for (;;) {
			fputs(field, stdout);
			field += strlen(field) + 1;
			if (field > row->end)
				break;
			/* Avoid trailing whitespace for an empty comment. */
			if (field < row->end)
				printf("%*s",
				    (int)(widths[column] -
					row->column_width[column]) +
					2,
				    "");
			column++;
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
