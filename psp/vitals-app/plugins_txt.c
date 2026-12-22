#include "plugins_txt.h"

#include <string.h>

typedef struct {
	const char *start;
	size_t length;
} Field;

static int is_space(char c)
{
	return c == ' ' || c == '\t' || c == '\r';
}

static Field trim(const char *start, const char *end)
{
	while (start < end && is_space(*start))
		++start;
	while (end > start && is_space(end[-1]))
		--end;
	return (Field){start, (size_t)(end - start)};
}

static int same(Field field, const char *text)
{
	size_t length = strlen(text);
	if (field.length != length)
		return 0;
	for (size_t i = 0; i < length; ++i) {
		char a = field.start[i], b = text[i];
		if (a >= 'A' && a <= 'Z')
			a = (char)(a + 32);
		if (b >= 'A' && b <= 'Z')
			b = (char)(b + 32);
		if (a != b)
			return 0;
	}
	return 1;
}

/* A line's three comma-separated fields: 1 when it has them */
static int fields(const char *line, const char *end, Field out[3])
{
	const char *first = memchr(line, ',', (size_t)(end - line));
	const char *second = first != NULL ? memchr(first + 1, ',', (size_t)(end - first - 1)) : NULL;
	if (second == NULL)
		return 0;
	out[0] = trim(line, first);
	out[1] = trim(first + 1, second);
	out[2] = trim(second + 1, end);
	return 1;
}

/* What a line is for path: 0 another's, 1 path's, 2 path's and on in games, 3 path's and on in the
 * XMB */
#define LINE_OTHER 0
#define LINE_PATH 1
#define LINE_GAME_ON 2
#define LINE_VSH_ON 3
static int line_kind(const char *line, const char *end, const char *path)
{
	Field f[3];
	if (!fields(line, end, f) || !same(f[1], path))
		return LINE_OTHER;
	if (!same(f[2], "on"))
		return LINE_PATH;
	return same(f[0], "game") ? LINE_GAME_ON : same(f[0], "vsh") ? LINE_VSH_ON : LINE_PATH;
}

int plugins_txt_lists(const char *text, size_t length, const char *path)
{
	for (size_t at = 0; text != NULL && at < length;) {
		const char *line = text + at, *end = memchr(line, '\n', length - at);
		if (end == NULL)
			end = text + length;
		if (line_kind(line, end, path) == LINE_GAME_ON)
			return 1;
		at = (size_t)(end - text) + 1;
	}
	return 0;
}

int plugins_txt_edit(const char *text, size_t length, const char *path, int add, char *out, size_t capacity,
                     size_t *out_length)
{
	size_t used = 0, found = 0, game_on = 0, vsh_on = 0;
	const char *newline = "\n";
	if (text == NULL)
		length = 0;
	for (size_t at = 0; at < length;) {
		const char *line = text + at, *end = memchr(line, '\n', length - at);
		const char *next = end != NULL ? end + 1 : text + length;
		if (end == NULL)
			end = text + length;
		else if (end > line && end[-1] == '\r')
			newline = "\r\n";
		int kind = line_kind(line, end, path);
		if (kind != LINE_OTHER) {
			++found;
			game_on += kind == LINE_GAME_ON;
			vsh_on += kind == LINE_VSH_ON;
		} else {
			size_t size = (size_t)(next - line);
			if (used + size > capacity)
				return -1;
			memcpy(out + used, line, size);
			used += size;
		}
		at = (size_t)(next - text);
	}
	if (add && found == 2 && game_on == 1 && vsh_on == 1) {
		if (length > capacity)
			return -1;
		memcpy(out, text, length);
		*out_length = length;
		return PLUGINS_TXT_SAME;
	}
	if (!add) {
		*out_length = used;
		return found != 0 ? PLUGINS_TXT_REMOVED : PLUGINS_TXT_SAME;
	}
	size_t line_break = strlen(newline);
	size_t needed = (used != 0 && out[used - 1] != '\n' ? line_break : 0) + strlen("game, ") + strlen("vsh, ") +
	                2 * (strlen(path) + strlen(", on") + line_break);
	if (used + needed > capacity)
		return -1;
	if (used != 0 && out[used - 1] != '\n') {
		memcpy(out + used, newline, line_break);
		used += line_break;
	}
	static const char *const whens[2] = {"game, ", "vsh, "};
	for (int line = 0; line < 2; ++line) {
		const char *parts[4] = {whens[line], path, ", on", newline};
		for (int i = 0; i < 4; ++i) {
			memcpy(out + used, parts[i], strlen(parts[i]));
			used += strlen(parts[i]);
		}
	}
	*out_length = used;
	return PLUGINS_TXT_ADDED;
}
