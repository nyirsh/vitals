#include "vitals/useragent_line.h"

long vitals_useragent_line(const char *text, size_t length, char *out, size_t size)
{
	for (size_t at = 0; at < length;) {
		size_t end = at;
		while (end < length && text[end] != '\n')
			++end;
		size_t start = at, stop = end;
		at = end + 1;
		while (start < stop && (text[start] == ' ' || text[start] == '\t'))
			++start;
		while (stop > start && (text[stop - 1] == ' ' || text[stop - 1] == '\t' || text[stop - 1] == '\r'))
			--stop;
		if (start == stop || text[start] == '#')
			continue;
		if (stop - start >= size)
			return -1;
		for (size_t i = start; i < stop; ++i)
			if ((unsigned char)text[i] < 0x20 || (unsigned char)text[i] > 0x7e)
				return -1;
		for (size_t i = start; i < stop; ++i)
			out[i - start] = text[i];
		out[stop - start] = '\0';
		return (long)(stop - start);
	}
	return -1;
}
