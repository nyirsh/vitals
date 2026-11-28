#include "vitals/redirect_list.h"

/* Passes one line on; overflowed says it was cut at the line limit, which is only safe when the cut
 * fell inside a comment */
static int finish_line(const char *line, size_t length, int overflowed, VitalsRedirectListLine on_line,
    void *context) {
    if (overflowed) {
        size_t i = 0;
        while (i < length && line[i] != '#') {
            ++i;
        }
        if (i == length) {
            return 0;
        }
    }
    return on_line(context, line, length);
}

int vitals_redirect_list_read_lines(VitalsRedirectListRead read, char *work, VitalsRedirectListLine on_line,
    void *context) {
    char *chunk = work, *line = work + VITALS_REDIRECTS_CHUNK;
    size_t line_length = 0;
    unsigned int offset = 0;
    int overflowed = 0, count, stop = 0;

    while (!stop && (count = read(offset, chunk, VITALS_REDIRECTS_CHUNK)) > 0) {
        offset += (unsigned int)count;
        for (int i = 0; i < count && !stop; ++i) {
            if (chunk[i] == '\n') {
                stop = finish_line(line, line_length, overflowed, on_line, context);
                line_length = 0;
                overflowed = 0;
            } else if (line_length < VITALS_REDIRECT_LIST_LINE_LIMIT) {
                line[line_length++] = chunk[i];
            } else {
                overflowed = 1;
            }
        }
    }
    if (stop) {
        return 0;
    }
    if (count < 0) {
        return count;
    }
    /* The last line need not end with a newline */
    if (line_length > 0 || overflowed) {
        (void)finish_line(line, line_length, overflowed, on_line, context);
    }
    return 0;
}

/* The host pairs alone, for vitals_redirect_list_read */
typedef struct PairReader {
    VitalsRedirectListKeep keep;
    void *context;
} PairReader;

static int pair_line(void *context, const char *line, size_t length) {
    PairReader *reader = context;
    VitalsHostRule rule;

    if (!vitals_host_map_parse_line(line, length, &rule)) {
        return 0;
    }
    return reader->keep(reader->context, &rule);
}

int vitals_redirect_list_read(VitalsRedirectListRead read, char *work, VitalsRedirectListKeep keep,
    void *context) {
    PairReader reader = {keep, context};
    return vitals_redirect_list_read_lines(read, work, pair_line, &reader);
}
