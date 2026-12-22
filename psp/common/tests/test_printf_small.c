/* The modules' own snprintf (../src/printf_small.c) against this machine's: every flag, width,
 * precision and integer type over the numbers where they go wrong, strings, and small buffers */

#include <limits.h>
#include <stdio.h>
#include <string.h>

/* This machine's, before the names below are the modules' */
static int (*const host_snprintf)(char *, size_t, const char *, ...) = snprintf;
#undef snprintf
#undef vsnprintf
#define snprintf small_snprintf
#define vsnprintf small_vsnprintf
#include "../src/printf_small.c"

static long g_compared, g_different;

static void compare(const char *format, const char *expected, int expected_length, const char *text, int length)
{
    ++g_compared;
    if (length == expected_length && strcmp(text, expected) == 0)
        return;
    if (g_different++ < 10)
        fprintf(stderr, "%s: \"%s\" (%d), not \"%s\" (%d)\n", format, text, length, expected, expected_length);
}

#define COMPARE(size, ...)                                                                                             \
    do {                                                                                                               \
        char expected_[96], text_[96];                                                                                 \
        memset(expected_, 7, sizeof(expected_));                                                                       \
        memset(text_, 7, sizeof(text_));                                                                               \
        int expected_length_ = host_snprintf(expected_, size, __VA_ARGS__);                                            \
        int length_ = small_snprintf(text_, size, __VA_ARGS__);                                                        \
        compare(format, expected_, expected_length_, text_, length_);                                                  \
        if (text_[size] != 7)                                                                                          \
            ++g_different, fprintf(stderr, "%s: wrote past %d bytes\n", format, (int)(size));                          \
    } while (0)

int main(void)
{
    static const char *const flags[] = {"", "-", "0", "#", "+", " ", "-#", "0#", "+0", "-+", "+ "};
    static const char *const widths[] = {"", "1", "5", "12", "20"};
    static const char *const precisions[] = {"", ".", ".0", ".3", ".10"};
    static const char *const types[] = {"d",  "i",  "u",  "x",   "X",   "o",   "hd",  "hu", "hhd", "hhx",
                                        "ld", "lu", "lx", "lld", "llu", "llx", "llo", "zu", "jd"};
    static const long long values[] = {0,       1,       -1,       9,         10,        255,      65535, 65536,
                                       -32769,  INT_MAX, INT_MIN,  LLONG_MAX, LLONG_MIN, 99999999, 1234567890123LL};
    static const int sizes[] = {64, 6, 1};
#define EACH(array, i) for (size_t i = 0; i < sizeof(array) / sizeof((array)[0]); ++i)
    char format[64];
    EACH(flags, f) EACH(widths, w) EACH(precisions, p) {
        EACH(types, t) EACH(values, v) EACH(sizes, s) {
            host_snprintf(format, sizeof(format), "<%%%s%s%s%s>", flags[f], widths[w], precisions[p], types[t]);
            const char *type = types[t];
            if (type[0] == 'l' && type[1] == 'l')
                COMPARE(sizes[s], format, values[v]);
            else if (type[0] == 'l')
                COMPARE(sizes[s], format, (long)values[v]);
            else if (type[0] == 'z')
                COMPARE(sizes[s], format, (size_t)values[v]);
            else if (type[0] == 'j')
                COMPARE(sizes[s], format, (intmax_t)values[v]);
            else
                COMPARE(sizes[s], format, (int)values[v]);
        }
        if (f > 1)
            continue; /* the other flags mean nothing with a string */
        static const char *const strings[] = {"", "abc", "longer than its width"};
        host_snprintf(format, sizeof(format), "<%%%s%s%ss>", flags[f], widths[w], precisions[p]);
        EACH(strings, i) EACH(sizes, s) COMPARE(sizes[s], format, strings[i]);
    }
    strcpy(format, "as the modules use it");
    COMPARE(64, "%04d%02d%02d%02d%02d%02dZ", 2026, 12, 2, 3, 4, 5);
    COMPARE(64, "%s: %08X, %.*s, %.*s, 100%%", "rc", 0x80431075u, 3, "abcdef", -1, "all");
    COMPARE(64, "%*d|%-*d|%*d|%c", 5, 1, 5, 2, -5, 3, 'c');
    COMPARE(64, "%p", (void *)&g_compared);
    if (small_snprintf(NULL, 0, "%d bytes", 12) != 8)
        ++g_different, fprintf(stderr, "no buffer: the length is wrong\n");
    printf("printf_small: %ld compared, %ld different\n", g_compared, g_different);
    return g_different != 0;
}
