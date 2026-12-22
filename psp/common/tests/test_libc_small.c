/* The modules' small string and memory functions and 64-bit division (../src/libc_small.c) against
 * this machine's: every pair of short strings over a small alphabet, copies and fills of every short
 * size at every alignment and overlap, and divisions around the powers of two and at random */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define strncmp small_strncmp
#define strcmp small_strcmp
#define strchr small_strchr
#define strstr small_strstr
#undef memcpy
#undef memmove
#undef memset
#define memcpy small_memcpy
#define memmove small_memmove
#define memset small_memset
#define __udivdi3 small_udivdi3
#define __umoddi3 small_umoddi3
#define __divdi3 small_divdi3
int strncmp(const char *a, const char *b, size_t size);
int strcmp(const char *a, const char *b);
char *strchr(const char *text, int c);
char *strstr(const char *text, const char *word);
void *memcpy(void *restrict to, const void *restrict from, size_t size);
void *memmove(void *to, const void *from, size_t size);
void *memset(void *to, int value, size_t size);
#include "../src/libc_small.c"
#undef memcpy
#undef memmove
#undef memset
#undef strncmp
#undef strcmp
#undef strchr
#undef strstr

static long g_compared, g_different;

static void check(int same, const char *what)
{
    ++g_compared;
    if (!same && g_different++ < 10)
        fprintf(stderr, "%s differs\n", what);
}

static int sign(int value)
{
    return (value > 0) - (value < 0);
}

static void divisions(uint64_t number, uint64_t divisor)
{
    if (divisor == 0)
        return;
    check(small_udivdi3(number, divisor) == number / divisor, "unsigned division");
    check(small_umoddi3(number, divisor) == number % divisor, "remainder");
    if (!((int64_t)number == INT64_MIN && (int64_t)divisor == -1))
        check(small_divdi3((int64_t)number, (int64_t)divisor) == (int64_t)number / (int64_t)divisor, "signed division");
}

/* A copy or a fill within 96 bytes, with what is around it left alone */
static void memory(void)
{
    static unsigned char start[96], here[96], there[96];
    for (size_t i = 0; i < sizeof(start); ++i)
        start[i] = (unsigned char)(i * 37 + 11);
    for (size_t to = 0; to < 40; ++to) {
        for (size_t size = 0; size <= 50; ++size) {
            for (size_t from = 0; from < 40; ++from) {
                memcpy(here, start, sizeof(here)), memcpy(there, start, sizeof(there));
                void *result = small_memmove(here + to, here + from, size);
                memmove(there + to, there + from, size);
                check(result == here + to && memcmp(here, there, sizeof(here)) == 0, "memmove");
                memcpy(here, start, sizeof(here)), memcpy(there, start, sizeof(there));
                result = small_memcpy(here + to, start + from, size);
                memcpy(there + to, start + from, size);
                check(result == here + to && memcmp(here, there, sizeof(here)) == 0, "memcpy");
            }
            for (int value = -1; value < 512; value += 73) {
                memcpy(here, start, sizeof(here)), memcpy(there, start, sizeof(there));
                void *result = small_memset(here + to, value, size);
                memset(there + to, value, size);
                check(result == here + to && memcmp(here, there, sizeof(here)) == 0, "memset");
            }
        }
    }
}

int main(void)
{
    memory();

    /* Up to 4 of these, the last one above 127: its char is negative on some machines */
    static const char letters[] = {'a', 'b', 'A', (char)0xE9};
    static char strings[400][5];
    int count = 0;
    for (int length = 0, total = 1; length <= 4; ++length, total *= 4)
        for (int number = 0; number < total; ++number, ++count)
            for (int i = 0, rest = number; i < length; ++i, rest /= 4)
                strings[count][i] = letters[rest % 4];
    for (int i = 0; i < count; ++i) {
        for (int j = 0; j < count; ++j) {
            const char *a = strings[i], *b = strings[j];
            check(sign(small_strcmp(a, b)) == sign(strcmp(a, b)), "strcmp");
            for (size_t size = 0; size < 6; ++size)
                check(sign(small_strncmp(a, b, size)) == sign(strncmp(a, b, size)), "strncmp");
            check(small_strstr(a, b) == strstr(a, b), "strstr");
        }
        for (int c = 0; c < 256; ++c)
            check(small_strchr(strings[i], c) == strchr(strings[i], c), "strchr");
    }
    check(small_strstr("-----BEGIN CERTIFICATE-----", "BEGIN C") != NULL, "strstr in a longer text");

    uint64_t random = 88172645463325252u;
    for (int i = 0; i < 64; ++i)
        for (int j = 0; j < 64; ++j)
            for (int more = -1; more <= 1; ++more) {
                divisions((UINT64_C(1) << i) + (uint64_t)more, UINT64_C(1) << j);
                divisions(UINT64_C(1) << i, (UINT64_C(1) << j) + (uint64_t)more);
            }
    for (int i = 0; i < 100000; ++i) {
        random ^= random << 13, random ^= random >> 7, random ^= random << 17;
        uint64_t other = random * UINT64_C(0x2545F4914F6CDD1D);
        divisions(random >> (i & 31), other >> (i / 32 & 63));
    }
    printf("libc_small: %ld compared, %ld different\n", g_compared, g_different);
    return g_different != 0;
}
