/* Small stand-ins for some of newlib's string and memory functions and libgcc's 64-bit division,
 * which a module's link takes before theirs. Those are written for speed on long strings and numbers
 * (strstr alone is 2.7 KB, each division some 1.3 KB), and a module uses them on short names and
 * dates. The memory functions still go a word at a time.
 * Tested against the host's own (../tests/test_libc_small.c) */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int strncmp(const char *a, const char *b, size_t size)
{
    for (; size > 0; --size, ++a, ++b) {
        if (*a != *b)
            return (unsigned char)*a - (unsigned char)*b;
        if (*a == '\0')
            break;
    }
    return 0;
}

int strcmp(const char *a, const char *b)
{
    for (; *a == *b && *a != '\0'; ++a, ++b)
        ;
    return (unsigned char)*a - (unsigned char)*b;
}

char *strchr(const char *text, int c)
{
    for (; *text != (char)c; ++text)
        if (*text == '\0')
            return NULL;
    return (char *)text;
}

char *strstr(const char *text, const char *word)
{
    size_t length = strlen(word);
    for (; strncmp(text, word, length) != 0; ++text)
        if (*text == '\0')
            return NULL;
    return (char *)text;
}

/* libgcc's names, for the divisions the compiler doesn't do in place: a bit at a time. Mbed TLS's
 * big numbers don't come here (MBEDTLS_NO_UDBL_DIVISION, vitals-ssl/crypto/psa_user_config.h) */
uint64_t __udivdi3(uint64_t number, uint64_t divisor);
uint64_t __umoddi3(uint64_t number, uint64_t divisor);
int64_t __divdi3(int64_t number, int64_t divisor);

static uint64_t divide(uint64_t number, uint64_t divisor, uint64_t *rest)
{
    uint64_t quotient = 0, left = 0;
    for (int i = 0; i < 64; ++i) {
        int carry = (int64_t)left < 0;
        left = left << 1 | number >> 63;
        number <<= 1;
        quotient <<= 1;
        if (carry || left >= divisor) {
            left -= divisor;
            quotient |= 1;
        }
    }
    *rest = left;
    return quotient;
}

uint64_t __udivdi3(uint64_t number, uint64_t divisor)
{
    uint64_t rest;
    return divide(number, divisor, &rest);
}

uint64_t __umoddi3(uint64_t number, uint64_t divisor)
{
    uint64_t rest;
    divide(number, divisor, &rest);
    return rest;
}

int64_t __divdi3(int64_t number, int64_t divisor)
{
    uint64_t rest;
    uint64_t quotient = divide(number < 0 ? 0 - (uint64_t)number : (uint64_t)number,
                               divisor < 0 ? 0 - (uint64_t)divisor : (uint64_t)divisor, &rest);
    return (int64_t)((number < 0) != (divisor < 0) ? 0 - quotient : quotient);
}

/* A loop below isn't to become a call to the very function it is in */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize("no-tree-loop-distribute-patterns")
#endif

/* A word anywhere in memory (the CPU's lwl and lwr), and one on a word's boundary */
typedef struct __attribute__((packed, may_alias)) AnyWord {
    uint32_t value;
} AnyWord;
typedef uint32_t __attribute__((may_alias)) Word;

void *memcpy(void *restrict to, const void *restrict from, size_t size)
{
    unsigned char *out = to;
    const unsigned char *in = from;
    if ((((uintptr_t)out | (uintptr_t)in) & 3) == 0) {
        for (; size >= 16; size -= 16, out += 16, in += 16) {
            const Word *source = (const Word *)in;
            Word *target = (Word *)out;
            uint32_t a = source[0], b = source[1], c = source[2], d = source[3];
            target[0] = a, target[1] = b, target[2] = c, target[3] = d;
        }
    }
    for (; size >= 4; size -= 4, out += 4, in += 4)
        ((AnyWord *)out)->value = ((const AnyWord *)in)->value;
    while (size-- > 0)
        *out++ = *in++;
    return to;
}

void *memmove(void *to, const void *from, size_t size)
{
    unsigned char *out = to;
    const unsigned char *in = from;
    if (out <= in || out >= in + size) {
        for (; size >= 4; size -= 4, out += 4, in += 4)
            ((AnyWord *)out)->value = ((const AnyWord *)in)->value;
        while (size-- > 0)
            *out++ = *in++;
        return to;
    }
    /* From the end, as the start of what it writes is what it has yet to read */
    for (; size >= 4; size -= 4)
        ((AnyWord *)(out + size - 4))->value = ((const AnyWord *)(in + size - 4))->value;
    while (size-- > 0)
        out[size] = in[size];
    return to;
}

void *memset(void *to, int value, size_t size)
{
    unsigned char *out = to;
    uint32_t word = (unsigned char)value * 0x01010101u;
    for (; size >= 4; size -= 4, out += 4)
        ((AnyWord *)out)->value = word;
    while (size-- > 0)
        *out++ = (unsigned char)value;
    return to;
}
