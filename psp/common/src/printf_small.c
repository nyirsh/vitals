/* snprintf and vsnprintf of vitals' own, which a module's link takes before libc.a's: newlib's
 * carry floating point (some 30 KiB, which a game pays for in its memory), and its integer-only
 * formatter still some 8 KiB, with its locale and 64-bit division. What C's do, but for what
 * nothing here prints: floating point, wide characters and %n, whose letter is printed as it is.
 * Tested against the host's own (../tests/test_printf_small.c) */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct Output {
    char *buffer;
    size_t size;
    size_t length; /* what the whole text takes, as the result says, past size too */
} Output;

static void put(Output *out, char c)
{
    if (out->length + 1 < out->size)
        out->buffer[out->length] = c;
    ++out->length;
}

static void fill(Output *out, char c, int count)
{
    while (count-- > 0)
        put(out, c);
}

/* value's digits, ending at end: where they start; none for 0. The division goes 16 bits at a time,
 * so libgcc's 64-bit one isn't linked for it */
static const char *digits_of(uint64_t value, unsigned int base, char letters, char *end)
{
    while (value != 0) {
        uint64_t quotient = 0;
        unsigned int rest = 0;
        for (int shift = 48; shift >= 0; shift -= 16) {
            rest = rest << 16 | (unsigned int)(value >> shift & 0xFFFF);
            quotient = quotient << 16 | rest / base;
            rest %= base;
        }
        *--end = (char)(rest < 10 ? '0' + rest : letters + rest - 10);
        value = quotient;
    }
    return end;
}

static const char *number(const char *at, int *value)
{
    *value = 0;
    while (*at >= '0' && *at <= '9')
        *value = *value * 10 + (*at++ - '0');
    return at;
}

int vsnprintf(char *buffer, size_t size, const char *format, va_list arguments)
{
    Output out = {buffer, size, 0};
    for (const char *at = format; *at != '\0'; ++at) {
        if (*at != '%') {
            put(&out, *at);
            continue;
        }
        int left = 0, zero = 0, alternate = 0, width = 0, precision = -1;
        char sign = '\0';
        for (;;) {
            char flag = *++at;
            if (flag == '-')
                left = 1;
            else if (flag == '0')
                zero = 1;
            else if (flag == '#')
                alternate = 1;
            else if (flag == '+' || (flag == ' ' && sign == '\0'))
                sign = flag;
            else if (flag != ' ')
                break;
        }
        if (*at == '*') {
            width = va_arg(arguments, int);
            if (width < 0) {
                left = 1;
                width = -width;
            }
            ++at;
        } else {
            at = number(at, &width);
        }
        if (*at == '.') {
            if (*++at == '*') {
                precision = va_arg(arguments, int); /* a negative one is none */
                ++at;
            } else {
                at = number(at, &precision);
            }
        }
        int longs = 0, shorts = 0;
        for (;; ++at) {
            if (*at == 'l')
                ++longs;
            else if (*at == 'h')
                ++shorts;
            else if (*at == 'j')
                longs = 2;
            else if (*at == 'z' || *at == 't')
                longs = sizeof(size_t) > sizeof(long) ? 2 : 1;
            else
                break;
        }

        char text[24], prefix[3];
        const char *body = text;
        int length = 1, prefixed = 0, zeros = 0;
        unsigned int base = 0;
        char type = *at;
        switch (type) {
        case '\0':
            --at; /* a lone % at the end: the loop's end sees it */
            continue;
        case 's':
            body = va_arg(arguments, const char *);
            if (body == NULL)
                body = "(null)";
            for (length = 0; (precision < 0 || length < precision) && body[length] != '\0';)
                ++length;
            break;
        case 'c':
            text[0] = (char)va_arg(arguments, int);
            break;
        case 'd':
        case 'i':
        case 'u':
            base = 10;
            break;
        case 'o':
            base = 8;
            break;
        case 'x':
        case 'X':
        case 'p':
            base = 16;
            break;
        default:
            text[0] = type;
            break;
        }
        if (base != 0) {
            uint64_t value;
            if (type == 'p') {
                value = (uintptr_t)va_arg(arguments, void *);
                alternate = 1;
                sign = '\0';
            } else if (type == 'd' || type == 'i') {
                int64_t given = longs > 1   ? va_arg(arguments, long long)
                                : longs > 0 ? va_arg(arguments, long)
                                            : va_arg(arguments, int);
                if (shorts > 0)
                    given = shorts > 1 ? (signed char)given : (short)given;
                if (given < 0)
                    sign = '-';
                value = given < 0 ? 0 - (uint64_t)given : (uint64_t)given;
            } else {
                value = longs > 1   ? va_arg(arguments, unsigned long long)
                        : longs > 0 ? va_arg(arguments, unsigned long)
                                    : va_arg(arguments, unsigned int);
                if (shorts > 0)
                    value = shorts > 1 ? (unsigned char)value : (unsigned short)value;
                sign = '\0';
            }
            if (sign != '\0')
                prefix[prefixed++] = sign;
            if (base == 16 && alternate && (value != 0 || type == 'p')) {
                prefix[prefixed++] = '0';
                prefix[prefixed++] = type == 'X' ? 'X' : 'x';
            }
            body = digits_of(value, base, type == 'X' ? 'A' : 'a', text + sizeof(text));
            length = (int)(text + sizeof(text) - body);
            zeros = (precision < 0 ? 1 : precision) - length;
            if (base == 8 && alternate && zeros < 1)
                zeros = 1;
            if (zeros < 0)
                zeros = 0;
            if (zero && !left && precision < 0 && width > prefixed + zeros + length)
                zeros = width - prefixed - length;
        }
        int padding = width - prefixed - zeros - length;
        if (!left)
            fill(&out, ' ', padding);
        for (int i = 0; i < prefixed; ++i)
            put(&out, prefix[i]);
        fill(&out, '0', zeros);
        for (int i = 0; i < length; ++i)
            put(&out, body[i]);
        if (left)
            fill(&out, ' ', padding);
    }
    if (size > 0)
        buffer[out.length < size ? out.length : size - 1] = '\0';
    return (int)out.length;
}

int snprintf(char *buffer, size_t size, const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    int result = vsnprintf(buffer, size, format, arguments);
    va_end(arguments);
    return result;
}
