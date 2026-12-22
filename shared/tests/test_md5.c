/* MD5 (vitals/md5.h): RFC 1321's vectors, and every length around a block's end in one piece and in
 * pieces */

#include "vitals/md5.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    static const char *const vectors[][2] = {
        {"", "d41d8cd98f00b204e9800998ecf8427e"},
        {"a", "0cc175b9c0f1b6a831c399e269772661"},
        {"abc", "900150983cd24fb0d6963f7d28e17f72"},
        {"message digest", "f96b697d7cb7938d525a2f31aaf161d0"},
        {"abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"},
        {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "d174ab98d277d9f5a5611c2c9f419d9f"},
        {"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
         "57edf4a22be3c955ac49da2e2107b67a"},
    };
    unsigned char digest[16], pieces[16];
    char hex[33];
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); ++i) {
        vitals_md5(vectors[i][0], strlen(vectors[i][0]), digest);
        vitals_md5_hex(digest, hex);
        assert(strcmp(hex, vectors[i][1]) == 0);
    }
    /* The digests of 0 to 199 bytes, hashed together: Python's hashlib gives the same */
    unsigned char data[200], all[200 * 16];
    for (size_t i = 0; i < sizeof(data); ++i)
        data[i] = (unsigned char)(i * 7 + 3);
    for (size_t size = 0; size < sizeof(data); ++size) {
        vitals_md5(data, size, digest);
        memcpy(all + size * 16, digest, 16);
        for (size_t step = 1; step < 70; step += 11) {
            VitalsMd5 md5;
            vitals_md5_init(&md5);
            for (size_t at = 0; at < size; at += step)
                vitals_md5_update(&md5, data + at, size - at < step ? size - at : step);
            vitals_md5_finish(&md5, pieces);
            assert(memcmp(digest, pieces, 16) == 0);
        }
    }
    vitals_md5(all, sizeof(all), digest);
    vitals_md5_hex(digest, hex);
    assert(strcmp(hex, "ae04544ff84793b0d135abf0525f8774") == 0);
    puts("md5: PASS");
    return 0;
}
