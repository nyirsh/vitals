#ifndef VITALS_PSP_PSA_LITE_CONFIG_H
#define VITALS_PSP_PSA_LITE_CONFIG_H
/* What the lite ciphers (CIPHERS=LITE) also leave out on the PSP, after every console's
 * (../../../shared/mbedtls/psa_lite_config.h): libssl loads into the block the system sets aside for
 * Sony's, 0x44000 bytes, which a game's memory already allows for, and anything larger is taken
 * from the game.
 *
 * P-521 (some 7 KB): a server can't ask for it in a handshake, as the client lists its curves. One of
 * Mozilla's roots (Microsec's e-Szigno TLS Root CA 2023) has a P-521 key, so a chain to it doesn't
 * verify, as a server certificate with one of its own wouldn't */
#undef PSA_WANT_ECC_SECP_R1_521
#endif
