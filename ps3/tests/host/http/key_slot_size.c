/* The size of one of PSA's key slots, for the burst test (test_burst.c): its key store grows in slices
 * of 16, 32, 64... slots, each kept until psa_crypto_free. Apart from test_burst.c, as this needs
 * TF-PSA-Crypto's private headers and that one PS3DK's cell/ssl */
#include <stddef.h>

#include "psa_crypto_core.h"

size_t vs_test_key_slot_size(void);

size_t vs_test_key_slot_size(void)
{
	return sizeof(psa_key_slot_t);
}
