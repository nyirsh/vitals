# How Mbed TLS is built, both consoles' Makefiles (crypto.cmake, next to this file, does it):
#   CRYPTO=LITE (the default) or FULL sets both of these, each of which can also be given on its own
#   CIPHERS=LITE leaves out the crypto no console client needs (psa_lite_config.h); FULL keeps it all
#   OPTIMIZE=SIZE builds the crypto with -Os but for its hot paths (as fast as SPEED, smaller);
#   SPEED builds it all with -O2
# CRYPTO=LITE is CIPHERS=LITE OPTIMIZE=SIZE; CRYPTO=FULL is CIPHERS=FULL OPTIMIZE=SPEED, as before
#   PQ=ON builds in TLS 1.3's post-quantum key exchange (X25519MLKEM768, offered first; ML-KEM-768
#   from mlkem-native), on either CRYPTO; OFF (the default) leaves it out
CRYPTO ?= LITE
CIPHERS ?= $(CRYPTO)
OPTIMIZE ?= $(if $(filter FULL,$(CRYPTO)),SPEED,SIZE)
ifeq ($(filter LITE FULL,$(CRYPTO)),)
$(error CRYPTO must be LITE or FULL)
endif
ifeq ($(filter LITE FULL,$(CIPHERS)),)
$(error CIPHERS must be LITE or FULL)
endif
ifeq ($(filter SIZE SPEED,$(OPTIMIZE)),)
$(error OPTIMIZE must be SIZE or SPEED)
endif
PQ ?= OFF
ifeq ($(filter ON OFF,$(PQ)),)
$(error PQ must be ON or OFF)
endif
# For CMake, and for a make that runs where these aren't inherited (in a Docker image)
CRYPTO_CMAKE = -DVITALS_CIPHERS=$(CIPHERS) -DVITALS_OPTIMIZE=$(OPTIMIZE) -DVITALS_PQ=$(PQ)
CRYPTO_MAKE = CIPHERS=$(CIPHERS) OPTIMIZE=$(OPTIMIZE) PQ=$(PQ)
