# vitals-ssl for the PSP: libssl (sceSsl_Module) written anew, the Vita's vitals-ssl on Mbed TLS 4.2
# (../../psv/vitals-ssl/src, compiled as it is) under Sony's PSP exports (src/psp_ssl.c). Mbed TLS
# is built by crypto/CMakeLists.txt into ../build/mbedtls first: ../Makefile does both, in vitals'
# pspdev image
TARGET = libssl
MBEDTLS = ../build/mbedtls
MBEDTLS_SRC = $(MBEDTLS)/_deps/vitals_mbedtls-src
MBEDTLS_LIB = $(MBEDTLS)/_deps/vitals_mbedtls-build
SHARED = ../../shared
VITA_SSL = ../../psv/vitals-ssl

OBJS = src/psp_ssl.o src/platform_psp.o src/crypto_psp.o src/assert.o src/imports.o \
	obj/core.o obj/connection.o obj/certificate.o obj/vitals.o obj/ca_index.o \
	obj/ca_scan.o obj/signature_memo.o obj/session_cache.o obj/pool.o obj/log.o obj/printf_small.o
PRX_EXPORTS = exports.exp

BUILD_PRX = 1
PSP_FW_VERSION = 660

# src first, for its vitals_log_sink.h; the PSP's paths and Vita stand-ins before the Vita's headers
INCDIR = src ../common/compat ../common/include crypto $(SHARED)/include $(VITA_SSL)/src $(VITA_SSL)/include \
	$(MBEDTLS_SRC)/include $(MBEDTLS_SRC)/tf-psa-crypto/include $(MBEDTLS_SRC)/tf-psa-crypto/drivers/builtin/include \
	$(MBEDTLS_LIB)/tf-psa-crypto/include ../../psv/common/include
CFLAGS = -Os -G0 -std=gnu11 -Wall -Wextra -Werror -ffunction-sections -fdata-sections \
	-DVITALS_DEBUG=2 -DVITALS_LOG_NAME='"vitals-ssl"' \
	-DMBEDTLS_USER_CONFIG_FILE='"$(abspath $(SHARED)/mbedtls/mbedtls_user_config.h)"' \
	-DTF_PSA_CRYPTO_USER_CONFIG_FILE='"$(abspath $(MBEDTLS)/vitals_psa_config.h)"'
ASFLAGS = $(CFLAGS)
# -flto: Mbed TLS's objects (built with it) optimized with libssl's at the link, where the code
# compiled is Mbed TLS's too: its warnings there (pkparse.c's grp_id, a maybe-uninitialized GCC
# can't see through) don't fail the link, as they don't fail its own build
LDFLAGS = -nostartfiles -flto=auto -Wno-error
LIBS = $(MBEDTLS_LIB)/library/libmbedtls.a $(MBEDTLS_LIB)/library/libmbedx509.a \
	$(MBEDTLS_LIB)/tf-psa-crypto/core/libtfpsacrypto.a

PSPSDK = $(shell psp-config --pspsdk-path)
include $(PSPSDK)/lib/build.mak

include ../common/prx.mk

obj/%.o: $(VITA_SSL)/src/%.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

obj/%.o: $(SHARED)/src/%.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

obj/%.o: ../common/src/%.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

clean: clean-obj
clean-obj:
	rm -rf obj src/*.o
.PHONY: clean-obj
