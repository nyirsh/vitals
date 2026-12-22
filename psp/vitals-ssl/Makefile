# vitals-ssl for the PSP: libssl (sceSsl_Module) written anew, the Vita's vitals-ssl on Mbed TLS 4.2
# (../../psv/vitals-ssl/src, compiled as it is) under Sony's PSP exports (src/psp_ssl.c). Mbed TLS
# is built by crypto/CMakeLists.txt into ../build/mbedtls<-variant> first: ../Makefile does both, in
# vitals' pspdev image
# The debug level (make DEBUG=<level>, vitals/log.h): 0 logs nothing, 1 the calls, their results and
# failures, 2 their details too. The crypto variant (make VARIANT=<variant>, ../Makefile's list):
# none (the default, LITE without the post-quantum key exchange), pq, full or full-pq, each on its own
# Mbed TLS, ../build/mbedtls-<variant>. Each builds in its own folder, obj/debug<level> for the
# default and obj/<variant>-debug<level> for the others, its module there
DEBUG ?= 0
ifeq ($(filter 0 1 2,$(DEBUG)),)
$(error DEBUG must be 0, 1 or 2)
endif
VARIANT ?=
ifneq ($(filter-out pq full full-pq,$(VARIANT)),)
$(error VARIANT must be empty, pq, full or full-pq)
endif
LEVEL = obj/$(if $(VARIANT),$(VARIANT)-)debug$(DEBUG)
TARGET = $(LEVEL)/libssl
MBEDTLS = ../build/mbedtls$(if $(VARIANT),-$(VARIANT))
MBEDTLS_SRC = $(MBEDTLS)/_deps/vitals_mbedtls-src
MBEDTLS_LIB = $(MBEDTLS)/_deps/vitals_mbedtls-build
SHARED = ../../shared
VITA_SSL = ../../psv/vitals-ssl

OBJS = $(addprefix $(LEVEL)/,psp_ssl.o platform_psp.o crypto_psp.o assert.o imports.o \
	core.o connection.o certificate.o vitals.o ca_index.o ca_scan.o signature_memo.o session_cache.o \
	pool.o storage.o log.o printf_small.o)
PRX_EXPORTS = exports.exp

BUILD_PRX = 1
PSP_FW_VERSION = 660

# src first, for its vitals_log_sink.h; the PSP's paths and Vita stand-ins before the Vita's headers
INCDIR = src ../common/compat ../common/include crypto $(SHARED)/include $(VITA_SSL)/src $(VITA_SSL)/include \
	$(MBEDTLS_SRC)/include $(MBEDTLS_SRC)/tf-psa-crypto/include $(MBEDTLS_SRC)/tf-psa-crypto/drivers/builtin/include \
	$(MBEDTLS_LIB)/tf-psa-crypto/include ../../psv/common/include
CFLAGS = -Os -G0 -std=gnu11 -Wall -Wextra -Werror -ffunction-sections -fdata-sections \
	-DVITALS_DEBUG=$(DEBUG) -DVITALS_LOG_NAME='"vitals-ssl"' \
	-DMBEDTLS_USER_CONFIG_FILE='"$(abspath $(SHARED)/mbedtls/mbedtls_user_config.h)"' \
	-DTF_PSA_CRYPTO_USER_CONFIG_FILE='"$(abspath $(MBEDTLS)/vitals_psa_config.h)"'
ASFLAGS = $(CFLAGS)
# -flto: Mbed TLS's objects (built with it) optimized with libssl's at the link, where the code
# compiled is Mbed TLS's too: its warnings there (pkparse.c's grp_id, a maybe-uninitialized GCC
# can't see through) don't fail the link, as they don't fail its own build
LDFLAGS = -nostartfiles -flto=auto -Wno-error
MBEDTLS_LIBS = $(MBEDTLS_LIB)/library/libmbedtls.a $(MBEDTLS_LIB)/library/libmbedx509.a \
	$(MBEDTLS_LIB)/tf-psa-crypto/core/libtfpsacrypto.a
LIBS = $(MBEDTLS_LIBS)

PSPSDK = $(shell psp-config --pspsdk-path)
include $(PSPSDK)/lib/build.mak
include ../common/deps.mk

include ../common/prx.mk

# Rebuilt with the crypto options (CIPHERS and the rest: the sizes of some of PSA's structures depend
# on them), which crypto.cmake only rewrites when they change, and relinked with Mbed TLS
$(OBJS): $(MBEDTLS)/vitals_psa_config.h
$(TARGET).elf: $(MBEDTLS_LIBS)

$(LEVEL)/%.o: src/%.c
	@mkdir -p $(LEVEL)
	$(CC) $(CFLAGS) -c -o $@ $<

$(LEVEL)/%.o: src/%.S
	@mkdir -p $(LEVEL)
	$(CC) $(ASFLAGS) -c -o $@ $<

$(LEVEL)/%.o: $(VITA_SSL)/src/%.c
	@mkdir -p $(LEVEL)
	$(CC) $(CFLAGS) -c -o $@ $<

$(LEVEL)/%.o: $(SHARED)/src/%.c
	@mkdir -p $(LEVEL)
	$(CC) $(CFLAGS) -c -o $@ $<

$(LEVEL)/%.o: ../common/src/%.c
	@mkdir -p $(LEVEL)
	$(CC) $(CFLAGS) -c -o $@ $<

clean: clean-obj
clean-obj:
	rm -rf obj src/*.o *.elf *.prx
.PHONY: clean-obj
