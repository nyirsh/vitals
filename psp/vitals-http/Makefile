# vitals-http for the PSP: libhttp written anew, with Mbed TLS 4.2 (built by crypto/CMakeLists.txt
# into ../build/mbedtls first: ../Makefile does both). Built in vitals' pspdev image: see ../Makefile
TARGET = libhttp
MBEDTLS = ../build/mbedtls
MBEDTLS_SRC = $(MBEDTLS)/_deps/vitals_mbedtls-src
MBEDTLS_LIB = $(MBEDTLS)/_deps/vitals_mbedtls-build
SHARED = ../../shared
# The Vita's CA index, plain C on Mbed TLS (compat/ maps its few Vita calls to the PSP's)
VITA_SSL = ../../psv/vitals-ssl/src

OBJS = src/http.o src/pool.o src/log.o src/crypto_psp.o src/net.o src/tls.o src/imports.o \
	obj/ca_index.o obj/ca_scan.o
PRX_EXPORTS = exports.exp

BUILD_PRX = 1
PSP_FW_VERSION = 660

# src first, for its vitals_log_sink.h; the Vita's common headers last, for vitals/ca_store.h
INCDIR = src compat crypto $(SHARED)/include $(VITA_SSL) $(MBEDTLS_SRC)/include \
	$(MBEDTLS_SRC)/tf-psa-crypto/include $(MBEDTLS_SRC)/tf-psa-crypto/drivers/builtin/include \
	$(MBEDTLS_LIB)/tf-psa-crypto/include ../../psv/common/include
CFLAGS = -Os -G0 -std=gnu11 -Wall -Wextra -Werror -ffunction-sections -fdata-sections \
	-DVITALS_DEBUG=2 -DVITALS_LOG_NAME='"vitals-http"' \
	-DMBEDTLS_USER_CONFIG_FILE='"$(abspath $(SHARED)/mbedtls/mbedtls_user_config.h)"' \
	-DTF_PSA_CRYPTO_USER_CONFIG_FILE='"$(abspath $(MBEDTLS)/vitals_psa_config.h)"'
ASFLAGS = $(CFLAGS)
# No --gc-sections: pspsdk's linkfile.prx doesn't KEEP .lib.ent, so the exports (and all behind them) would go
LDFLAGS = -nostartfiles
LIBS = $(MBEDTLS_LIB)/library/libmbedtls.a $(MBEDTLS_LIB)/library/libmbedx509.a \
	$(MBEDTLS_LIB)/tf-psa-crypto/core/libtfpsacrypto.a

PSPSDK = $(shell psp-config --pspsdk-path)
include $(PSPSDK)/lib/build.mak

obj/%.o: $(VITA_SSL)/%.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

obj/%.o: $(SHARED)/src/%.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

clean: clean-obj
clean-obj:
	rm -rf obj src/*.o
.PHONY: clean-obj
