# The vitals app for the PSP (EBOOT.PBP): the shared app (../../shared/app) over the PSP's glue.
# Built in the pspdev image from ../Makefile, with the repository at /vitals
SHARED = ../../shared
VITALS_VERSION := $(shell cat ../../VERSION)

TARGET = vitals
PSP_EBOOT_TITLE = vitals $(VITALS_VERSION)
# The XMB's icon and background, drawn with the other apps' art by ../../shared/tools/make_app_art.py
# (make art at the top)
PSP_EBOOT_ICON = assets/ICON0.PNG
PSP_EBOOT_PIC1 = assets/PIC1.PNG
BUILD_PRX = 1
PSP_FW_VERSION = 660

APP_OBJS = app ui font model changelog switches check_run check_service check_report check_save check_http \
	check_judge console_switches input \
	release_version release_check release_fetch installed module_memory app_log ca_update download
SRC_OBJS = host_map redirect_list store_certs
PSP_OBJS = main platform_psp files_psp storage_psp font_psp app_log_psp console_psp install_psp plugins_txt http network_dialog_psp check \
	check_model crypto_psp
OBJS = $(addprefix obj/,$(addsuffix .o,$(PSP_OBJS) $(APP_OBJS) $(SRC_OBJS))) obj/font_data.o obj/imports.o

# curl and Mbed TLS: built by ../vitals-ssl/crypto into ../build/mbedtls (../Makefile), the same Mbed
# TLS as vitals' libssl, with its PSP glue (crypto_psp.c: entropy, time, mutexes)
MBEDTLS = ../build/mbedtls
MBEDTLS_SRC = $(MBEDTLS)/_deps/vitals_mbedtls-src
MBEDTLS_LIB = $(MBEDTLS)/_deps/vitals_mbedtls-build
CURL = $(MBEDTLS)/_deps/vitals_curl
VITA_SSL = ../../psv/vitals-ssl
INCDIR = . obj $(SHARED)/app $(SHARED)/include ../common/include $(PSPDEV)/psp/include/freetype2 $(CURL)-src/include \
	../vitals-ssl/crypto $(VITA_SSL)/src $(MBEDTLS_SRC)/include $(MBEDTLS_SRC)/tf-psa-crypto/include \
	$(MBEDTLS_SRC)/tf-psa-crypto/drivers/builtin/include $(MBEDTLS_LIB)/tf-psa-crypto/include
CFLAGS = -O2 -G0 -std=gnu11 -Wall -Wextra -Werror -DVITALS_VERSION='"$(VITALS_VERSION)"' \
	-DVITALS_LOG_NAME='"vitals-app"' -DVITALS_LOG_APP -DCURL_STATICLIB \
	-DMBEDTLS_USER_CONFIG_FILE='"$(abspath $(SHARED)/mbedtls/mbedtls_user_config.h)"' \
	-DTF_PSA_CRYPTO_USER_CONFIG_FILE='"$(abspath $(MBEDTLS)/vitals_psa_config.h)"'
LDFLAGS = -flto=auto -Wno-error
# The stubs of each system library must be linked in one place: the C library's specs link
# libpsputility, libpsprtc, libpspnet_inet and libpspnet_resolver last, and build.mak libpspnet and
# libpspnet_apctl, so they aren't named here
LIBS = $(CURL)-build/lib/libcurl.a $(MBEDTLS_LIB)/library/libmbedtls.a $(MBEDTLS_LIB)/library/libmbedx509.a \
	$(MBEDTLS_LIB)/tf-psa-crypto/core/libtfpsacrypto.a -lfreetype -lpng -lz -lbz2 -lm -lpspgu -lpsphttp -lpspssl -lpsppower -lpspwlan
EXTRA_TARGETS = EBOOT.PBP

PSPSDK = $(shell psp-config --pspsdk-path)
include $(PSPSDK)/lib/build.mak
include ../common/deps.mk

obj/%.o: %.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

# What the installer copies (install_psp.c), staged by ../Makefile in the app's install/ folder, and
# each file's size, which it checks them against before changing anything (tools/app_files.sh)
STAGING ?= ../build/vitals/install
# libssl of every crypto variant (../Makefile's) at every debug level, libhttp at every level
LIBSSL_BUILDS = libssl.prx libssl-debug1.prx libssl-debug2.prx libssl-pq.prx libssl-pq-debug1.prx \
	libssl-pq-debug2.prx libssl-full.prx libssl-full-debug1.prx libssl-full-debug2.prx libssl-full-pq.prx \
	libssl-full-pq-debug1.prx libssl-full-pq-debug2.prx
APP_INSTALL_FILES = vitals_boot.prx vitals_dns.prx $(LIBSSL_BUILDS) libhttp.prx libhttp-debug1.prx \
	libhttp-debug2.prx sony-certs.pem mozilla-certs.pem redirects.txt dns.txt
obj/app_files.h: $(addprefix $(STAGING)/,$(APP_INSTALL_FILES)) ../tools/app_files.sh
	@mkdir -p obj
	sh ../tools/app_files.sh $(STAGING) $(APP_INSTALL_FILES) > $@

# How much memory each libssl and libhttp build takes once loaded, for the Options
# (../../shared/tools/module_memory.py)
MEMORY_BUILDS = $(LIBSSL_BUILDS) libhttp.prx libhttp-debug1.prx libhttp-debug2.prx
obj/module_memory_table.h: $(addprefix $(STAGING)/,$(MEMORY_BUILDS)) $(SHARED)/tools/module_memory.py
	@mkdir -p obj
	python3 $(SHARED)/tools/module_memory.py --out $@ $(foreach b,$(MEMORY_BUILDS),$(b)=$(STAGING)/$(b))
	@# The script leaves an unchanged table as it was: newer than its builds now, so it isn't redone
	@touch $@

obj/install_psp.o: obj/app_files.h obj/module_memory_table.h

# The version is built into the objects and the EBOOT's title: a new one rebuilds them
$(OBJS) PARAM.SFO: ../../VERSION

obj/%.o: %.S
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

obj/%.o: $(SHARED)/app/%.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

obj/%.o: ../vitals-ssl/src/%.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

obj/%.o: $(SHARED)/src/%.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

# The font, built in: made aside and moved into place, each step only after the one before, so a failure
# (no xxd in the image, say) stops the build and leaves nothing
obj/font_data.c: $(SHARED)/assets/fonts/Aileron-Regular.otf Makefile
	@mkdir -p obj
	{ echo 'const unsigned char vitals_font[] = {' && xxd -i < $< && echo '};' && \
	  echo 'const unsigned int vitals_font_size = sizeof(vitals_font);'; } > $@.new
	mv $@.new $@

obj/font_data.o: obj/font_data.c
	$(CC) -O2 -G0 -c -o $@ $<

clean: clean-obj
clean-obj:
	rm -rf obj
.PHONY: clean-obj
