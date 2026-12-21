# The vitals app for the PSP (EBOOT.PBP): the shared app (../../shared/app) over the PSP's glue.
# Built in the pspdev image from ../Makefile, with the repository at /vitals
SHARED = ../../shared
VITALS_VERSION := $(shell cat ../../VERSION)

TARGET = vitals
PSP_EBOOT_TITLE = vitals $(VITALS_VERSION) (test build)
BUILD_PRX = 1
PSP_FW_VERSION = 660

APP_OBJS = app ui font model changelog switches check_run check_service check_report input \
	release_version release_check release_fetch installed app_log
SRC_OBJS = host_map redirect_list store_certs
PSP_OBJS = main platform_psp files_psp font_psp app_log_psp console_psp install_psp plugins_txt download_psp http check \
	check_model
OBJS = $(addprefix obj/,$(addsuffix .o,$(PSP_OBJS) $(APP_OBJS) $(SRC_OBJS))) obj/font_data.o obj/imports.o

INCDIR = . obj $(SHARED)/app $(SHARED)/include $(PSPDEV)/psp/include/freetype2
CFLAGS = -O2 -G0 -std=gnu11 -Wall -Wextra -Werror -DVITALS_VERSION='"$(VITALS_VERSION)"' \
	-DVITALS_LOG_NAME='"vitals-app"' -DVITALS_LOG_APP
# The stubs of each system library must be linked in one place: the C library's specs link
# libpsputility, libpsprtc, libpspnet_inet and libpspnet_resolver last, and build.mak libpspnet and
# libpspnet_apctl, so they aren't named here
LIBS = -lfreetype -lpng -lz -lbz2 -lm -lpsphttp -lpspssl -lpsppower
EXTRA_TARGETS = EBOOT.PBP

PSPSDK = $(shell psp-config --pspsdk-path)
include $(PSPSDK)/lib/build.mak

obj/%.o: %.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

# What the installer copies (install_psp.c), staged by ../Makefile in the app's install/ folder, and
# each file's size, which it checks them against before changing anything (tools/app_files.sh)
STAGING ?= ../build/vitals/install
APP_INSTALL_FILES = vitals_boot.prx vitals_dns.prx libssl.prx libhttp.prx libssl-debug1.prx libhttp-debug1.prx \
	libssl-debug2.prx libhttp-debug2.prx sony-certs.pem mozilla-certs.pem redirects.txt dns.txt
obj/app_files.h: $(addprefix $(STAGING)/,$(APP_INSTALL_FILES)) ../tools/app_files.sh
	@mkdir -p obj
	sh ../tools/app_files.sh $(STAGING) $(APP_INSTALL_FILES) > $@

obj/install_psp.o: obj/app_files.h

obj/%.o: %.S
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

obj/%.o: $(SHARED)/app/%.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

obj/%.o: $(SHARED)/src/%.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

# The font, built in
obj/font_data.c: $(SHARED)/assets/fonts/Aileron-Regular.otf
	@mkdir -p obj
	{ echo 'const unsigned char vitals_font[] = {'; xxd -i < $<; echo '};'; \
	  echo 'const unsigned int vitals_font_size = sizeof(vitals_font);'; } > $@

obj/font_data.o: obj/font_data.c
	$(CC) -O2 -G0 -c -o $@ $<

clean: clean-obj
clean-obj:
	rm -rf obj
.PHONY: clean-obj
