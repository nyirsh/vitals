# vitals-http for the PSP: libhttp written anew, HTTP only: its HTTPS is libssl's (tls.c), as
# Sony's libhttp's is, which vitals-ssl (../vitals-ssl) provides. Built in vitals' pspdev image: see
# ../Makefile
# The debug level (make DEBUG=<level>, vitals/log.h): 0 logs nothing, 1 the calls, their results and
# failures, 2 their details too. Each level builds in its own folder, obj/debug<level>, its module
# there
DEBUG ?= 0
ifeq ($(filter 0 1 2,$(DEBUG)),)
$(error DEBUG must be 0, 1 or 2)
endif
LEVEL = obj/debug$(DEBUG)
TARGET = $(LEVEL)/libhttp

OBJS = $(addprefix $(LEVEL)/,http.o cookie.o https.o auth.o cache.o store.o pool.o storage.o net.o tls.o tls_sony.o redirect.o host_map.o redirect_list.o redirect_rules.o cookie_jar.o http_date.o \
	ca_scan.o imports.o log.o printf_small.o libc_small.o)
# tls_sony.c's dates and the stores' time
LIBS = -lpsprtc
PRX_EXPORTS = exports.exp

BUILD_PRX = 1
PSP_FW_VERSION = 660

# src first, for its vitals_log_sink.h
INCDIR = src ../common/compat ../common/include ../../shared/include ../../psv/common/include
CFLAGS = -Os -G0 -std=gnu11 -Wall -Wextra -Werror -ffunction-sections -fdata-sections \
	-DVITALS_DEBUG=$(DEBUG) -DVITALS_LOG_NAME='"vitals-http"'
ASFLAGS = $(CFLAGS)
LDFLAGS = -nostartfiles

PSPSDK = $(shell psp-config --pspsdk-path)
include $(PSPSDK)/lib/build.mak
include ../common/deps.mk
include ../common/prx.mk

$(LEVEL)/%.o: src/%.c
	@mkdir -p $(LEVEL)
	$(CC) $(CFLAGS) -c -o $@ $<

$(LEVEL)/%.o: src/%.S
	@mkdir -p $(LEVEL)
	$(CC) $(ASFLAGS) -c -o $@ $<

$(LEVEL)/%.o: ../common/src/%.c
	@mkdir -p $(LEVEL)
	$(CC) $(CFLAGS) -c -o $@ $<

# The redirect list and the cookie store, shared with the other consoles
$(LEVEL)/%.o: ../../shared/src/%.c
	@mkdir -p $(LEVEL)
	$(CC) $(CFLAGS) -c -o $@ $<

clean: clean-obj
clean-obj:
	rm -rf obj src/*.o *.elf *.prx
.PHONY: clean-obj
