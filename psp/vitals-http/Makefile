# vitals-http for the PSP: libhttp written anew, HTTP only: its HTTPS is libssl's (tls.c), as
# Sony's libhttp's is, which vitals-ssl (../vitals-ssl) provides. Built in vitals' pspdev image: see
# ../Makefile
TARGET = libhttp

OBJS = src/http.o src/pool.o src/log.o src/net.o src/tls.o src/imports.o
PRX_EXPORTS = exports.exp

BUILD_PRX = 1
PSP_FW_VERSION = 660

# src first, for its vitals_log_sink.h
INCDIR = src ../common/compat ../common/include ../../shared/include ../../psv/common/include
CFLAGS = -Os -G0 -std=gnu11 -Wall -Wextra -Werror -ffunction-sections -fdata-sections \
	-DVITALS_DEBUG=2 -DVITALS_LOG_NAME='"vitals-http"'
ASFLAGS = $(CFLAGS)
# No --gc-sections: pspsdk's linkfile.prx doesn't KEEP .lib.ent, so the exports (and all behind them) would go
LDFLAGS = -nostartfiles

PSPSDK = $(shell psp-config --pspsdk-path)
include $(PSPSDK)/lib/build.mak

clean: clean-obj
clean-obj:
	rm -rf obj src/*.o
.PHONY: clean-obj
