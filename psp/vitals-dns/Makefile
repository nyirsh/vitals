# vitals_dns.prx: the user half of the DNS rules (main.c), which vitals-boot loads. Built in the
# pspdev image from ../Makefile
TARGET = vitals_dns
OBJS = main.o imports.o

BUILD_PRX = 1
PRX_EXPORTS = exports.exp
PSP_FW_VERSION = 660
# Nothing from the C library: just the network's and vitals-boot's calls
USE_PSPSDK_LIBC = 1
CFLAGS = -Os -G0 -Wall -Wextra -Werror
LDFLAGS = -nostartfiles
LIBS = -lpspnet_inet

PSPSDK = $(shell psp-config --pspsdk-path)
include $(PSPSDK)/lib/build.mak
include ../common/deps.mk
