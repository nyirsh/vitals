# vitals-boot: the kernel plugin (ARK-5 / ARK-4). Built in the pspdev image: see ../Makefile.
TARGET = vitals_boot
SHARED = ../../shared
# The DNS rules (dns.c) on the engine and parser the Vita and the PS3 apply them with
OBJS = main.o dns.o obj/dns_rules.o obj/dns_message.o obj/host_map.o obj/redirect_list.o
INCDIR = $(SHARED)/dns $(SHARED)/include ../common/include
PRX_EXPORTS = exports.exp

BUILD_PRX = 1
USE_KERNEL_LIBC = 1
USE_KERNEL_LIBS = 1
PSP_FW_VERSION = 660

CFLAGS = -Os -G0 -Wall -Wextra -Werror -fno-pic
LIBS = -lpspsystemctrl_kernel

PSPSDK = $(shell psp-config --pspsdk-path)
include $(PSPSDK)/lib/build.mak
include ../common/deps.mk

obj/%.o: $(SHARED)/dns/%.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<

obj/%.o: $(SHARED)/src/%.c
	@mkdir -p obj
	$(CC) $(CFLAGS) -c -o $@ $<
