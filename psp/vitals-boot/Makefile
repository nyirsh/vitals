# vitals-boot: the kernel plugin (ARK-5 / ARK-4). Built in the pspdev image: see ../Makefile.
TARGET = vitals_boot
OBJS = main.o

BUILD_PRX = 1
USE_KERNEL_LIBC = 1
USE_KERNEL_LIBS = 1
PSP_FW_VERSION = 660

CFLAGS = -Os -G0 -Wall -Wextra -Werror -fno-pic
LIBS = -lpspsystemctrl_kernel

PSPSDK = $(shell psp-config --pspsdk-path)
include $(PSPSDK)/lib/build.mak
