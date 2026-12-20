# The PSP build: every module and the app are built in vitals' pspdev image (docker/Dockerfile:
# pspdev's, with GNU patch for Mbed TLS's patches; amd64 only), with the repository mounted at
# /vitals for the shared code. Mbed TLS 4.2 is built first, into build/mbedtls, for vitals-ssl (and vitals-http, until it is HTTP only).
#   make         build/vitals_boot.prx, build/libssl.prx, build/libhttp.prx and build/vitals/ (the app's folder:
#                EBOOT.PBP and its documents, for ms0:/PSP/GAME/vitals)
#   make clean
IMAGE ?= vitals-pspdev
DOCKER = docker run --rm --platform linux/amd64 -v $(abspath ..):/vitals -w /vitals/psp $(IMAGE)
MODULES = vitals-boot vitals-ssl vitals-http vitals-app

all: image
	$(DOCKER) sh -c 'set -e; \
		cmake -S vitals-ssl/crypto -B build/mbedtls -DCMAKE_TOOLCHAIN_FILE=$$PSPDEV/psp/share/pspdev.cmake \
			-DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS=-G0 \
			-DCMAKE_AR=$$PSPDEV/bin/psp-gcc-ar -DCMAKE_RANLIB=$$PSPDEV/bin/psp-gcc-ranlib >/dev/null; \
		cmake --build build/mbedtls -j8; \
		for m in $(MODULES); do make -C $$m; done'
	mkdir -p build/vitals
	cp vitals-boot/vitals_boot.prx vitals-ssl/libssl.prx vitals-http/libhttp.prx build/
	cp vitals-app/EBOOT.PBP ../CHANGELOG.md ../CREDITS.md build/vitals/

# The image, when it isn't there yet
image:
	@docker image inspect $(IMAGE) >/dev/null 2>&1 || docker build --platform linux/amd64 -t $(IMAGE) docker

clean: image
	$(DOCKER) sh -c 'for m in $(MODULES); do make -C $$m clean; done'
	rm -rf build

.PHONY: all image clean
