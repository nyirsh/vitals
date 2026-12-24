# The PSP build: every module and the app are built in vitals' PSP image, nyirsh/vitals-psp-sdk
# (pspdev's toolchain with what the build adds, for amd64 and arm64: native on either), with the
# repository mounted at /vitals for the shared code. Mbed TLS 4.2 is built first, once for each of libssl's crypto
# variants (below), into build/mbedtls<suffix>; build/mbedtls, the default's, has curl on it too, for
# the app's downloads.
#   make         build/vitals_boot.prx, build/vitals_dns.prx, build/libssl.prx, build/libhttp.prx and build/vitals/ (the app's folder:
#                EBOOT.PBP, its documents and install/, what it installs (tools/stage_install.sh), for
#                ms0:/PSP/GAME/vitals). libssl and libhttp are built at
#                every debug level, as on the other consoles: build/ has level 0's (the release), and
#                build/debug/<level>/ levels 1 and 2's, of the default crypto; build/variants/<variant>/
#                has the other crypto variants' libssl at every level (libssl-<variant>[-debug<level>].prx)
#   make test    the host tests (this machine's compiler)
#   make clean
# libssl's crypto variants, all of which the app carries and can install (its Options' Crypto and Key
# exchange), each on an Mbed TLS built as ../shared/mbedtls/crypto.mk's CRYPTO and PQ build it:
#   variant   CRYPTO  PQ    libssl's file name has "-<variant>" after "libssl"
#   (none)    LITE    OFF   the default; the PSP's LITE also leaves out P-521 and more (vitals-ssl/crypto/psa_lite_config.h)
#   pq        LITE    ON    with TLS 1.3's post-quantum key exchange, X25519MLKEM768
#   full      FULL    OFF
#   full-pq   FULL    ON
# libhttp doesn't link Mbed TLS: it has only its debug levels' builds
# The build image, as published (also ghcr.io/nyirsh/vitals-psp-sdk); IMAGE= for another tag. Pinned to
# a pspdev release, never latest: the default libssl barely takes less memory than Sony's, so another
# compiler can fail the CI's memory check. To move to another, change it here and in ../.gitlab-ci.yml,
# run ../shared/tools/memory_check.py psp after building, and test on a console
IMAGE ?= nyirsh/vitals-psp-sdk:pspdev-v20261203
# DOCKER= runs the build commands right here, as CI does, already in the image
DOCKER = docker run --rm -v $(abspath ..):/vitals -w /vitals/psp $(IMAGE)
MODULES = vitals-boot vitals-dns vitals-ssl vitals-http vitals-app
# libssl's crypto variants besides the default (vitals-ssl's VARIANT), as above
VARIANTS = pq full full-pq

all: image
	$(DOCKER) sh -c 'set -e; \
		for variant in "" $(VARIANTS); do \
			case "$$variant" in full*) crypto="-DVITALS_CIPHERS=FULL -DVITALS_OPTIMIZE=SPEED";; \
				*) crypto="-DVITALS_CIPHERS=LITE -DVITALS_OPTIMIZE=SIZE";; esac; \
			case "$$variant" in *pq) pq=ON;; *) pq=OFF;; esac; \
			dir=build/mbedtls$${variant:+-$$variant}; \
			cmake -S vitals-ssl/crypto -B $$dir -DCMAKE_TOOLCHAIN_FILE=$$PSPDEV/psp/share/pspdev.cmake \
				-DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS=-G0 $$crypto -DVITALS_PQ=$$pq \
				-DCMAKE_AR=$$PSPDEV/bin/psp-gcc-ar -DCMAKE_RANLIB=$$PSPDEV/bin/psp-gcc-ranlib >/dev/null; \
			if [ -z "$$variant" ]; then cmake --build $$dir -j8; \
			else cmake --build $$dir -j8 --target mbedtls mbedx509 tfpsacrypto; fi; \
			for level in 0 1 2; do make -C vitals-ssl DEBUG=$$level VARIANT=$$variant; done; \
		done; \
		make -C vitals-boot; \
		make -C vitals-dns; \
		for level in 0 1 2; do make -C vitals-http DEBUG=$$level; done; \
		sh tools/stage_install.sh; \
		make -C vitals-app'
	mkdir -p build/vitals build/debug/1 build/debug/2
	cp vitals-boot/vitals_boot.prx vitals-dns/vitals_dns.prx vitals-ssl/obj/debug0/libssl.prx vitals-http/obj/debug0/libhttp.prx build/
	for level in 1 2; do cp vitals-ssl/obj/debug$$level/libssl.prx vitals-http/obj/debug$$level/libhttp.prx build/debug/$$level/; done
	for variant in $(VARIANTS); do mkdir -p build/variants/$$variant; \
		cp vitals-ssl/obj/$$variant-debug0/libssl.prx build/variants/$$variant/libssl-$$variant.prx; \
		for level in 1 2; do cp vitals-ssl/obj/$$variant-debug$$level/libssl.prx \
			build/variants/$$variant/libssl-$$variant-debug$$level.prx; done; done
	cp vitals-app/EBOOT.PBP ../CHANGELOG.md ../CREDITS.md ../THIRD_PARTY_NOTICES.md build/vitals/
	@# The third-party notices and the licenses they refer to, as the other apps carry them
	mkdir -p build/vitals/licenses
	cp ../licenses/*.txt build/vitals/licenses/

# The image, pulled when it isn't there yet; none with DOCKER= (CI's)
image:
ifneq ($(DOCKER),)
	@docker image inspect $(IMAGE) >/dev/null 2>&1 || docker pull $(IMAGE)
endif

# The image again, as its tag can be republished
pull:
	docker pull $(IMAGE)

clean: image
	$(DOCKER) sh -c 'for m in $(MODULES); do make -C $$m clean; done'
	rm -rf build

# The host tests, with this machine's compiler: which storage vitals is on and the
# modules' own snprintf, string functions, division and pools' free list (common/tests), and
# the app's PLUGINS.TXT editor (vitals-app/tests). The
# DNS rules' engine is tested with the PS3's (../ps3/tests/host)
test:
	mkdir -p build/tests
	cc -std=gnu11 -Wall -Wextra -Werror -fsanitize=address,undefined -Icommon/include \
		-o build/tests/storage common/tests/test_storage.c
	build/tests/storage
	cc -std=gnu11 -Wall -Wextra -Werror -Wno-format -Wno-format-security -Wno-format-nonliteral -fsanitize=address,undefined \
		-o build/tests/printf_small common/tests/test_printf_small.c
	build/tests/printf_small
	cc -std=gnu11 -Wall -Wextra -Werror -fno-builtin -fsanitize=address,undefined \
		-o build/tests/libc_small common/tests/test_libc_small.c
	build/tests/libc_small
	cc -std=gnu11 -Wall -Wextra -Werror -fsanitize=address,undefined -Icommon/include \
		-o build/tests/pieces common/tests/test_pieces.c
	build/tests/pieces
	cc -std=gnu11 -Wall -Wextra -Werror -fsanitize=address,undefined -Ivitals-app/tests/stubs -Ivitals-app \
		-I../shared/app -Icommon/include -o build/tests/storage_psp vitals-app/tests/test_storage_psp.c vitals-app/storage_psp.c
	build/tests/storage_psp
	cc -std=gnu11 -Wall -Wextra -Werror -fsanitize=address,undefined -Ivitals-app \
		-o build/tests/plugins_txt vitals-app/tests/test_plugins_txt.c vitals-app/plugins_txt.c
	build/tests/plugins_txt
	cc -std=gnu11 -Wall -Wextra -Werror -fsanitize=address,undefined -Ivitals-http/tests/stubs -Ivitals-http/src \
		-I../shared/include -o build/tests/browser vitals-http/tests/test_browser.c vitals-http/src/cookie.c \
		../shared/src/cookie_jar.c ../shared/src/http_date.c \
		vitals-http/src/auth.c vitals-http/src/cache.c vitals-http/src/store.c vitals-http/src/https.c ../shared/src/md5.c
	build/tests/browser

.PHONY: all image pull clean test
