# vitals-ps3's builds, as the Vita's vitals Makefile has them; everything is built in build/, the
# console modules in the vitals-ps3-sdk Docker image, nyirsh/vitals-ps3-sdk from Docker Hub (docker
# pulls it the first time; make pull gets it again; github.com/nyirsh/vitals-ps3-sdk builds it)
#   make                    everything: the vitals app with all it carries (make app), as the Vita's
#   make ssl [DEBUG=N] [CRYPTO=FULL] [PQ=ON]
#                           only libssl (build/vitals-ssl, or -debugN: 1 the calls, the CA store, each
#                           handshake's result, why a chain was refused, the server's alerts; 2 also
#                           which CA the chain comes from, every read and write, the pool and the HTTP
#                           headers that go by, secrets as their length); CRYPTO=FULL and PQ=ON
#                           builds go in their own folders, build/vitals-ssl-full-pq-debugN and the like
#                           (the suffix -full, -pq or -full-pq before the debug level's)
#   make http [DEBUG=N] [USER_AGENT=...]   vitals' libhttp (build/vitals-http, or -debugN: 1 calls
#                           and handshakes, 2 also sockets, cookies, reads and header values, secrets as
#                           their length); USER_AGENT replaces "libhttp/4.9.3-000 (CellOS)" in the
#                           default agent, as the Vita's (useragent.txt on the console overrides it)
#   make plugin [DEBUG=N] [XMB=1|dry]
#                           the boot plugin (build/vitals-boot, or -debugN: 1 what happened at boot,
#                           2 also addresses, codes and times); XMB=1 builds in vitals' TLS for the
#                           XMB itself: vitals' libssl and libhttp written over the XMB's own SSL-C
#                           and libhttp from system/xmb_image.bin (make xmb-image, made first; -xmb),
#                           XMB=dry all but the writing (-xmb-dry-run); the app carries the XMB=1
#                           builds
#   make dns-plugin [DEBUG=N]   vitals' DNS kernel plugin, build/vitals-dns/vitals_dns.bin (the raw
#                           image Cobra loads, checked to be the same wherever it's linked), or
#                           -debugN's (1 what it did, 2 also where it is)
#   make http-probe         the libhttp probe (build/http-probe); tools/http_probe.sh runs it in RPCS3
#   make app [SIGNED=1]     the vitals app, build/vitals-app/vitals-app.pkg: the three debug levels'
#                           builds of libhttp, the boot plugin (XMB=1) and the DNS kernel plugin, and of
#                           libssl each of its four crypto builds at each level (Lite or Full, classic
#                           or post-quantum key exchange: twelve) with an XMB image each, Mozilla's CA
#                           bundle, the example redirects.txt and dns.txt and the changelog inside. The
#                           app's Options pick the debug level, Crypto (Lite, Full) and Key exchange
#                           (Classic, Post-quantum); Lite and Classic are the defaults
#   make update-certs       refreshes both apps' Mozilla CA bundle (shared/assets/) from curl, checked
#                           against curl's SHA-256; review and commit the result
#   make preview            the app's screens drawn on this Mac with made-up data (build/preview/), at
#                           720, 1080 and the Vita's 960x544
#   make test               the host tests (this machine's compiler, Python 3 and openssl): libssl's,
#                           the libhttp probe against vitals' libhttp and libssl (PS3DK's cell/http
#                           and cell/ssl headers copied out of the SDK image first), the app's
#                           (vitals-app/tests)
#   make xmb-image [DEBUG=N] [CRYPTO=FULL] [PQ=ON]   libssl and libhttp as one image for the XMB's own
#                           code (build/xmb_image.bin, or with libssl's suffix: xmb_image-pq-debug1.bin);
#                           none for a libssl too big for the XMB's block (Full but at debug level 0 with the classic key exchange)
#   make rpcs3 APP=<app.elf> [DEBUG=N] [SECONDS=60]   runs the app in RPCS3 with that libssl in Sony's place
#   make install [DEBUG=N] [CRYPTO=FULL] [PQ=ON] [SIGNED=1]   puts that libssl and libhttp, the boot plugin (XMB=1) and its XMB image, the DNS
#                           kernel plugin, Mozilla's CA bundle and the example lists on the console
#                           (tools/ps3_comms.py); not SIGNED=1 on a console: the PlayStation Store
#                           app hangs on a black screen loading the real-signed libssl and libhttp
#   make uninstall, make reboot, make log, make status   tools/ps3_comms.py's
#   make app-log            fetches the app's own log (vitals-app.log) into ../fetched/ps3/
#   make fetch              the logs and the app's test reports, into ../fetched/ps3/
#   make upload-app [SIGNED=1]   builds the app and puts it in the console's /dev_hdd0/packages/
#   make pull               pulls the build image again (IMAGE below), as its tag can be republished
#   make editor             VS Code's navigation and errors with the image's headers (after make)
# CRYPTO=FULL (any of these) builds Mbed TLS's full crypto set at -O2, as before; LITE, the default,
# leaves out what no console client needs and builds it smaller; CIPHERS=LITE|FULL and OPTIMIZE=SIZE|SPEED
# set each half on its own (../shared/mbedtls/crypto.mk); PQ=ON builds in TLS 1.3's post-quantum key
# exchange (X25519MLKEM768, offered first), OFF the default. They make libssl's builds (make app builds
# them all) and the app's own Mbed TLS
# The console is PS3_HOST in the repository's .env (cp ../.env.example ../.env), or make's or the environment's PS3_HOST

DEBUG ?= 0
SIGNED ?= 0
USER_AGENT ?= libhttp/4.9.3-000 (CellOS)
SECONDS ?= 60
# The build image, as published (also ghcr.io/nyirsh/vitals-ps3-sdk); IMAGE= for another tag. Pinned to
# a PS3DK release, never latest: a newer PS3DK can break the modules without failing their build. To
# move to another, change it here, in ../.gitlab-ci.yml and in tools/ps3_disasm.py, then test on a console
IMAGE ?= nyirsh/vitals-ps3-sdk:ps3dk-v0.39.0

ifneq ($(filter rpcs3,$(MAKECMDGOALS)),)
ifeq ($(APP),)
$(error make rpcs3 APP=<app.elf>: the app to run)
endif
endif

ifeq ($(filter 0 1 2,$(DEBUG)),)
$(error DEBUG must be 0, 1 or 2)
endif
include ../shared/mbedtls/crypto.mk

# The console: on make's command line (make reboot PS3_HOST=...), else tools/ps3_comms.py reads ../.env
$(foreach v,PS3_HOST PS3_PORT PS3_HTTP_PORT,$(if $($(v)),$(eval export $(v))))

# A build's suffix for its debug level, and libssl's for its crypto, as the app names its files
# (shared/app/installed.h's vitals_crypto_suffix): "", -pq, -full, -full-pq; CIPHERS and OPTIMIZE set
# apart from CRYPTO's pairs add -full-size or -speed, folders of their own too
DEBUG_SUFFIX = $(if $(filter-out 0,$(DEBUG)),-debug$(DEBUG))
CRYPTO_SUFFIX = $(if $(filter FULL,$(CIPHERS)),-full)$(if $(filter-out $(if $(filter FULL,$(CIPHERS)),SPEED,SIZE),$(OPTIMIZE)),-$(if $(filter SPEED,$(OPTIMIZE)),speed,size))$(if $(filter ON,$(PQ)),-pq)
SSL_DIR = build/vitals-ssl$(CRYPTO_SUFFIX)$(DEBUG_SUFFIX)
SSL_MODULE = $(SSL_DIR)/libssl.fake.sprx
HTTP_DIR = build/vitals-http$(if $(filter-out 0,$(DEBUG)),-debug$(DEBUG))
BOOT_DIR = build/vitals-boot$(if $(filter-out 0,$(DEBUG)),-debug$(DEBUG))$(if $(filter 1,$(XMB)),-xmb)$(if $(filter dry,$(XMB)),-xmb-dry-run)
DNS_DIR = build/vitals-dns$(if $(filter-out 0,$(DEBUG)),-debug$(DEBUG))
TOOLCHAIN = /opt/ps3dk-src/cmake/ps3-ppu-toolchain.cmake
# A command in the image, in this folder: the whole repository is /src, so the build sees ../VERSION
# and ../version.cmake
DOCKER = docker run --rm -v "$(abspath $(CURDIR)/..)":/src -w /src/ps3 $(IMAGE) bash -c
ENV = source /opt/ps3dk-src/scripts/env.sh >/dev/null
# Mozilla's CA bundle, both apps' (make update-certs)
BUNDLE = ../shared/assets/mozilla-certs.pem
SPRX = $(if $(filter 1,$(SIGNED)),.sprx,.fake.sprx)
APP_STAGING = build/vitals-app/pkg_files
VERSION = $(shell cat ../VERSION)
INSTALL_FLAGS =$(if $(filter 1,$(SIGNED)),--signed) $(if $(filter-out 0,$(DEBUG)),--debug $(DEBUG)) \
	$(if $(filter FULL,$(CIPHERS)),--crypto full) $(if $(filter ON,$(PQ)),--pq)

all: app

ssl:
	$(DOCKER) '$(ENV) && cmake -Wno-deprecated -G Ninja -S vitals-ssl -B $(SSL_DIR) $(CRYPTO_CMAKE) -DCMAKE_TOOLCHAIN_FILE=$(TOOLCHAIN) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
		-DVITALS_DEBUG=$(DEBUG) && cmake --build $(SSL_DIR)'

# libhttp rewritten (README, plan step 5), with DEBUG's log as libssl's (build/vitals-http-debugN);
# what isn't written yet says it was called
http:
	$(DOCKER) '$(ENV) && cmake -Wno-deprecated -G Ninja -S vitals-http -B $(HTTP_DIR) -DCMAKE_TOOLCHAIN_FILE=$(TOOLCHAIN) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
		-DVITALS_DEBUG=$(DEBUG) "-DVITALS_HTTP_USER_AGENT=$(USER_AGENT)" && cmake --build $(HTTP_DIR)'

# vitals' DNS kernel plugin (vitals-dns/kernel): the raw image Cobra loads (tools/build_dns_plugin.sh)
dns-plugin:
	$(DOCKER) 'tools/build_dns_plugin.sh $(DEBUG)'

# The libhttp probe (tests/http-probe): Sony's libhttp's behaviour line by line, in RPCS3 with
# tools/http_probe.sh, to diff vitals' against
http-probe:
	$(DOCKER) '$(ENV) && cmake -Wno-deprecated -G Ninja -S tests/http-probe -B build/http-probe \
		-DCMAKE_TOOLCHAIN_FILE=$(TOOLCHAIN) && cmake --build build/http-probe'

# The burst (tests/http-burst): many HTTPS requests at once, in RPCS3 with tools/http_burst.sh
http-burst:
	$(DOCKER) '$(ENV) && cmake -Wno-deprecated -G Ninja -S tests/http-burst -B build/http-burst \
		-DCMAKE_TOOLCHAIN_FILE=$(TOOLCHAIN) && cmake --build build/http-burst'

# libssl and libhttp as one image for the XMB's own code, in place of its SSL-C and libhttp
# (vitals-xmb/tools/xmb_image.py): build/xmb_image[-full][-pq][-debugN].bin, from that libssl and that
# level's libhttp. None when they're too big for the XMB's block (CRYPTO=FULL but with DEBUG=0 and PQ=OFF): the
# XMB then gets the Lite build's image of the same key exchange and level (the app, ps3_comms.py)
XMB_IMAGE = build/xmb_image$(CRYPTO_SUFFIX)$(DEBUG_SUFFIX).bin
xmb-image: ssl http
	python3 vitals-xmb/tools/xmb_image.py --skip-too-big --libssl $(SSL_DIR)/libssl.prx \
		--libhttp $(HTTP_DIR)/libhttp.prx --out $(XMB_IMAGE)

# The crypto timing (tests/crypto-timing): what a handshake's key exchange and signature checks cost on
# the PS3; its lines go to /dev_hdd0/vitals-timing/vitals-timing.txt
crypto-timing:
	$(DOCKER) '$(ENV) && cmake -Wno-deprecated -G Ninja -S tests/crypto-timing -B build/crypto-timing \
		$(CRYPTO_CMAKE) -DCMAKE_TOOLCHAIN_FILE=$(TOOLCHAIN) && cmake --build build/crypto-timing'

# The boot plugin, with DEBUG's log (build/vitals-boot-debugN)
# The XMB build imports what the modules do (vitals-boot/CMakeLists.txt): they, and the image, come
# first
plugin: $(if $(filter 1 dry,$(XMB)),xmb-image)
	$(DOCKER) '$(ENV) && cmake -Wno-deprecated -G Ninja -S vitals-boot -B $(BOOT_DIR) -DCMAKE_TOOLCHAIN_FILE=$(TOOLCHAIN) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
		-DVITALS_DEBUG=$(DEBUG) -DVITALS_XMB=$(if $(filter 1 dry,$(XMB)),ON,OFF) \
		-DVITALS_XMB_DRY_RUN=$(if $(filter dry,$(XMB)),ON,OFF) \
		"-DVITALS_XMB_MODULES=$(if $(filter 1 dry,$(XMB)),/src/ps3/$(SSL_DIR)/libssl.prx;/src/ps3/$(HTTP_DIR)/libhttp.prx)" \
		&& cmake --build $(BOOT_DIR)'

# The app carries every debug level's libhttp, boot plugin (the XMB build) and DNS plugin, and every
# libssl build (four crypto builds at each level: make app-libssl) with the XMB image made from it and
# that level's libhttp, so all twenty-one modules are built first. The boot plugin is one per level
# whatever libssl's crypto: what it takes from libssl, its imports (vitals-boot/CMakeLists.txt), is the
# same in all four
app:
	$(MAKE) http DEBUG=0
	$(MAKE) http DEBUG=1
	$(MAKE) http DEBUG=2
	$(MAKE) plugin DEBUG=0 XMB=1 CRYPTO=LITE PQ=OFF
	$(MAKE) plugin DEBUG=1 XMB=1 CRYPTO=LITE PQ=OFF
	$(MAKE) plugin DEBUG=2 XMB=1 CRYPTO=LITE PQ=OFF
	$(MAKE) dns-plugin DEBUG=0
	$(MAKE) dns-plugin DEBUG=1
	$(MAKE) dns-plugin DEBUG=2
	rm -rf build/vitals-app/pkg_files
	@# The package's rule doesn't see the staged files change: without the old package, it's built again
	rm -f build/vitals-app/vitals-app*.pkg
	mkdir -p $(APP_STAGING)/USRDIR
	for crypto in LITE FULL; do for pq in OFF ON; do for level in 0 1 2; do \
		$(MAKE) app-libssl CRYPTO=$$crypto PQ=$$pq DEBUG=$$level || exit 1; done; done; done
	cp build/vitals-http/libhttp$(SPRX) $(APP_STAGING)/USRDIR/libhttp.sprx
	cp build/vitals-http-debug1/libhttp$(SPRX) $(APP_STAGING)/USRDIR/libhttp-debug1.sprx
	cp build/vitals-http-debug2/libhttp$(SPRX) $(APP_STAGING)/USRDIR/libhttp-debug2.sprx
	cp build/vitals-boot-xmb/vitals_boot$(SPRX) $(APP_STAGING)/USRDIR/vitals_boot.sprx
	cp build/vitals-boot-debug1-xmb/vitals_boot$(SPRX) $(APP_STAGING)/USRDIR/vitals_boot-debug1.sprx
	cp build/vitals-boot-debug2-xmb/vitals_boot$(SPRX) $(APP_STAGING)/USRDIR/vitals_boot-debug2.sprx
	cp build/vitals-dns/vitals_dns.bin $(APP_STAGING)/USRDIR/vitals_dns.bin
	cp build/vitals-dns-debug1/vitals_dns.bin $(APP_STAGING)/USRDIR/vitals_dns-debug1.bin
	cp build/vitals-dns-debug2/vitals_dns.bin $(APP_STAGING)/USRDIR/vitals_dns-debug2.bin
	cp "$(BUNDLE)" $(APP_STAGING)/USRDIR/cacert.pem
	cp vitals-app/assets/redirects.txt vitals-app/assets/dns.txt $(APP_STAGING)/USRDIR/
	cp ../CHANGELOG.md $(APP_STAGING)/USRDIR/CHANGELOG.md
	cp ../CREDITS.md $(APP_STAGING)/USRDIR/CREDITS.md
	@# The third-party notices and the licenses they refer to, as the Vita's app carries them
	mkdir -p $(APP_STAGING)/USRDIR/licenses
	cp ../THIRD_PARTY_NOTICES.md $(APP_STAGING)/USRDIR/THIRD_PARTY_NOTICES.md
	cp ../licenses/*.txt $(APP_STAGING)/USRDIR/licenses/
	cp vitals-app/pkg/PIC0.PNG vitals-app/pkg/PIC1.PNG vitals-app/pkg/PIC2.PNG $(APP_STAGING)/
	$(DOCKER) '$(ENV) && cmake -Wno-deprecated -G Ninja -S vitals-app -B build/vitals-app $(CRYPTO_CMAKE) -DCMAKE_TOOLCHAIN_FILE=$(TOOLCHAIN) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
		-DSTAGING=/src/ps3/$(APP_STAGING) && cmake --build build/vitals-app'

# One libssl build, of CRYPTO, PQ and DEBUG, into the app's staging as libssl<crypto><debug>.sprx with
# its XMB image, xmb_image<crypto><debug>.bin, when it fits the XMB's block (make app, which builds that
# level's libhttp first; the app installs the Lite build's image of the same key exchange and level
# for one that doesn't)
app-libssl: ssl
	python3 vitals-xmb/tools/xmb_image.py --skip-too-big --libssl $(SSL_DIR)/libssl.prx \
		--libhttp $(HTTP_DIR)/libhttp.prx --out $(XMB_IMAGE)
	mkdir -p $(APP_STAGING)/USRDIR
	cp $(SSL_DIR)/libssl$(SPRX) $(APP_STAGING)/USRDIR/libssl$(CRYPTO_SUFFIX)$(DEBUG_SUFFIX).sprx
	if [ -f $(XMB_IMAGE) ]; then cp $(XMB_IMAGE) $(APP_STAGING)/USRDIR/xmb_image$(CRYPTO_SUFFIX)$(DEBUG_SUFFIX).bin; fi

# The screens as BMPs and PNGs (sips), with CoreText's Helvetica Neue for the PS3's font
preview:
	mkdir -p build/preview
	clang -std=c11 -Wall -Wextra -DVITALS_VERSION='"$(VERSION)"' -Ivitals-app/src -Icommon -I../shared/app -I../shared/include \
		vitals-app/host/preview.c vitals-app/host/font_host.c ../shared/app/ui.c ../shared/app/font.c ../shared/app/changelog.c \
		vitals-app/src/check_model.c ../shared/app/check_judge.c ../shared/app/model.c -framework CoreText -framework CoreGraphics -framework CoreFoundation \
		-o build/preview/preview
	build/preview/preview build/preview
	build/preview/preview build/preview 1080
	build/preview/preview build/preview vita
	for f in build/preview/*.bmp; do sips -s format png "$$f" --out "$${f%.bmp}.png" >/dev/null; done

test: build/ps3dk-include/cell/http.h
	cmake -Wno-deprecated -S tests/host -B build/tests-host $(CRYPTO_CMAKE) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
	cmake --build build/tests-host -j8
	ctest --test-dir build/tests-host --output-on-failure
	cmake -Wno-deprecated -S vitals-app/tests -B build/vitals-app-tests $(CRYPTO_CMAKE) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
	cmake --build build/vitals-app-tests -j8
	ctest --test-dir build/vitals-app-tests --output-on-failure
	python3 -m unittest discover -s vitals-app/tests -p 'test_*.py'
	python3 -m unittest discover -s ../shared/tests -p 'test_*.py'
	python3 -m unittest discover -s tools/tests -p 'test_*.py'
	python3 -m unittest discover -s vitals-xmb/tools/tests -p 'test_*.py'


rpcs3: ssl
	tools/rpcs3_run.sh $(SSL_MODULE) "$(APP)" $(SECONDS)

# The boot plugin as the app installs it, the XMB build (with its image)
install: ssl http dns-plugin
	$(if $(filter-out x x-pq x-full x-full-pq,x$(CRYPTO_SUFFIX)),$(error make install: CRYPTO=LITE|FULL and PQ, not CIPHERS or OPTIMIZE apart))
	$(MAKE) plugin XMB=1
	python3 tools/ps3_comms.py install $(INSTALL_FLAGS)

# Both apps' Mozilla bundle, from curl (shared/tools/update_certs.py)
update-certs:
	python3 ../shared/tools/update_certs.py

upload-app: app
	python3 tools/ps3_comms.py app

app-log:
	python3 tools/ps3_comms.py app-log

uninstall reboot log status fetch:
	python3 tools/ps3_comms.py $@

# VS Code without the SDK on this machine: the image's headers, and each file's flags (after make)
editor:
	python3 ../shared/tools/editor_setup.py ps3 --image $(IMAGE)

pull:
	docker pull $(IMAGE)

# Every build folder (each debug level's and crypto's, and the XMB builds' too); not build/'s other files
clean:
	rm -rf build/vitals-ssl build/vitals-ssl-* build/vitals-boot build/vitals-boot-* build/vitals-dns \
		build/vitals-dns-debug* build/vitals-http build/vitals-http-debug* build/vitals-app build/http-probe build/preview \
		build/tests-host build/vitals-app-tests

# PS3DK's headers the probe's host run needs (tests/host/CMakeLists.txt), copied again when IMAGE isn't
# the one they came from
ifneq ($(shell cat build/ps3dk-include/IMAGE 2>/dev/null),$(IMAGE))
.PHONY: build/ps3dk-include/cell/http.h
endif
build/ps3dk-include/cell/http.h:
	rm -rf build/ps3dk-include
	mkdir -p build/ps3dk-include
	$(DOCKER) 'cd /opt/ps3dk-src/stage/ps3dev/ps3dk/ppu/include && \
		tar cf - cell/http.h cell/http cell/ssl.h cell/ssl cell/rtc.h cell/rtc cell/error.h' | tar xf - -C build/ps3dk-include
	$(DOCKER) 'cat /opt/ps3dk-src/LICENSE' > build/ps3dk-include/LICENSE
	echo '$(IMAGE)' > build/ps3dk-include/IMAGE

.PHONY: dns-plugin update-certs all ssl http xmb-image http-probe http-burst crypto-timing plugin app app-libssl upload-app preview test rpcs3 install uninstall reboot log app-log status fetch pull editor clean
