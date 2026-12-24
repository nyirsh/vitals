# Each component builds with its own Makefile; this one only calls them
#   vitals-boot/    kernel plugin (vitals.skprx; option: DEBUG), with vitals-dns/ built in
#   vitals-dns/     the DNS rules (dns.txt), part of the kernel plugin: no Makefile of its own, its
#                   tests are vitals-boot's
#   vitals-ssl/     libssl written from scratch (libssl.suprx; options: DEBUG, CRYPTO, PQ), installed
#                   as the system's libssl
#   vitals-browser/ the browser's TLS provider (vitals.suprx), on vitals-ssl (option: DEBUG)
#   vitals-http/    libhttp written from scratch, importing vitals-ssl as Sony's imports libssl
#                   (libhttp.suprx; options: TLS_HEAP_KIB, USER_AGENT, DEBUG)
#   vitals-app/     the vitals app and vitals-app.vpk (builds the plugin, vitals-ssl, vitals-browser
#                   and vitals-http first)
#   common/         the code they share (headers, core library, runtime): tests only
# Command-line options such as `make TLS_HEAP_KIB=256` reach the components automatically
# Every debug level of the providers and redirect is built and packaged, and vitals-ssl in every
# crypto too (CRYPTO=LITE|FULL x PQ=OFF|ON, 12 builds); the app switches between them
# Every CMake build also writes compile_commands.json, which .vscode uses for code navigation
#   make upload-app         builds the app and puts its VPK in the Vita's ux0:data/vitals/, for
#                           VitaShell to install (tools/vita_comms.py)
#   make plugin|ssl|http|browser|app [DEBUG=N]   one module (the PS3's names), with what it links first
#   make http-burst         the burst's VPK (tests/http-burst), for tools/http_burst.sh
#   make crypto-timing      the crypto timing's VPK (tests/crypto-timing)
#   make pull               pulls the pinned image (IMAGE, below)
#   make editor             VS Code's navigation and errors with the image's headers (after make)
#   make preview            the app's screens on this Mac with made-up data (../ps3/build/preview/)
#   make log                prints vitals.log, and keeps it in ../fetched/psv/
#   make app-log            prints the app's vitals-app.log, and keeps it in ../fetched/psv/
#   make fetch              the logs, the app's test reports and the crash dumps, into ../fetched/psv/
#   make status             what's on the Vita now
# The Vita is VITA_HOST in the repository's .env (cp ../.env.example ../.env), or make's or the environment's VITA_HOST
COMPONENTS = common vitals-boot vitals-ssl vitals-browser vitals-http vitals-app

# Built with this machine's VitaSDK when VITASDK names one (native, and several times faster on a
# Mac than the image's amd64 tools under Rosetta), else in VitaSDK's Docker image, as the PS3's is in
# its own (docker pulls it the first time; IMAGE= for another tag). Pinned to one build of a VitaSDK
# release, by its date, as 2026.08 alone moves; ../vita3k/Makefile and ../.gitlab-ci.yml name it too.
# NATIVE=0 builds in the image even so, as CI and releases do: a local SDK's libraries may be older
# or newer than the image's. The host tests and the console tools always run here
IMAGE ?= vitasdk/vitasdk:2026.08-20261224
REPOSITORY = $(abspath $(CURDIR)/..)
NATIVE ?= $(if $(wildcard $(VITASDK)/bin/arm-vita-eabi-gcc),1,0)
ifeq ($(NATIVE),1)
ifeq ($(wildcard $(VITASDK)/bin/arm-vita-eabi-gcc),)
$(error NATIVE=1 needs VITASDK set to a VitaSDK, with bin/arm-vita-eabi-gcc)
endif
DOCKER = sh -c
else
# The repository at the same path inside, so compile_commands.json stays right for .vscode
DOCKER = docker run --rm -v "$(REPOSITORY)":"$(REPOSITORY)" -w "$(CURDIR)" $(IMAGE) sh -lc
endif
# CMake's caches keep their side's tools (the image's /usr/bin/gmake, say), so a build folder serves one
# mode only: it records which, and a build in the other stops. A folder from before has no record and
# only Docker's builds: a Vita build's cache (vitals-*, not the host tests' vitals-*-tests) says so
BUILD_ROOT = $(or $(BUILD_DIR),$(CURDIR)/build)
BUILD_MODE = $(if $(filter 1,$(NATIVE)),native,docker)
MODE_FILE = $(BUILD_ROOT)/.build-mode
define check_mode
@mode=$$(cat "$(MODE_FILE)" 2>/dev/null || { ls "$(BUILD_ROOT)"/vitals-*[!s]/CMakeCache.txt >/dev/null 2>&1 && echo docker; }); \
if [ -n "$$mode" ] && [ "$$mode" != "$(BUILD_MODE)" ]; then \
	echo "$(BUILD_ROOT) holds $$mode builds, and this one is $(BUILD_MODE): delete its CMake folders (vitals-*, but for the *-tests), or build with NATIVE=$(if $(filter 1,$(NATIVE)),0,1)"; exit 1; \
fi; mkdir -p "$(BUILD_ROOT)" && echo $(BUILD_MODE) > "$(MODE_FILE)"
endef
# Every core, counted where the build runs (nproc in the image and on Linux, sysctl on macOS)
CORES = $(or $(JOBS),$$(nproc 2>/dev/null || sysctl -n hw.ncpu))
# The options that reach the components, as the container has no make above it to inherit them from
OPTIONS = $(if $(DEBUG),DEBUG=$(DEBUG)) $(if $(TLS_HEAP_KIB),TLS_HEAP_KIB=$(TLS_HEAP_KIB)) $(if $(USER_AGENT),"USER_AGENT=$(USER_AGENT)") $(if $(BUILD_DIR),BUILD_DIR=$(BUILD_DIR)) $(if $(JOBS),JOBS=$(JOBS)) $(CRYPTO_MAKE)

ifeq ($(filter 0 1 2,$(or $(DEBUG),0)),)
$(error DEBUG must be 0, 1 or 2)
endif
# CRYPTO=LITE|FULL, CIPHERS=LITE|FULL, OPTIMIZE=SIZE|SPEED, PQ=OFF|ON: how Mbed TLS is built
# (../shared/mbedtls/crypto.mk); the app's build of vitals-ssl makes every CRYPTO and PQ whatever these say
include ../shared/mbedtls/crypto.mk

# The Vita: on make's command line (make status VITA_HOST=...), else tools/vita_comms.py reads ../.env
$(foreach v,VITA_HOST VITA_PORT,$(if $($(v)),$(eval export $(v))))

# The app builds the plugin, providers and redirect it packages, so they are not listed again
all: vitals-app

$(COMPONENTS):
	$(check_mode)
	$(DOCKER) 'make -C $@ $(OPTIONS)'

# Runs every component's host tests, on this machine; it stops at the first failure and needs no VitaSDK
test:
	$(foreach component,$(COMPONENTS),$(MAKE) -C $(component) test &&) true

# Refreshes both apps' Mozilla certificates
update-certs:
	$(MAKE) -C vitals-app update-certs

# One module, by the PS3's names. At any level they link the release builds' stubs, built first
stubs-plugin:
	$(check_mode)
	$(DOCKER) 'make -C vitals-boot $(OPTIONS) DEBUG=0'
# The default crypto's build, whatever was asked: the stubs are the same in each, and the other
# modules link them from its folder (build/vitals-ssl)
stubs-ssl: stubs-plugin
	$(check_mode)
	$(DOCKER) 'make -C vitals-ssl $(OPTIONS) DEBUG=0 CRYPTO=LITE CIPHERS=LITE OPTIMIZE=SIZE PQ=OFF'

plugin:
	$(check_mode)
	$(DOCKER) 'make -C vitals-boot $(OPTIONS)'
ssl: stubs-plugin
	$(check_mode)
	$(DOCKER) 'make -C vitals-ssl $(OPTIONS)'
http: stubs-ssl
	$(check_mode)
	$(DOCKER) 'make -C vitals-http $(OPTIONS)'
browser: stubs-ssl
	$(check_mode)
	$(DOCKER) 'make -C vitals-browser $(OPTIONS)'
app: vitals-app

# The burst (tests/http-burst): many HTTPS requests at once, in Vita3K or on the Vita with
# tools/http_burst.sh; build/http-burst/vitals-burst.vpk
http-burst:
	$(check_mode)
	$(DOCKER) 'cmake -S tests/http-burst -B build/http-burst -DCMAKE_TOOLCHAIN_FILE=$$VITASDK/share/vita.toolchain.cmake -DCMAKE_BUILD_TYPE=Release && cmake --build build/http-burst --parallel $(CORES)'

# The crypto timing (tests/crypto-timing): what a handshake's key exchange and signature checks cost on
# the Vita; build/crypto-timing/vitals-timing.vpk, whose lines go to ux0:data/vitals-timing.txt
crypto-timing:
	$(check_mode)
	$(DOCKER) 'cmake -S tests/crypto-timing -B build/crypto-timing $(CRYPTO_CMAKE) -DCMAKE_TOOLCHAIN_FILE=$$VITASDK/share/vita.toolchain.cmake -DCMAKE_BUILD_TYPE=Release && cmake --build build/crypto-timing --parallel $(CORES)'

# Drawn by the PS3's preview, which has the Vita's size too
preview:
	$(MAKE) -C ../ps3 preview

# VS Code without the SDK on this machine: the image's headers, and each file's flags (after make)
editor:
	python3 ../shared/tools/editor_setup.py psv --image $(IMAGE)

pull:
	docker pull $(IMAGE)

upload-app: vitals-app
	python3 tools/vita_comms.py app

log app-log fetch status:
	python3 tools/vita_comms.py $@

clean:
	$(foreach component,$(COMPONENTS),$(MAKE) -C $(component) clean;)

.PHONY: all clean test update-certs upload-app http-burst crypto-timing log app-log fetch status preview pull editor plugin ssl http browser app stubs-plugin stubs-ssl $(COMPONENTS)
