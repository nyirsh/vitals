# Builds vitals-app.vpk: the vitals app (installer and connection test), packaged with the kernel
# plugin, vitals-http, vitals-ssl and the browser provider it installs
# Those come from ../vitals-boot, ../vitals-http, ../vitals-ssl and ../vitals-browser, which are built
# first
# Everything is built in build/ at the repository root
BUILD_DIR := $(abspath ../build)
# Every core (CMake's Makefiles build one file at a time without it): nproc on Linux, sysctl on macOS
JOBS ?= $(shell nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)
# CRYPTO, CIPHERS and OPTIMIZE: how Mbed TLS is built
include ../../shared/mbedtls/crypto.mk
OUT_DIR = $(BUILD_DIR)/vitals-app
VITA_TOOLCHAIN = $(VITASDK)/share/vita.toolchain.cmake

all: modules
	cmake -S . -B $(OUT_DIR) $(CRYPTO_CMAKE) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_TOOLCHAIN_FILE=$(VITA_TOOLCHAIN) -DCMAKE_BUILD_TYPE=Release
	cmake --build $(OUT_DIR) --parallel $(JOBS)

# The plugin, vitals-http, vitals-ssl and the providers have their own Makefiles; CMake decides what
# to rebuild. All of them are built at every debug level, which the app lets users switch between,
# and vitals-ssl also in every crypto (CRYPTO LITE or FULL, PQ OFF or ON), which the app's Options
# choose: each sets its crypto settings itself, whatever this make was given. The default (LITE, PQ
# OFF) comes first, as the others link its stubs
LIBSSL_VARIANTS = LITE:OFF LITE:ON FULL:OFF FULL:ON
libssl_crypto = CRYPTO=$(1) CIPHERS=$(1) OPTIMIZE=$(if $(filter FULL,$(1)),SPEED,SIZE) PQ=$(2)
modules:
	$(foreach level,0 1 2,$(MAKE) -C ../vitals-boot DEBUG=$(level) &&) true
	$(foreach variant,$(LIBSSL_VARIANTS),$(foreach level,0 1 2,$(MAKE) -C ../vitals-ssl DEBUG=$(level) \
		$(call libssl_crypto,$(word 1,$(subst :, ,$(variant))),$(word 2,$(subst :, ,$(variant)))) &&)) true
	$(foreach level,0 1 2,$(MAKE) -C ../vitals-http DEBUG=$(level) &&) true
	$(foreach level,0 1 2,$(MAKE) -C ../vitals-browser DEBUG=$(level) &&) true

# Refreshes both apps' Mozilla certificates from curl (shared/tools/update_certs.py); review and
# commit the result
update-certs:
	python3 ../../shared/tools/update_certs.py

# Host tests, built for this machine (no VitaSDK needed): the C tests of the installer, config.txt
# editing, the connection test and the certificate update, then the Python tests of the new-release
# check's download (on the app's curl and Mbed TLS, against local HTTPS servers) and make update-certs
TEST_DIR = $(BUILD_DIR)/vitals-app-tests

test:
	cmake -S tests -B $(TEST_DIR) $(CRYPTO_CMAKE) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_BUILD_TYPE=Debug
	cmake --build $(TEST_DIR) --parallel $(JOBS)
	ctest --test-dir $(TEST_DIR) --output-on-failure
	python3 -m unittest discover -s tests -p 'test_*.py'
	python3 -m unittest discover -s ../../shared/tests -p 'test_*.py'

clean:
	rm -rf $(BUILD_DIR)/vitals-app $(TEST_DIR)

.PHONY: all clean modules update-certs test
