# Builds libssl.suprx, the libssl written from scratch (its connection functions so far)
# Everything is built in build/ at the repository root; nothing installs it yet
BUILD_DIR := $(abspath ../build)
# Every core (CMake's Makefiles build one file at a time without it): nproc on Linux, sysctl on macOS
JOBS ?= $(shell nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)
# CRYPTO, CIPHERS and OPTIMIZE: how Mbed TLS is built
include ../../shared/mbedtls/crypto.mk
VITA_TOOLCHAIN = $(VITASDK)/share/vita.toolchain.cmake

# Debug output on the Vita's debug console: 0 none, 1 connections, failures and calls to unwritten
# exports, 2 also Mbed TLS's own messages
DEBUG ?= 0
# Where there's no kernel plugin (Vita3K, ../../vita3k): the file that makes its calls in the module
# itself, built in place of its stub
USER_CALLS ?=
# Each build of the crypto has its own folder, named as the app names its file (libssl<variant>.suprx):
# -full for CIPHERS=FULL, -pq for PQ=ON, then -speed or -size when OPTIMIZE isn't CIPHERS' usual one;
# the defaults (CRYPTO=LITE, PQ=OFF) keep build/vitals-ssl, whose stubs the other modules link
VARIANT = $(if $(filter FULL,$(CIPHERS)),-full)$(if $(filter ON,$(PQ)),-pq)$(if $(filter FULL,$(CIPHERS)),$(if $(filter SIZE,$(OPTIMIZE)),-size),$(if $(filter SPEED,$(OPTIMIZE)),-speed))
OUT_DIR = $(BUILD_DIR)/vitals-ssl$(VARIANT)$(if $(filter 0,$(DEBUG)),,-debug$(DEBUG))

all:
	# -Wno-deprecated: upstream Mbed TLS still declares cmake_minimum_required(VERSION 3.5)
	cmake -Wno-deprecated -S . -B $(OUT_DIR) $(CRYPTO_CMAKE) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
		-DCMAKE_TOOLCHAIN_FILE=$(VITA_TOOLCHAIN) -DCMAKE_BUILD_TYPE=Release \
		-DVITALS_DEBUG=$(DEBUG) $(if $(USER_CALLS),-DVITALS_USER_CALLS=$(USER_CALLS))
	cmake --build $(OUT_DIR) --parallel $(JOBS)

# Host tests: the library built for this machine (tests/platform_posix.c in place of the Vita's)
# with the real Mbed TLS, against a local TLS server; they need VitaSDK's <psp2/libssl.h> and are
# skipped without it
TEST_DIR = $(BUILD_DIR)/vitals-ssl-tests

test:
ifeq ($(VITASDK),)
	@echo "vitals-ssl: VITASDK is not set; its host tests were skipped"
else
	cmake -Wno-deprecated -S tests -B $(TEST_DIR) $(CRYPTO_CMAKE) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_BUILD_TYPE=Debug
	cmake --build $(TEST_DIR) --parallel $(JOBS)
	ctest --test-dir $(TEST_DIR) --output-on-failure
endif

clean:
	# Every variant's and debug level's folder, and the tests'
	rm -rf $(BUILD_DIR)/vitals-ssl $(BUILD_DIR)/vitals-ssl-* $(TEST_DIR)

.PHONY: all clean test
