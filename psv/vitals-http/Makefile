# Builds libhttp.suprx, the libhttp written from scratch, on vitals-ssl (the libssl module), whose
# stub ../vitals-ssl's build makes
# Everything is built in build/ at the repository root
BUILD_DIR := $(abspath ../build)
# Every core (CMake's Makefiles build one file at a time without it): nproc on Linux, sysctl on macOS
JOBS ?= $(shell nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)
# The edition: LITE (the default) leaves out the crypto no console client needs
# (../../shared/mbedtls/psa_lite_config.h), FULL builds Mbed TLS's full set
EDITION ?= LITE
VITA_TOOLCHAIN = $(VITASDK)/share/vita.toolchain.cmake

# The heap (KiB) per process for what TLS keeps here, apart from the pools the app gives sceHttpInit
# and sceSslInit
TLS_HEAP_KIB ?= 64
# What follows an app's own User-Agent, unless ux0:data/vitals/useragent.txt gives another
USER_AGENT ?= libhttp/3.74 (PS Vita)
# Debug output on the Vita's debug console: 0 none, 1 connections and failures, 2 every TLS step
DEBUG ?= 0
# Where there's no kernel plugin (Vita3K, ../../vita3k): the file that makes its calls in the module
# itself, built in place of its stub
USER_CALLS ?=
OUT_DIR = $(BUILD_DIR)/vitals-http$(if $(filter 0,$(DEBUG)),,-debug$(DEBUG))

all:
	cmake -S . -B $(OUT_DIR) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
		-DCMAKE_TOOLCHAIN_FILE=$(VITA_TOOLCHAIN) -DCMAKE_BUILD_TYPE=Release \
		-DVITALS_DEBUG=$(DEBUG) -DVITALS_HTTP_TLS_HEAP_KIB=$(TLS_HEAP_KIB) \
		"-DVITALS_HTTP_USER_AGENT=$(USER_AGENT)" $(if $(USER_CALLS),-DVITALS_USER_CALLS=$(USER_CALLS))
	cmake --build $(OUT_DIR) --parallel $(JOBS)

# Host tests: the library built for this machine (tests/platform_posix.c in place of the Vita's)
# with vitals-ssl and the real Mbed TLS built in, against a local HTTP and HTTPS server; they need VitaSDK's
# <psp2/net/http.h> and are skipped without it
TEST_DIR = $(BUILD_DIR)/vitals-http-tests

test:
ifeq ($(VITASDK),)
	@echo "vitals-http: VITASDK is not set; its host tests were skipped"
else
	cmake -Wno-deprecated -S tests -B $(TEST_DIR) -DVITALS_EDITION=$(EDITION) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_BUILD_TYPE=Debug
	cmake --build $(TEST_DIR) --parallel $(JOBS)
	ctest --test-dir $(TEST_DIR) --output-on-failure
endif

clean:
	rm -rf $(BUILD_DIR)/vitals-http $(BUILD_DIR)/vitals-http-debug1 $(BUILD_DIR)/vitals-http-debug2 $(TEST_DIR)

.PHONY: all clean test
