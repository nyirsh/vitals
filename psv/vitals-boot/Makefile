# Builds the vitals kernel plugin (vitals.skprx), with the DNS rules (../vitals-dns) built in
# Everything is built in build/ at the repository root
BUILD_DIR := $(abspath ../build)
# Every core (CMake's Makefiles build one file at a time without it): nproc on Linux, sysctl on macOS
JOBS ?= $(shell nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)
# Debug output on the Vita's debug console: 0 the plugin's usual lines, 1 and up also every DNS
# query a process sends; the app installs the build matching its Debug output setting
DEBUG ?= 0
OUT_DIR = $(BUILD_DIR)/vitals-boot$(if $(filter 0,$(DEBUG)),,-debug$(DEBUG))

# CMake tracks what is out of date; the settings are passed every time so a stale cache
# cannot change the build
all:
	cmake -S . -B $(OUT_DIR) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
		-DVITALS_DEBUG=$(DEBUG)
	cmake --build $(OUT_DIR) --parallel $(JOBS)

# Host tests of the plugin, and of the DNS rules, against mocks of the Vita kernel, then those of its build check and
# Makefile (no VitaSDK needed)
TEST_DIR = $(BUILD_DIR)/vitals-boot-tests

test:
	cmake -S tests -B $(TEST_DIR) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_BUILD_TYPE=Debug
	cmake --build $(TEST_DIR) --parallel $(JOBS)
	ctest --test-dir $(TEST_DIR) --output-on-failure
	python3 -m unittest discover -s tests -p 'test_*.py'

clean:
	rm -rf $(BUILD_DIR)/vitals-boot $(BUILD_DIR)/vitals-boot-debug1 $(BUILD_DIR)/vitals-boot-debug2 $(TEST_DIR)

.PHONY: all clean test
