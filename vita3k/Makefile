# vitals for Vita3K, the PS Vita emulator: the Vita's libssl and libhttp (../psv) built with their
# kernel plugin's calls made in the modules themselves (src/user_calls.c), as Vita3K runs no kernel
# plugin, and the installers for the release that put them in Vita3K's vs0.
#   make          libssl's twelve builds (crypto Lite or Full, key exchange classic or post-quantum,
#                 each at the three debug levels) and libhttp's three in build/, then the installers:
#                 build/vita3k-linux-install.sh, vita3k-macos-install.sh, vita3k-windows-install.bat
#   make modules  only the modules
#   make clean    removes build/
# Built in VitaSDK's Docker image, as ../psv is (DOCKER= runs the commands here instead, as CI does),
# the same pinned one

IMAGE ?= vitasdk/vitasdk:2026.08-20261224
REPOSITORY = $(abspath $(CURDIR)/..)
DOCKER = docker run --rm -v "$(REPOSITORY)":"$(REPOSITORY)" -w "$(CURDIR)" $(IMAGE) sh -lc
BUILD := $(CURDIR)/build
USER_CALLS := $(CURDIR)/src/user_calls.c
PSV := $(REPOSITORY)/psv
# Every libssl build the Options pick from: crypto Lite or Full, key exchange classic or post-quantum
# (CRYPTO:PQ), each at the three debug levels, in build/vitals-ssl[-full][-pq][-debugN]; the default
# (LITE:OFF) comes first, as libhttp links its release stub. CIPHERS and OPTIMIZE are set to CRYPTO's
# usual ones, as ../psv/vitals-app's modules are, so the folders keep those names
LIBSSL_VARIANTS = LITE:OFF LITE:ON FULL:OFF FULL:ON
libssl_crypto = CRYPTO=$(1) CIPHERS=$(1) OPTIMIZE=$(if $(filter FULL,$(1)),SPEED,SIZE) PQ=$(2)
MODULES = \
	$(foreach variant,$(LIBSSL_VARIANTS),$(foreach level,0 1 2,make -C $(PSV)/vitals-ssl BUILD_DIR=$(BUILD) \
		USER_CALLS=$(USER_CALLS) DEBUG=$(level) $(call libssl_crypto,$(word 1,$(subst :, ,$(variant))),$(word 2,$(subst :, ,$(variant)))) &&)) \
	$(foreach level,0 1 2,make -C $(PSV)/vitals-http BUILD_DIR=$(BUILD) USER_CALLS=$(USER_CALLS) DEBUG=$(level) &&) true

all: modules
	python3 make_installers.py

modules:
	$(DOCKER) '$(MODULES)'

clean:
	rm -rf build

.PHONY: all modules clean
