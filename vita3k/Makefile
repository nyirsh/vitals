# vitals for Vita3K, the PS Vita emulator: the Vita's libssl and libhttp (../psv) built with their
# kernel plugin's calls made in the modules themselves (src/user_calls.c), as Vita3K runs no kernel
# plugin, and the installers for the release that put them in Vita3K's vs0.
#   make          the three debug levels' libssl and libhttp in build/, then the installers:
#                 build/linux-vita3k-install.sh, macos-vita3k-install.sh, windows-vita3k-install.bat
#   make modules  only the modules
#   make clean    removes build/
# Built in VitaSDK's Docker image, as ../psv is (DOCKER= runs the commands here instead, as CI does)

IMAGE ?= vitasdk/vitasdk:latest
REPOSITORY = $(abspath $(CURDIR)/..)
DOCKER = docker run --rm -v "$(REPOSITORY)":"$(REPOSITORY)" -w "$(CURDIR)" $(IMAGE) sh -lc
BUILD := $(CURDIR)/build
USER_CALLS := $(CURDIR)/src/user_calls.c
PSV := $(REPOSITORY)/psv
# libhttp links libssl's release stub, built first
MODULES = \
	make -C $(PSV)/vitals-ssl BUILD_DIR=$(BUILD) USER_CALLS=$(USER_CALLS) DEBUG=0 && \
	make -C $(PSV)/vitals-ssl BUILD_DIR=$(BUILD) USER_CALLS=$(USER_CALLS) DEBUG=1 && \
	make -C $(PSV)/vitals-ssl BUILD_DIR=$(BUILD) USER_CALLS=$(USER_CALLS) DEBUG=2 && \
	make -C $(PSV)/vitals-http BUILD_DIR=$(BUILD) USER_CALLS=$(USER_CALLS) DEBUG=0 && \
	make -C $(PSV)/vitals-http BUILD_DIR=$(BUILD) USER_CALLS=$(USER_CALLS) DEBUG=1 && \
	make -C $(PSV)/vitals-http BUILD_DIR=$(BUILD) USER_CALLS=$(USER_CALLS) DEBUG=2

all: modules
	python3 make_installers.py

modules:
	$(DOCKER) '$(MODULES)'

clean:
	rm -rf build

.PHONY: all modules clean
