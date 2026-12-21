# Runs each console's Makefile, or all of them, and the emulators' installers', from the top of the
# repository:
#   make                  builds every console (the PS3, the Vita, then the PSP), then the RPCS3 and
#                         Vita3K installers (rpcs3/, vita3k/)
#   make ps3, make psv, make psp  builds that one; make rpcs3 or make vita3k, that emulator's installers
#   make clean            runs a command on all of them; make ps3 clean, make psv test: on that one. Of
#                         the commands, psp/ has only clean and test, and rpcs3/ and vita3k/ only clean,
#                         which make clean and make test run there too
# What the PS3 and the Vita both have: test clean upload-app log app-log fetch status pull editor
# plugin ssl http app. update-certs and preview do the same for both, so they run once. make art
# redraws every app's art (shared/tools/make_app_art.py).
# What only one has (make ps3 install, make psv browser) needs that console named. Options such as
# DEBUG=1 reach the console's Makefile. It stops at the first failure, so with a console off use
# make ps3 fetch or make psv fetch.

CONSOLES := ps3 psv
# The PSP builds, cleans and runs its host tests, but has none of the other consoles' commands
PSP_ACTIONS := clean test
# The emulators' installers build, and clean, but have none of the consoles' other commands
EMULATORS := rpcs3 vita3k
PROJECTS := $(CONSOLES) psp $(EMULATORS)
EMULATOR_ACTIONS := clean
SHARED := test clean upload-app log app-log fetch status pull editor plugin ssl http app
ONCE := update-certs preview

CHOSEN := $(filter $(PROJECTS),$(MAKECMDGOALS))
TARGETS := $(or $(CHOSEN),$(PROJECTS))
ACTIONS := $(filter-out $(PROJECTS),$(MAKECMDGOALS))

.DEFAULT_GOAL := all

ifeq ($(CHOSEN),)
ONE_ONLY := $(filter-out all art $(SHARED) $(ONCE),$(ACTIONS))
ifneq ($(ONE_ONLY),)
$(error $(ONE_ONLY): not a command both consoles have, so name the console: make ps3 $(firstword $(ONE_ONLY)) or make psv $(firstword $(ONE_ONLY)), whichever has it)
endif
endif

ifneq ($(filter psp,$(CHOSEN)),)
PSP_ONLY := $(filter-out all $(PSP_ACTIONS),$(ACTIONS))
ifneq ($(PSP_ONLY),)
$(error $(PSP_ONLY): psp only builds, cleans and tests (make psp, make psp clean, make psp test))
endif
endif

ifneq ($(CHOSEN),)
ifeq ($(filter-out $(EMULATORS),$(CHOSEN)),)
EMULATOR_ONLY := $(filter-out all $(EMULATOR_ACTIONS),$(ACTIONS))
ifneq ($(EMULATOR_ONLY),)
$(error $(EMULATOR_ONLY): $(CHOSEN) only builds and cleans (make $(firstword $(CHOSEN)), make $(firstword $(CHOSEN)) clean))
endif
endif
endif

all:
	$(foreach project,$(TARGETS),$(MAKE) -C $(project) &&) true

# A project named alone is built; with a command, the command is what runs
$(PROJECTS):
	$(if $(ACTIONS),@:,$(MAKE) -C $@)

$(ONCE):
	$(MAKE) -C $(firstword $(filter $(CONSOLES),$(TARGETS)) ps3) $@

EACH := $(filter-out all art $(ONCE),$(ACTIONS))
ifneq ($(EACH),)
$(EACH):
	$(foreach project,$(TARGETS),$(if $(filter $(EMULATORS),$(project)),$(if $(filter $@,$(EMULATOR_ACTIONS)),$(MAKE) -C $(project) $@ &&),$(if $(filter psp,$(project)),$(if $(filter $@,$(PSP_ACTIONS)),$(MAKE) -C $(project) $@ &&),$(MAKE) -C $(project) $@ &&))) true
endif

# Every app's art, from one design: run it, then review and commit the images
art:
	python3 shared/tools/make_app_art.py

.PHONY: all art $(PROJECTS) $(ONCE) $(EACH)
