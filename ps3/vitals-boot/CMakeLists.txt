cmake_minimum_required(VERSION 3.20)
project(vitals-ps3-plugin C ASM)

include(ps3-self)
# vitals_add_prx: the module laid out as a console loads it (cmake/vitals.cmake)
include(${CMAKE_CURRENT_SOURCE_DIR}/../cmake/vitals.cmake)
# VERSION's number, for the boot popup's title (version.cmake, the Vita's)
include(${CMAKE_CURRENT_SOURCE_DIR}/../../version.cmake)

# The debug log, a build per level as libssl's and libhttp's (src/boot.c says what each logs)
set(VITALS_DEBUG 0 CACHE STRING "Log in vitals.log: 0 none, 1 what happened at boot, 2 also addresses, codes and times")
if(NOT VITALS_DEBUG MATCHES "^[012]$")
	message(FATAL_ERROR "VITALS_DEBUG is 0, 1 or 2")
endif()

# vitals' TLS for the XMB itself, off: vitals' libssl and libhttp written over the XMB's own SSL-C and
# libhttp, as one image (../vitals-xmb/src/xmb.c, xmb_in_place.c, make xmb-image), nothing loaded
# beside them (make plugin XMB=1); with VITALS_XMB_DRY_RUN, all but the writing (make plugin XMB=dry).
# The image's system imports are the plugin's own, so it imports what the modules do
# (VITALS_XMB_MODULES, their paths)
option(VITALS_XMB "Write vitals' libssl and libhttp over the XMB's own SSL-C and libhttp" OFF)
option(VITALS_XMB_DRY_RUN "With VITALS_XMB, check and load everything but write nothing" OFF)
set(VITALS_XMB_MODULES "" CACHE STRING "vitals' libssl.prx and libhttp.prx, for the XMB build's imports")
set(VITALS_BOOT_DEFINITIONS VITALS_DEBUG=${VITALS_DEBUG} VITALS_VERSION="${VITALS_VERSION}"
	VITALS_LOG_NAME="vitals-boot" VITALS_LOG_PLAIN)
set(VITALS_BOOT_SOURCES src/boot.c ../../shared/src/host_map.c)
set(VITALS_BOOT_STUBS ${VITALS_STUB_LV2})
set(VITALS_BOOT_IMPORTS_OF)
if(VITALS_XMB)
	if(NOT VITALS_XMB_MODULES)
		message(FATAL_ERROR "VITALS_XMB needs VITALS_XMB_MODULES")
	endif()
	list(APPEND VITALS_BOOT_DEFINITIONS VITALS_XMB)
	if(VITALS_XMB_DRY_RUN)
		list(APPEND VITALS_BOOT_DEFINITIONS VITALS_XMB_DRY_RUN)
	endif()
	list(APPEND VITALS_BOOT_SOURCES ../vitals-xmb/src/xmb.c ../vitals-xmb/src/xmb_in_place.c)
	# For diagnosis: the XMB code's own log level, apart from the rest of the plugin's (VITALS_DEBUG)
	set(VITALS_XMB_DEBUG "" CACHE STRING "For diagnosis: xmb.c's and xmb_in_place.c's log level, else VITALS_DEBUG's")
	if(NOT VITALS_XMB_DEBUG STREQUAL "")
		if(NOT VITALS_XMB_DEBUG MATCHES "^[012]$")
			message(FATAL_ERROR "VITALS_XMB_DEBUG is 0, 1 or 2")
		endif()
		set_source_files_properties(../vitals-xmb/src/xmb.c ../vitals-xmb/src/xmb_in_place.c PROPERTIES
			COMPILE_OPTIONS "-UVITALS_DEBUG;-DVITALS_DEBUG=${VITALS_XMB_DEBUG}")
		# boot.c's log sink, which they need whatever the rest's level
		list(APPEND VITALS_BOOT_DEFINITIONS VITALS_XMB_LOGS)
	endif()
	list(APPEND VITALS_BOOT_STUBS ${VITALS_STUB_NET} ${VITALS_STUB_FS})
	set(VITALS_BOOT_IMPORTS_OF IMPORTS_OF ${VITALS_XMB_MODULES})
elseif(VITALS_XMB_DRY_RUN)
	message(FATAL_ERROR "VITALS_XMB_DRY_RUN needs VITALS_XMB")
endif()

# The boot plugin Cobra loads into the XMB: redirects Sony's libssl to vitals' (src/boot.c), and
# gives the XMB vitals' TLS (../vitals-xmb/src/xmb.c)
# With the redirect list's parser, for the boot notification's count (../../shared/src/host_map.c)
# Compiled apart from its link, so its import stubs can be trimmed to what it calls (vitals_trimmed_stubs,
# cmake/vitals.cmake): it sits in the XMB the whole time
add_library(vitals_boot_code OBJECT ${VITALS_BOOT_SOURCES})
target_include_directories(vitals_boot_code PRIVATE ../common ../../shared/include ../vitals-xmb/src)
target_compile_options(vitals_boot_code PRIVATE -Os -Wall -Wextra -Werror
	-fno-asynchronous-unwind-tables -fno-unwind-tables)
target_compile_definitions(vitals_boot_code PRIVATE ${VITALS_BOOT_DEFINITIONS})
add_executable(vitals_boot $<TARGET_OBJECTS:vitals_boot_code>)
vitals_trimmed_stubs(vitals_boot OBJECTS vitals_boot_code STUBS ${VITALS_BOOT_STUBS} ${VITALS_BOOT_IMPORTS_OF})

vitals_add_prx(vitals_boot
    NAME vitals_boot
    VERSION 1.0
    OUTPUT_NAME vitals_boot.prx
    SIGN)

# The same plugin staying loaded once started, for checking that the loader takes it (see boot.c)
add_library(vitals_boot_stay_code OBJECT ${VITALS_BOOT_SOURCES})
target_include_directories(vitals_boot_stay_code PRIVATE ../common ../../shared/include ../vitals-xmb/src)
target_compile_definitions(vitals_boot_stay_code PRIVATE VITALS_BOOT_STAY ${VITALS_BOOT_DEFINITIONS})
target_compile_options(vitals_boot_stay_code PRIVATE -Os -Wall -Wextra -Werror
	-fno-asynchronous-unwind-tables -fno-unwind-tables)
add_executable(vitals_boot_stay $<TARGET_OBJECTS:vitals_boot_stay_code>)
vitals_trimmed_stubs(vitals_boot_stay OBJECTS vitals_boot_stay_code STUBS ${VITALS_BOOT_STUBS} ${VITALS_BOOT_IMPORTS_OF})
vitals_add_prx(vitals_boot_stay
    NAME vitals_boot
    VERSION 1.0
    OUTPUT_NAME vitals_boot_stay.prx
    SIGN)
