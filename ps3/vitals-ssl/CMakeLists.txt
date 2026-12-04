cmake_minimum_required(VERSION 3.20)
project(vitals-ps3-ssl C ASM)

# PS3DK's CMake support (the vitals-ps3-sdk image): ps3_add_prx links the module and turns it into a PRX
include(ps3-self)
# vitals_add_prx: the module laid out as a console loads it (cmake/vitals.cmake)
include(${CMAKE_CURRENT_SOURCE_DIR}/../cmake/vitals.cmake)

# TLS is Mbed TLS 4.2 with TF-PSA-Crypto, patched as vitals' (crypto/)
include(${CMAKE_CURRENT_SOURCE_DIR}/../dependencies.cmake)
vitals_download("${VITALS_MBEDTLS_URL}" "${VITALS_MBEDTLS_SHA256}" VITALS_MBEDTLS_ARCHIVE)
add_subdirectory(crypto)

# The debug log (0, 1 or 2: src/vs.h says what each logs), and whether to connect without libhttp's certificate check,
# which can't be called until the certificate functions are written (for trying the rest)
set(VITALS_DEBUG 0 CACHE STRING "Log on the TTY and in vitals.log: 0 none, 1 calls and connections, 2 also reads, writes and HTTP headers")
if(NOT VITALS_DEBUG MATCHES "^[012]$")
	message(FATAL_ERROR "VITALS_DEBUG is 0, 1 or 2")
endif()
option(VITALS_SSL_UNVERIFIED "Connect without checking the server's certificate (testing only)" OFF)

# The library (src/core.c), connections (src/connection.c), on the platform layer (src/platform/);
# the functions not written yet say they were called (src/spike.c)
add_library(libssl_code OBJECT
	src/core.c
	src/ca_store.c
	src/ca_saved.c
	../../shared/src/ca_scan.c
	../../shared/src/signature_memo.c
	../../shared/src/session_cache.c
	src/sha1.c
	src/certificate.c
	src/connection.c
	src/public.c
	src/spike.c
	src/exports.S
	src/platform/crypto_platform.c
	src/platform/gmtime.c
	src/platform/libc.c
	src/platform/platform_ps3.c
	src/platform/pool.c)
target_compile_definitions(libssl_code PRIVATE VITALS_DEBUG=${VITALS_DEBUG})
if(VITALS_SSL_UNVERIFIED)
	target_compile_definitions(libssl_code PRIVATE VITALS_SSL_UNVERIFIED=1)
	message(WARNING "VITALS_SSL_UNVERIFIED: servers' certificates aren't checked")
endif()
target_include_directories(libssl_code PRIVATE src src/platform ../common ../../shared/include ../vitals-xmb/src)
# The release (../../VERSION) in the module's marker (common/vitals_marker.h)
include(${CMAKE_CURRENT_SOURCE_DIR}/../../version.cmake)
target_compile_definitions(libssl_code PRIVATE VITALS_VERSION="${VITALS_VERSION}")
# No unwind tables (C++ exceptions' and debuggers'; C never reads them): 65 KB less code
target_compile_options(libssl_code PRIVATE -Os -Wall -Wextra -Werror -ffunction-sections -fdata-sections
	-fno-asynchronous-unwind-tables -fno-unwind-tables)
# Mbed TLS's headers and its options file (a PUBLIC definition), for the code
target_link_libraries(libssl_code PRIVATE mbedtls mbedx509 tfpsacrypto)
# The module: that code, linked with the import stubs it calls
add_executable(libssl $<TARGET_OBJECTS:libssl_code>)
# No libc of its own: what Mbed TLS needs from one is liblv2's (src/platform/libc.c), as Sony's
# libssl, so anything else it reaches for fails the link
target_link_options(libssl PRIVATE -nodefaultlibs -Wl,--gc-sections
	# Where each function lands, for reading a crash's address (build/vitals-ssl/libssl.map)
	"-Wl,-Map=${CMAKE_CURRENT_BINARY_DIR}/libssl.map")
target_link_libraries(libssl PRIVATE mbedtls mbedx509 tfpsacrypto gcc)
# liblv2, libnet and libfs, with only the functions libssl calls (cmake/vitals.cmake)
vitals_trimmed_stubs(libssl OBJECTS libssl_code ARCHIVES mbedtls mbedx509 tfpsacrypto
	STUBS ${VITALS_STUB_LV2} ${VITALS_STUB_NET} ${VITALS_STUB_FS})

# The module info as Sony's: cellSsl_Library 1.1, attributes 0x0006. The XMB's copy
# (VITALS_SSL_XMB_COPY, system/libssl-xmb.sprx) has a name of its own, no attributes and no cellSsl
# library, as the XMB already has Sony's: the boot plugin takes its functions from module_start
# (vitals-xmb/src/vitals_xmb.h), so nothing in the XMB can link to it
option(VITALS_SSL_XMB_COPY "libssl for the XMB: no cellSsl library, a module name of its own" OFF)
if(VITALS_SSL_XMB_COPY)
	target_compile_definitions(libssl_code PRIVATE VITALS_SSL_XMB_COPY=1)
	set(VITALS_SSL_MODULE_NAME vitals_ssl_xmb)
	set(VITALS_SSL_MODULE_ATTRIBUTES 0x0000)
else()
	set(VITALS_SSL_MODULE_NAME cellSsl_Library)
	set(VITALS_SSL_MODULE_ATTRIBUTES 0x0006)
endif()
vitals_add_prx(libssl
	NAME ${VITALS_SSL_MODULE_NAME}
	VERSION 1.1
	ATTRIBUTES ${VITALS_SSL_MODULE_ATTRIBUTES}
	OUTPUT_NAME libssl.prx
	SIGN)
