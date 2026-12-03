# The crypto timing on the PS3 (source/main.c, ../../../shared/tests/crypto-timing): crypto-timing.self,
# with Mbed TLS built as vitals' libssl builds it (../../vitals-ssl/crypto: the same flags), with the
# app's crypto options, which leave out only libssl's pool
cmake_minimum_required(VERSION 3.20)
project(vitals-ps3-crypto-timing C)

include(ps3-self)

include(${CMAKE_CURRENT_SOURCE_DIR}/../../dependencies.cmake)
vitals_download("${VITALS_MBEDTLS_URL}" "${VITALS_MBEDTLS_SHA256}" VITALS_MBEDTLS_ARCHIVE)
set(VITALS_PSA_USER_CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/../../vitals-app/crypto/psa_user_config.h")
add_subdirectory(../../vitals-ssl/crypto "${CMAKE_CURRENT_BINARY_DIR}/mbedtls")

set(SHARED ${CMAKE_CURRENT_SOURCE_DIR}/../../../shared/tests/crypto-timing)
add_executable(crypto-timing source/main.c ${SHARED}/timing.c
	../../vitals-ssl/src/platform/crypto_platform.c ../../vitals-ssl/src/platform/gmtime.c)
target_include_directories(crypto-timing PRIVATE ${SHARED} ../../vitals-ssl/src/platform)
target_compile_features(crypto-timing PRIVATE c_std_11)
target_compile_options(crypto-timing PRIVATE -O2 -Wall -Wextra -Werror)
target_link_libraries(crypto-timing PRIVATE tfpsacrypto rtc_stub fs_stub sysmodule_stub sysutil rt lv2 m)
ps3_add_self(crypto-timing)
