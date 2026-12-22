# Mbed TLS 4.2 and TF-PSA-Crypto for the PSP's vitals-ssl, as static libraries its Makefile links
# (and the app's, with curl on them, below):
# the patches and TLS options are every console's (../../../shared/mbedtls), the crypto options and
# mutexes here. Built in the pspdev image by ../Makefile (cmake -S crypto)
cmake_minimum_required(VERSION 3.16)
project(vitals_psp_mbedtls C)
include("${CMAKE_CURRENT_LIST_DIR}/../../dependencies.cmake")
vitals_download("${VITALS_MBEDTLS_URL}" "${VITALS_MBEDTLS_SHA256}" VITALS_MBEDTLS_ARCHIVE)

set(VITALS_SHARED_MBEDTLS "${CMAKE_CURRENT_LIST_DIR}/../../../shared/mbedtls")
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(GEN_FILES OFF CACHE BOOL "" FORCE)
set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)
set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
set(MBEDTLS_USER_CONFIG_FILE "${VITALS_SHARED_MBEDTLS}/mbedtls_user_config.h" CACHE FILEPATH "" FORCE)
set(VITALS_PSA_USER_CONFIG "${CMAKE_CURRENT_LIST_DIR}/psa_user_config.h")
include("${VITALS_SHARED_MBEDTLS}/crypto.cmake")
vitals_psa_config(VITALS_PSA_CONFIG_FILE "${VITALS_PSA_USER_CONFIG}" "${CMAKE_CURRENT_LIST_DIR}/psa_lite_config.h")
set(TF_PSA_CRYPTO_USER_CONFIG_FILE "${VITALS_PSA_CONFIG_FILE}" CACHE FILEPATH "" FORCE)

include(FetchContent)
include_directories(BEFORE "${CMAKE_CURRENT_LIST_DIR}")
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()
# The same patches as the other consoles' (see psv/vitals-ssl/crypto/CMakeLists.txt for each one's why)
FetchContent_Declare(vitals_mbedtls
    URL "${VITALS_MBEDTLS_ARCHIVE}"
    URL_HASH SHA256=${VITALS_MBEDTLS_SHA256}
    PATCH_COMMAND ${CMAKE_COMMAND} -DPATCH_FILE=${VITALS_SHARED_MBEDTLS}/rsa-client.patch
        -DPATCH_MARKER=ssl_write_encrypted_pms
        -DPATCH_SOURCE=library/ssl_tls12_client.c
        -P ${VITALS_SHARED_MBEDTLS}/apply_patch.cmake
    COMMAND ${CMAKE_COMMAND} -DPATCH_FILE=${VITALS_SHARED_MBEDTLS}/offer-unknown-ciphersuites.patch
        -DPATCH_MARKER=mbedtls_ssl_conf_offer_unknown_ciphersuites
        -P ${VITALS_SHARED_MBEDTLS}/apply_patch.cmake
    COMMAND ${CMAKE_COMMAND} -DPATCH_FILE=${VITALS_SHARED_MBEDTLS}/certificate-request-callback.patch
        -DPATCH_MARKER=mbedtls_ssl_conf_cert_request_cb
        -P ${VITALS_SHARED_MBEDTLS}/apply_patch.cmake
    COMMAND ${CMAKE_COMMAND} -DPATCH_FILE=${VITALS_SHARED_MBEDTLS}/pkcs8-rsa-public-key.patch
        "-DPATCH_MARKER=vitals: the public half too"
        -DPATCH_SOURCE=tf-psa-crypto/extras/pkparse.c
        -P ${VITALS_SHARED_MBEDTLS}/apply_patch.cmake
    COMMAND ${CMAKE_COMMAND} -DPATCH_FILE=${VITALS_SHARED_MBEDTLS}/signature-memo.patch
        -DPATCH_MARKER=mbedtls_x509_crt_signature_memo
        -DPATCH_SOURCE=library/x509_crt.c
        -P ${VITALS_SHARED_MBEDTLS}/apply_patch.cmake
    COMMAND ${CMAKE_COMMAND} -DPATCH_FILE=${VITALS_SHARED_MBEDTLS}/handshake-facts.patch
        -DPATCH_MARKER=mbedtls_ssl_vitals_resumed
        -P ${VITALS_SHARED_MBEDTLS}/apply_patch.cmake
    COMMAND ${CMAKE_COMMAND} -DPATCH_FILE=${VITALS_SHARED_MBEDTLS}/x25519mlkem768.patch
        -DPATCH_MARKER=MBEDTLS_SSL_IANA_TLS_GROUP_X25519MLKEM768
        -DPATCH_SOURCE=include/mbedtls/ssl.h
        -P ${VITALS_SHARED_MBEDTLS}/apply_patch.cmake
    # The PSP's own: less code, behind its lite options
    COMMAND ${CMAKE_COMMAND} -DPATCH_FILE=${CMAKE_CURRENT_LIST_DIR}/smaller-code.patch
        -DPATCH_MARKER=MBEDTLS_SHA1_SMALLER
        -DPATCH_SOURCE=tf-psa-crypto/drivers/builtin/src/sha1.c
        -P ${VITALS_SHARED_MBEDTLS}/apply_patch.cmake
)
FetchContent_MakeAvailable(vitals_mbedtls)
# newlib has no inet_pton for it; Mbed TLS has its own parser
target_compile_definitions(mbedx509 PRIVATE MBEDTLS_TEST_SW_INET_PTON)
# A module's code: no small-data section (-G0), each function in its own section so the link keeps
# only what's used, no unwind tables, and optimized again as a whole when libssl links (-flto, fat
# objects so a link without it still works; the archives through gcc-ar, which keeps their symbols),
# knowing which pointers can't meet (-fipa-pta, some 1.7 KB smaller)
set(VITALS_PSP_FLAGS -G0 -fipa-pta -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables -fno-unwind-tables
    -flto -ffat-lto-objects)
# With OPTIMIZE=SIZE also the options that make this code smaller on the PSP's compiler, each found by
# trying it (some 5 KB together); libssl's own code is built with them too (../Makefile)
if(VITALS_OPTIMIZE_UPPER STREQUAL "SIZE")
    file(READ "${CMAKE_CURRENT_LIST_DIR}/small-flags.txt" VITALS_SMALL_FLAGS)
    string(STRIP "${VITALS_SMALL_FLAGS}" VITALS_SMALL_FLAGS)
    string(REGEX REPLACE "[ \n]+" ";" VITALS_SMALL_FLAGS "${VITALS_SMALL_FLAGS}")
    list(APPEND VITALS_PSP_FLAGS ${VITALS_SMALL_FLAGS})
endif()
foreach(target mbedtls mbedx509 tfpsacrypto)
    target_include_directories(${target} PUBLIC "${CMAKE_CURRENT_LIST_DIR}")
    target_compile_options(${target} PRIVATE -Os ${VITALS_PSP_FLAGS})
endforeach()
# With OPTIMIZE=SIZE only the big numbers' inner loops stay at -O2: a handshake spends its time in
# them, and with the elliptic curves and the rest of the big numbers at -Os too, some 11 KB smaller,
# and the options above, its steps take up to 15% longer: 2 to 12 ms each, 25 ms for P-384
# (../../../shared/tests/crypto-timing in the emulator)
vitals_crypto_optimize(${VITALS_PSP_FLAGS} HOT bignum_core.c)
# And AES-GCM, which most connections' data goes through, without the options above that cost it a
# tenth of its speed: 60 bytes
if(VITALS_OPTIMIZE_UPPER STREQUAL "SIZE")
    set_property(SOURCE "${vitals_mbedtls_SOURCE_DIR}/tf-psa-crypto/drivers/builtin/src/gcm.c"
        TARGET_DIRECTORY builtin APPEND PROPERTY COMPILE_OPTIONS -fguess-branch-probability
        -finline-functions -fmove-loop-invariants -fshrink-wrap -fssa-phiopt -ftree-ch
        -ftree-dominator-opts -ftree-loop-im -ftree-phiprop -ftree-scev-cprop)
endif()

# curl on this Mbed TLS for the app's downloads (../../../shared/curl), as the other consoles' apps:
# the app's own TLS, so an update works whatever the PSP's libssl is. Its sockets and resolver are
# newlib's (pspdev's libcglue), on the network the app starts itself (http_network_wait)
add_subdirectory("${CMAKE_CURRENT_LIST_DIR}/../../../shared/curl" "${CMAKE_BINARY_DIR}/curl")
target_compile_options(libcurl_static PRIVATE -Os -G0 -ffunction-sections -fdata-sections
    -fno-asynchronous-unwind-tables -fno-unwind-tables)
