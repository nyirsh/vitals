# The crypto timing on the Vita (main.c, ../../../shared/tests/crypto-timing): vitals-timing.vpk, title
# VTLT00001, with Mbed TLS built as vitals-ssl builds it (../../vitals-ssl/crypto, Release as there)
cmake_minimum_required(VERSION 3.16)
project(vitals_crypto_timing C)
set(CMAKE_C_STANDARD 11)

include("$ENV{VITASDK}/share/vita.cmake" REQUIRED)

include(${CMAKE_CURRENT_SOURCE_DIR}/../../dependencies.cmake)
vitals_download("${VITALS_MBEDTLS_URL}" "${VITALS_MBEDTLS_SHA256}" VITALS_MBEDTLS_ARCHIVE)
add_subdirectory(../../vitals-ssl/crypto "${CMAKE_CURRENT_BINARY_DIR}/mbedtls")

set(SHARED ${CMAKE_CURRENT_SOURCE_DIR}/../../../shared/tests/crypto-timing)
add_executable(crypto-timing main.c ${SHARED}/timing.c ../../vitals-ssl/src/platform_shims.c)
target_include_directories(crypto-timing PRIVATE ${SHARED} ../../vitals-ssl/src)
target_compile_options(crypto-timing PRIVATE -Wall -Wextra -Werror -O2)
target_link_libraries(crypto-timing PRIVATE tfpsacrypto
    SceRtc_stub SceLibKernel_stub SceIofilemgr_stub SceKernelThreadMgr_stub SceProcessmgr_stub SceSysmem_stub)

vita_create_self(eboot.bin crypto-timing)

# The vitals app's bubble and LiveArea, so the Vita starts it as any app
set(APP_SYS ${CMAKE_CURRENT_SOURCE_DIR}/../../vitals-app/sce_sys)
vita_create_vpk(vitals-timing.vpk VTLT00001 eboot.bin
    VERSION 01.00
    NAME "vitals timing"
    FILE ${APP_SYS}/icon0.png sce_sys/icon0.png
         ${APP_SYS}/livearea/contents/bg.png sce_sys/livearea/contents/bg.png
         ${APP_SYS}/livearea/contents/startup.png sce_sys/livearea/contents/startup.png
         ${APP_SYS}/livearea/contents/template.xml sce_sys/livearea/contents/template.xml)
