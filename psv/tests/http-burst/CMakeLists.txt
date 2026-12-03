# The burst on the Vita (main.c): vitals-burst.vpk, title VTLB00001, for tools/http_burst.sh
cmake_minimum_required(VERSION 3.16)
project(vitals_http_burst C)
set(CMAKE_C_STANDARD 11)

include("$ENV{VITASDK}/share/vita.cmake" REQUIRED)

add_executable(http-burst main.c)
target_compile_options(http-burst PRIVATE -Wall -Wextra -Werror -O2)
target_link_libraries(http-burst PRIVATE
    SceHttp_stub SceSsl_stub SceNet_stub SceNetCtl_stub SceSysmodule_stub
    SceLibKernel_stub SceIofilemgr_stub SceKernelThreadMgr_stub SceProcessmgr_stub)

vita_create_self(eboot.bin http-burst)

# The vitals app's bubble and LiveArea, so the Vita starts it as any app
set(APP_SYS ${CMAKE_CURRENT_SOURCE_DIR}/../../vitals-app/sce_sys)
vita_create_vpk(vitals-burst.vpk VTLB00001 eboot.bin
    VERSION 01.00
    NAME "vitals burst"
    FILE ${APP_SYS}/icon0.png sce_sys/icon0.png
         ${APP_SYS}/livearea/contents/bg.png sce_sys/livearea/contents/bg.png
         ${APP_SYS}/livearea/contents/startup.png sce_sys/livearea/contents/startup.png
         ${APP_SYS}/livearea/contents/template.xml sce_sys/livearea/contents/template.xml)
