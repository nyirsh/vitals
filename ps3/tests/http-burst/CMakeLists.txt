# The burst (source/main.c): many HTTPS requests at once through libhttp and libssl, in RPCS3
# (tools/http_burst.sh)
cmake_minimum_required(VERSION 3.20)
project(vitals-ps3-http-burst C)

include(ps3-self)

# cellHttp and cellSsl by NID, as the probe and vitals' libhttp import them: PS3DK's stubs lack
# some (cellSslGetMemoryInfo)
ps3_prx_stub_library(probe_cellhttp_stub EXPORTS ${CMAKE_CURRENT_SOURCE_DIR}/../http-probe/cellhttp_imports.yml)
ps3_prx_stub_library(vitals_cellssl_stub EXPORTS ${CMAKE_CURRENT_SOURCE_DIR}/../../vitals-http/cellssl_imports.yml)

add_executable(http-burst source/main.c)
target_compile_options(http-burst PRIVATE -Wall -Wextra)
target_link_libraries(http-burst PRIVATE probe_cellhttp_stub vitals_cellssl_stub net_stub fs_stub sysmodule_stub c_stub
	sysutil rt lv2 m)
ps3_add_self(http-burst)
