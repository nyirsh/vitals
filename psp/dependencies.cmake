# Pinned third-party sources for the PSP, downloaded into build/deps on first use: Mbed TLS 4.2, pinned
# for every console in ../shared/mbedtls/mbedtls.cmake
include("${CMAKE_CURRENT_LIST_DIR}/../shared/mbedtls/mbedtls.cmake")
# curl, the app's downloads (the latest Mozilla CA bundle, the new-release check): pinned for every
# console in ../shared/curl/curl.cmake
include("${CMAKE_CURRENT_LIST_DIR}/../shared/curl/curl.cmake")

set(VITALS_DEPS_DIR "${CMAKE_CURRENT_LIST_DIR}/build/deps")

# Downloads <url> into build/deps (skipped when the cached copy already matches <sha256>) and stores
# the local path in <out_var>; a failed or mismatching download stops the build
function(vitals_download url sha256 out_var)
    get_filename_component(name "${url}" NAME)
    set(path "${VITALS_DEPS_DIR}/${name}")
    file(DOWNLOAD "${url}" "${path}" EXPECTED_HASH SHA256=${sha256} STATUS status)
    list(GET status 0 code)
    if(NOT code EQUAL 0)
        file(REMOVE "${path}")
        message(FATAL_ERROR "Download of ${url} failed: ${status}")
    endif()
    set(${out_var} "${path}" PARENT_SCOPE)
endfunction()
