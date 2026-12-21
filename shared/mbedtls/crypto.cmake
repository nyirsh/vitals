# How both consoles build Mbed TLS (make's CRYPTO, CIPHERS and OPTIMIZE; each console's
# vitals-ssl/crypto includes this):
#   VITALS_CIPHERS   LITE (the default) leaves out the crypto no console client needs
#                    (psa_lite_config.h, next to this file); FULL builds Mbed TLS's full set
#   VITALS_OPTIMIZE  SIZE (the default) builds TF-PSA-Crypto's algorithms with -Os, but for the math a
#                    handshake spends its time in and the bulk ciphers and hashes, kept at -O2: as fast
#                    as SPEED on the PS3 (tests/crypto-timing), with libssl a 64 KB page smaller
#                    there; SPEED builds them all with -O2
# make's CRYPTO=LITE|FULL sets both at once (LITE: LITE and SIZE; FULL: FULL and SPEED)
set(VITALS_CIPHERS "LITE" CACHE STRING "LITE or FULL")
set_property(CACHE VITALS_CIPHERS PROPERTY STRINGS LITE FULL)
set(VITALS_OPTIMIZE "SIZE" CACHE STRING "SIZE or SPEED")
set_property(CACHE VITALS_OPTIMIZE PROPERTY STRINGS SIZE SPEED)
string(TOUPPER "${VITALS_CIPHERS}" VITALS_CIPHERS_UPPER)
string(TOUPPER "${VITALS_OPTIMIZE}" VITALS_OPTIMIZE_UPPER)
if(NOT VITALS_CIPHERS_UPPER MATCHES "^(LITE|FULL)$")
    message(FATAL_ERROR "VITALS_CIPHERS must be LITE or FULL, not ${VITALS_CIPHERS}")
endif()
if(NOT VITALS_OPTIMIZE_UPPER MATCHES "^(SIZE|SPEED)$")
    message(FATAL_ERROR "VITALS_OPTIMIZE must be SIZE or SPEED, not ${VITALS_OPTIMIZE}")
endif()
message(STATUS "vitals: ciphers ${VITALS_CIPHERS_UPPER}, optimized for ${VITALS_OPTIMIZE_UPPER}")

# Sets result to the options file Mbed TLS is given: one written into the build that includes the
# console's own (console_config) and, with the lite ciphers, psa_lite_config.h after it, then the
# console's own lite options when it has them (a third argument: what LITE also leaves out there,
# where libssl has less memory than the others give it). Mbed TLS
# hands that file's name on to every target linking it (a PUBLIC definition), so libssl and the
# library always see the same options, as the sizes of some of PSA's structures depend on them
function(vitals_psa_config result console_config)
    set(content "/* Written by crypto.cmake: the ${VITALS_CIPHERS_UPPER} ciphers' crypto options */\n")
    string(APPEND content "#include \"${console_config}\"\n")
    if(VITALS_CIPHERS_UPPER STREQUAL "LITE")
        string(APPEND content "#include \"${CMAKE_CURRENT_FUNCTION_LIST_DIR}/psa_lite_config.h\"\n")
        if(ARGC GREATER 2)
            string(APPEND content "#include \"${ARGV2}\"\n")
        endif()
    endif()
    set(file "${CMAKE_CURRENT_BINARY_DIR}/vitals_psa_config.h")
    # Only rewritten when it changes, so unchanged settings rebuild nothing
    file(CONFIGURE OUTPUT "${file}" CONTENT "${content}" @ONLY)
    set(${result} "${file}" PARENT_SCOPE)
endfunction()

# TF-PSA-Crypto's algorithms, in targets of their own (builtin and its helpers) that the console's
# flags for mbedtls, mbedx509 and tfpsacrypto don't reach: OPTIMIZE's flags, after those given
# (the console's own, such as no unwind tables). Call after FetchContent_MakeAvailable.
# HOT <files>: with SIZE, the files kept at -O2 in place of the list below, for a console whose
# libssl has less memory than the others give it
function(vitals_crypto_optimize)
    cmake_parse_arguments(PARSE_ARGV 0 arg "" "" "HOT")
    set(flags ${arg_UNPARSED_ARGUMENTS})
    if(VITALS_OPTIMIZE_UPPER STREQUAL "SIZE")
        set(level -Os)
    else()
        set(level -O2)
    endif()
    foreach(target builtin everest extras p256-m platform pqcp utilities)
        if(TARGET ${target})
            target_compile_options(${target} PRIVATE ${level} ${flags})
        endif()
    endforeach()
    if(VITALS_OPTIMIZE_UPPER STREQUAL "SIZE")
        # What a handshake and a connection's data spend their time in, kept fast: big numbers,
        # elliptic curves, RSA, AES and GCM, SHA-1 and SHA-2 (a file's own options come after its
        # target's, so its -O2 wins)
        set(hot bignum.c bignum_core.c bignum_mod.c bignum_mod_raw.c ecp.c ecp_curves.c
            ecp_curves_new.c rsa.c aes.c gcm.c sha1.c sha256.c sha512.c)
        if(DEFINED arg_HOT)
            set(hot ${arg_HOT})
        endif()
        list(TRANSFORM hot PREPEND "${vitals_mbedtls_SOURCE_DIR}/tf-psa-crypto/drivers/builtin/src/")
        set_source_files_properties(${hot} TARGET_DIRECTORY builtin PROPERTIES COMPILE_OPTIONS -O2)
    endif()
endfunction()
