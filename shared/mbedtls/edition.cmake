# vitals' editions, both consoles': LITE (the default) leaves out the crypto no console client needs
# (psa_lite_config.h, next to this file), so libssl takes less memory; FULL builds Mbed TLS's full set.
# Each console's vitals-ssl/crypto includes this and calls vitals_psa_config with its own options file
set(VITALS_EDITION "LITE" CACHE STRING "LITE or FULL")
set_property(CACHE VITALS_EDITION PROPERTY STRINGS LITE FULL)
string(TOUPPER "${VITALS_EDITION}" VITALS_EDITION_UPPER)
if(NOT VITALS_EDITION_UPPER MATCHES "^(LITE|FULL)$")
    message(FATAL_ERROR "VITALS_EDITION must be LITE or FULL, not ${VITALS_EDITION}")
endif()

# Sets result to the options file Mbed TLS is given: one written into the build that includes the
# console's own (console_config) and, in the lite edition, psa_lite_config.h after it. Mbed TLS hands
# that file's name on to every target linking it (a PUBLIC definition), so libssl and the library
# always see the same options, as the sizes of some of PSA's structures depend on them
function(vitals_psa_config result console_config)
    set(content "/* Written by edition.cmake: the ${VITALS_EDITION_UPPER} edition's crypto options */\n")
    string(APPEND content "#include \"${console_config}\"\n")
    if(VITALS_EDITION_UPPER STREQUAL "LITE")
        string(APPEND content "#include \"${CMAKE_CURRENT_FUNCTION_LIST_DIR}/psa_lite_config.h\"\n")
    endif()
    set(file "${CMAKE_CURRENT_BINARY_DIR}/vitals_psa_config.h")
    # Only rewritten when it changes, so an unchanged edition rebuilds nothing
    file(CONFIGURE OUTPUT "${file}" CONTENT "${content}" @ONLY)
    set(${result} "${file}" PARENT_SCOPE)
    message(STATUS "vitals: ${VITALS_EDITION_UPPER} edition")
endfunction()
