# vitals_add_prx(target <ps3_add_prx arguments>): PS3DK's ps3_add_prx with vitals' linker script
# (vitals-prx.ld: code and data in separate segments, with the flags Sony's modules have), then
# tools/ps3_hw_layout.py (Sony's ELF flags, and a check of the two segments), tools/toc_restore.py
# (the TOC restored after each call to an import, which PS3DK does for apps only) and both containers
# made again from the result: <stem>.sprx (real-signed) and <stem>.fake.sprx. A console's kernel
# refuses PS3DK's own layout, a single segment that can be written and executed.
find_package(Python3 REQUIRED COMPONENTS Interpreter)

set(VITALS_PRX_LINKER_SCRIPT "${CMAKE_CURRENT_LIST_DIR}/vitals-prx.ld")

function(vitals_add_prx target)
    cmake_parse_arguments(_VAP "" "OUTPUT_NAME" "" ${ARGN})
    # ps3_add_prx then leaves the link to this function
    set(_PS3_PRX_SKIP_LINK_FLAGS TRUE)
    target_link_options(${target} PRIVATE
        "-specs=${PS3DK}/ppu/lib/lv2-prx.specs"
        "-nostartfiles"
        "-Wl,-q"
        "-Wl,-T,${VITALS_PRX_LINKER_SCRIPT}")
    target_link_libraries(${target} PRIVATE "${PS3DK}/ppu/lib/lv2-prx-crt.o")
    set_property(TARGET ${target} APPEND PROPERTY LINK_DEPENDS "${VITALS_PRX_LINKER_SCRIPT}")
    ps3_add_prx(${target} OUTPUT_NAME ${_VAP_OUTPUT_NAME} ${_VAP_UNPARSED_ARGUMENTS})

    get_filename_component(_stem "${_VAP_OUTPUT_NAME}" NAME_WE)
    set(_prx "${CMAKE_CURRENT_BINARY_DIR}/${_VAP_OUTPUT_NAME}")
    add_custom_command(TARGET ${target} POST_BUILD
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../tools/ps3_hw_layout.py" "${_prx}"
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../tools/toc_restore.py" "${_prx}"
        COMMAND "${PS3_TOOL_make_sprx}" "${_prx}" "${CMAKE_CURRENT_BINARY_DIR}/${_stem}.sprx"
        COMMAND "${PS3_TOOL_fself}" "${_prx}" "${CMAKE_CURRENT_BINARY_DIR}/${_stem}.fake.sprx"
        COMMENT "vitals: ${_VAP_OUTPUT_NAME} checked and signed again"
        VERBATIM)
endfunction()

# vitals_trimmed_stubs(<target> OBJECTS <object library> [ARCHIVES <static library targets>...]
#                      STUBS <archive>=<yaml>[=<renames>]... [IMPORTS_OF <prx>...])
# Links <target> with import stubs of only the functions its code calls (tools/trim_stubs.py), in
# place of PS3DK's whole libraries: 52 bytes of code and its tables less for each function it doesn't.
# <target>'s code is <object library>'s; the ARCHIVES it links are read too, and what both call is
# followed through the libraries every PRX links after them (VITALS_DEFAULT_LIBRARIES: libc, liblv2's
# wrappers...). STUBS name each library's PS3DK YAML (and for libnet its renames). A call to a
# function outside them fails the link. IMPORTS_OF names PRXs whose imports from those libraries
# are kept too, uncalled (tools/trim_stubs.py --imports-of)
# The libraries lv2-prx.specs links every PRX with, but for the stubs, and the start code: what
# reaches a stub only through them counts too
execute_process(COMMAND "${CMAKE_C_COMPILER}" -print-file-name=libc.a OUTPUT_VARIABLE _vitals_libc
    OUTPUT_STRIP_TRAILING_WHITESPACE)
get_filename_component(_vitals_libc_dir "${_vitals_libc}" DIRECTORY)
execute_process(COMMAND "${CMAKE_C_COMPILER}" -print-libgcc-file-name OUTPUT_VARIABLE _vitals_libgcc
    OUTPUT_STRIP_TRAILING_WHITESPACE)
set(VITALS_DEFAULT_LIBRARIES "${_vitals_libc_dir}/libsysbase.a" "${_vitals_libc}" "${_vitals_libc_dir}/librt.a"
    "${PS3DK}/ppu/lib/liblv2.a" "${_vitals_libgcc}")
foreach(_library IN LISTS VITALS_DEFAULT_LIBRARIES)
    if(NOT EXISTS "${_library}")
        message(FATAL_ERROR "vitals_trimmed_stubs: ${_library} not found (a library every PRX links)")
    endif()
endforeach()
# PS3DK's stub lists, as its own stub archives are built from them: liblv2, libnet (then renamed by
# sdk/libnet/raw-symbols.txt) and libfs
get_filename_component(VITALS_PS3DK_SOURCE "${CMAKE_TOOLCHAIN_FILE}" DIRECTORY)
get_filename_component(VITALS_PS3DK_SOURCE "${VITALS_PS3DK_SOURCE}" DIRECTORY)
set(VITALS_STUB_LV2 "lv2=${VITALS_PS3DK_SOURCE}/tools/nidgen/nids/extracted/liblv2_stub.yaml")
set(VITALS_STUB_NET "net=${VITALS_PS3DK_SOURCE}/tools/nidgen/nids/extracted/libnet_stub.yaml=${VITALS_PS3DK_SOURCE}/sdk/libnet/raw-symbols.txt")
set(VITALS_STUB_FS "fs=${VITALS_PS3DK_SOURCE}/tools/nidgen/nids/cellFs.yaml")

function(vitals_trimmed_stubs target)
    cmake_parse_arguments(_VTS "" "OBJECTS" "ARCHIVES;STUBS;IMPORTS_OF" ${ARGN})
    get_filename_component(_bin "${CMAKE_C_COMPILER}" DIRECTORY)
    set(_dir "${CMAKE_CURRENT_BINARY_DIR}/${target}_stubs")
    set(_inputs "$<TARGET_OBJECTS:${_VTS_OBJECTS}>")
    foreach(_archive IN LISTS _VTS_ARCHIVES)
        list(APPEND _inputs "$<TARGET_FILE:${_archive}>")
    endforeach()
    set(_outputs "")
    set(_files "")
    set(_arguments "")
    foreach(_stub IN LISTS _VTS_STUBS)
        string(REPLACE "=" ";" _parts "${_stub}")
        list(GET _parts 0 _name)
        list(REMOVE_AT _parts 0)
        foreach(_file IN LISTS _parts)
            if(NOT EXISTS "${_file}")
                message(FATAL_ERROR "vitals_trimmed_stubs: ${_file} not found (PS3DK's stub lists)")
            endif()
        endforeach()
        list(APPEND _files ${_parts})
        list(APPEND _outputs "${_dir}/lib${_name}_stub.a")
        list(APPEND _arguments --stub "${_stub}")
    endforeach()
    add_custom_command(
        OUTPUT ${_outputs}
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../tools/trim_stubs.py"
            --toolchain-bin "${_bin}" --nidgen "${PS3_TOOL_nidgen}" --out-dir "${_dir}"
            ${_arguments} --inputs ${_inputs} "${PS3DK}/ppu/lib/lv2-prx-crt.o"
            --libraries ${VITALS_DEFAULT_LIBRARIES} --imports-of ${_VTS_IMPORTS_OF}
        DEPENDS ${_inputs} ${_files} ${_VTS_IMPORTS_OF} "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../tools/trim_stubs.py"
        COMMENT "vitals: ${target}'s import stubs, only what it calls"
        COMMAND_EXPAND_LISTS
        VERBATIM)
    add_custom_target(${target}_stubs DEPENDS ${_outputs})
    # Whole, so their functions are defined before the libraries linked after them (liblv2's
    # sysThreadCreate, say) look for them: a function they miss then pulls in PS3DK's whole archive
    # too, which defines the rest a second time and fails the link
    target_link_libraries(${target} PRIVATE -Wl,--whole-archive ${_outputs} -Wl,--no-whole-archive)
    add_dependencies(${target} ${target}_stubs)
endfunction()
