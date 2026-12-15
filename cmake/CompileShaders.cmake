# Compile GLSL compute shaders to SPIR-V at build time.
# SPDX-License-Identifier: GPL-3.0-or-later
#
#     add_spirv_shaders(<target>
#                       SOURCES      <a.comp> [<b.comp> ...]
#                       [INCLUDE_DIRS <dir> ...]
#                       [TARGET_ENV  <env>]    # default vulkan1.1
#                       [OUTPUT_DIR  <dir>]    # default <builddir>/spv
#                       [EMBED       <file.cpp>]
#                       [LIGHT       <a.comp> ...]) # of SOURCES, see below
#
# EMBED additionally generates a C++ source file holding the compiled modules
# as arrays, so that the binary carries its own kernels. The variable
# <target>_EMBED_SOURCE is set in the caller's scope to that file.
#
# Shaders are compiled here, never at run time: the miner must not depend on
# a shader compiler being installed on the mining machine.
#
# The Vulkan 1.1 target environment is the default deliberately. Compiling
# against a newer environment would silently permit instructions that mobile
# and older drivers cannot execute, and the failure would show up as a
# device-lost on someone else's hardware rather than as a build error here.

find_program(VKMINER_GLSLC NAMES glslc)
find_program(VKMINER_GLSLANG NAMES glslangValidator)

if(VKMINER_GLSLC)
    set(VKMINER_SHADER_COMPILER "${VKMINER_GLSLC}" CACHE INTERNAL "")
    set(VKMINER_SHADER_COMPILER_KIND glslc CACHE INTERNAL "")
elseif(VKMINER_GLSLANG)
    set(VKMINER_SHADER_COMPILER "${VKMINER_GLSLANG}" CACHE INTERNAL "")
    set(VKMINER_SHADER_COMPILER_KIND glslang CACHE INTERNAL "")
else()
    message(FATAL_ERROR
        "No GLSL compiler found. Install glslc or glslangValidator "
        "(Debian/Ubuntu: glslang-tools, or the LunarG Vulkan SDK).")
endif()

# Large kernels take several GB each to optimize, so under Ninja shader
# compiles get their own small pool; sources listed as LIGHT stay out of it.
set(VKMINER_SHADER_JOBS 3 CACHE STRING
    "Shader compiles run at once (Ninja only)")
set_property(GLOBAL APPEND PROPERTY JOB_POOLS
             vkminer_shaders=${VKMINER_SHADER_JOBS})

# Whether the compiler found above accepts a GLSL extension, so an optional
# module can be left out on an older compiler instead of failing the build.
#
#     vkminer_glsl_extension_supported(<extension> <result-var>)
function(vkminer_glsl_extension_supported extension result)
    set(dir "${CMAKE_CURRENT_BINARY_DIR}/glsl-probe")
    file(MAKE_DIRECTORY "${dir}")
    file(WRITE "${dir}/${extension}.comp"
         "#version 450\n#extension ${extension} : require\n"
         "layout(local_size_x = 1) in;\nvoid main() {}\n")
    if(VKMINER_SHADER_COMPILER_KIND STREQUAL glslc)
        set(cmd "${VKMINER_SHADER_COMPILER}" --target-env=vulkan1.1)
    else()
        set(cmd "${VKMINER_SHADER_COMPILER}" -V --target-env vulkan1.1)
    endif()
    execute_process(COMMAND ${cmd} -o "${dir}/${extension}.spv"
                            "${dir}/${extension}.comp"
                    RESULT_VARIABLE rc OUTPUT_QUIET ERROR_QUIET)
    if(rc EQUAL 0)
        set(${result} TRUE PARENT_SCOPE)
    else()
        set(${result} FALSE PARENT_SCOPE)
    endif()
endfunction()

function(add_spirv_shaders target)
    cmake_parse_arguments(ARG "" "TARGET_ENV;OUTPUT_DIR;EMBED"
                          "SOURCES;INCLUDE_DIRS;LIGHT" ${ARGN})

    if(NOT ARG_SOURCES)
        message(FATAL_ERROR "add_spirv_shaders(${target}): no SOURCES given")
    endif()
    if(NOT ARG_TARGET_ENV)
        set(ARG_TARGET_ENV vulkan1.1)
    endif()
    if(NOT ARG_OUTPUT_DIR)
        set(ARG_OUTPUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/spv")
    endif()

    # -I means the same thing to both compilers, which is the only reason the
    # shared GLSL under shaders/common/ can be written once. Paths in an
    # #include are given from the root of the tree rather than relative to the
    # including file, so a kernel and an include that sit in different
    # directories still name their dependencies the same way.
    set(include_flags "")
    foreach(dir IN LISTS ARG_INCLUDE_DIRS)
        list(APPEND include_flags "-I${dir}")
    endforeach()

    # glslc writes a depfile. glslangValidator has none, so for it every
    # shader depends on every include (coarse but never stale); new include
    # files then need a re-configure.
    #
    # Two places, because not every included .glsl is shared: a kernel compiled
    # twice over different types keeps its body beside its algorithm.
    set(include_deps "")
    if(NOT VKMINER_SHADER_COMPILER_KIND STREQUAL glslc)
        foreach(dir IN LISTS ARG_INCLUDE_DIRS)
            file(GLOB_RECURSE found "${dir}/shaders/common/*.glsl"
                                    "${dir}/algorithms/*.glsl")
            list(APPEND include_deps ${found})
        endforeach()
    endif()

    set(outputs "")
    set(names "")
    foreach(src IN LISTS ARG_SOURCES)
        get_filename_component(src_abs "${src}" ABSOLUTE)
        get_filename_component(name "${src}" NAME_WE)
        set(out "${ARG_OUTPUT_DIR}/${name}.spv")
        set(pool JOB_POOL vkminer_shaders)
        if(src IN_LIST ARG_LIGHT)
            set(pool "")
        endif()

        if(VKMINER_SHADER_COMPILER_KIND STREQUAL glslc)
            set(cmd "${VKMINER_SHADER_COMPILER}"
                    --target-env=${ARG_TARGET_ENV} -O
                    ${include_flags}
                    -MD -MF "${out}.d"
                    -o "${out}" "${src_abs}")
            set(depfile DEPFILE "${out}.d")
        else()
            set(cmd "${VKMINER_SHADER_COMPILER}"
                    -V --target-env ${ARG_TARGET_ENV}
                    ${include_flags}
                    -o "${out}" "${src_abs}")
            set(depfile "")
        endif()

        add_custom_command(
            OUTPUT  "${out}"
            COMMAND ${CMAKE_COMMAND} -E make_directory "${ARG_OUTPUT_DIR}"
            COMMAND ${cmd}
            DEPENDS "${src_abs}" ${include_deps}
            ${depfile}
            ${pool}
            COMMENT "SPIR-V ${name}.spv (${ARG_TARGET_ENV})"
            VERBATIM)
        list(APPEND outputs "${out}")
        list(APPEND names "${name}")
    endforeach()

    if(ARG_EMBED)
        get_filename_component(embed_dir "${ARG_EMBED}" DIRECTORY)
        add_custom_command(
            OUTPUT  "${ARG_EMBED}"
            COMMAND ${CMAKE_COMMAND} -E make_directory "${embed_dir}"
            COMMAND ${CMAKE_COMMAND}
                    "-DOUTPUT=${ARG_EMBED}"
                    "-DNAMES=${names}"
                    "-DFILES=${outputs}"
                    "-DCOMPILER=${VKMINER_SHADER_COMPILER_KIND}"
                    -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/EmbedSpirv.cmake"
            DEPENDS ${outputs}
                    "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/EmbedSpirv.cmake"
            COMMENT "Embedding SPIR-V into ${ARG_EMBED}"
            VERBATIM)
        list(APPEND outputs "${ARG_EMBED}")
        set(${target}_EMBED_SOURCE "${ARG_EMBED}" PARENT_SCOPE)
    endif()

    add_custom_target(${target} ALL DEPENDS ${outputs})
    set_property(TARGET ${target} PROPERTY VKMINER_SPIRV_OUTPUTS "${outputs}")
endfunction()
