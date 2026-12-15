# vkminer -- a Vulkan compute cryptocurrency miner.
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)

project(vkminer
        VERSION     0.1.0
        DESCRIPTION "Vulkan compute cryptocurrency miner"
        LANGUAGES   C CXX)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
    message(FATAL_ERROR
        "In-source builds are not supported. Use a build directory:\n"
        "    cmake -B build -G Ninja")
endif()

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# C++17 for new code. Inherited C from cpuminer-opt stays C.
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# On mingw, find a library's static archive before its import library.
#
# The cross toolchain file links -static so that the .exe can be copied to a
# Windows machine on its own. That covers what the compiler driver adds, and
# nothing else: CMake's mingw platform searches .dll.a first, and a -l flag
# coming from a dependency's .pc file is resolved by find_library before it
# reaches the link line. So libcurl's -lz became an absolute path to
# libz.dll.a, the link stayed dynamic in that one spot, and the binary failed
# to start with "zlib1.dll is missing" on every machine that did not happen to
# have one. This has to be set here and not in the toolchain file, which is
# read before Platform/Windows-GNU.cmake assigns the same variable.
if(MINGW)
    set(CMAKE_FIND_LIBRARY_SUFFIXES ".a" ".dll.a" ".lib")
endif()

option(VKMINER_BUILD_SHADERS "Compile the GLSL shaders to SPIR-V" ON)
option(VKMINER_BUILD_TESTS "Build the correctness tests" ON)

# ------------------------------------------------------------------ threads
#
# Checked at configure time rather than discovered at link time, because the
# usual way to fail this is subtle: mingw-w64 built for the win32 threading
# model ships a libstdc++ without <thread>, and Debian and Ubuntu make that
# the default compiler. The error it produces is "'thread' is not a member of
# 'std'" in whichever file happens to include <thread> first, which does not
# point at the toolchain at all.
find_package(Threads REQUIRED)

include(CheckCXXSourceCompiles)
check_cxx_source_compiles("
    #include <thread>
    #include <mutex>
    #include <condition_variable>
    int main() { std::thread t([]{}); t.join(); return 0; }
" VKMINER_HAVE_STD_THREAD)

if(NOT VKMINER_HAVE_STD_THREAD)
    message(FATAL_ERROR
        "This C++ toolchain has no std::thread.\n"
        "If you are cross-compiling with mingw-w64, the compiler is using "
        "the win32 threading model. Use the POSIX variant:\n"
        "    -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-x86_64.cmake\n"
        "which selects x86_64-w64-mingw32-g++-posix explicitly.")
endif()

# ------------------------------------------------------------------ warnings
#
# An INTERFACE target rather than global flags, because it must apply to
# first-party code only. The Stratum client and option parsing inherited from
# cpuminer-opt arrive with their own warning history, and -Werror on that
# would mean rewriting working protocol code as the price of importing it.
add_library(vkminer_warnings INTERFACE)
if(MSVC)
    target_compile_options(vkminer_warnings INTERFACE /W4 /WX /permissive-)
else()
    target_compile_options(vkminer_warnings INTERFACE
        -Wall -Wextra -Wpedantic -Werror
        -Wshadow -Wcast-qual -Wpointer-arith -Wformat=2)
endif()

# ------------------------------------------------------------------ config.h
#
# Replaces cpuminer-opt's autotools-generated cpuminer-config.h. Only the two
# probes the ported code actually tests survive.
include(CheckIncludeFile)
include(CheckSymbolExists)

check_include_file(syslog.h HAVE_SYSLOG_H)
check_symbol_exists(getopt_long "getopt.h" HAVE_GETOPT_LONG)

set(VKMINER_VERSION "${PROJECT_VERSION}-dev")
configure_file("${CMAKE_CURRENT_SOURCE_DIR}/cmake/config.h.in"
               "${CMAKE_CURRENT_BINARY_DIR}/generated/core/config.h"
               @ONLY)

# -------------------------------------------------------------- third party
add_subdirectory(third_party)

# ---------------------------------------------------------------- libcurl
#
# The Windows build wants the schannel backend, which is a property of how
# libcurl was built, not of how it is used -- see the toolchain file for where
# a hand-built cross libcurl is looked for.
#
# pkg-config is asked first, because a static libcurl needs more than its own
# archive: CURL_STATICLIB while compiling, or the headers declare every entry
# point dllimport and the link fails looking for __imp_curl_easy_init, plus the
# system libraries curl itself was linked against. Its .pc file names both.
# CMake's FindCURL looks for the library file and names neither.
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(CURL_PC QUIET IMPORTED_TARGET libcurl)
endif()

add_library(vkminer_curl INTERFACE)
if(TARGET PkgConfig::CURL_PC)
    target_link_libraries(vkminer_curl INTERFACE PkgConfig::CURL_PC)
    set(VKMINER_CURL "${CURL_PC_VERSION} (pkg-config)")
else()
    find_package(CURL REQUIRED)
    target_link_libraries(vkminer_curl INTERFACE CURL::libcurl)
    set(VKMINER_CURL "${CURL_VERSION_STRING}")
endif()

# ---------------------------------------------------------------- jansson
#
# Preferred from the system, because a distribution jansson gets security
# updates and this one does not: the bundled copy is 2.6, released in 2013,
# inherited from cpuminer-opt unmodified. It exists for the mingw cross build,
# where Debian and Ubuntu ship no jansson for the target and building one by
# hand for a JSON parser is not a reasonable thing to ask of a contributor.
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(JANSSON QUIET IMPORTED_TARGET jansson>=2.6)
endif()

if(TARGET PkgConfig::JANSSON)
    add_library(vkminer_jansson INTERFACE)
    target_link_libraries(vkminer_jansson INTERFACE PkgConfig::JANSSON)
    set(VKMINER_JANSSON "system ${JANSSON_VERSION}")
else()
    file(GLOB VKMINER_JANSSON_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/compat/jansson/*.c")
    add_library(vkminer_jansson STATIC ${VKMINER_JANSSON_SOURCES})
    # SYSTEM so that this directory's own config.h -- which defines PACKAGE_NAME
    # to "jansson" -- cannot be picked up by anything but jansson itself, and so
    # that 2013's warnings are not this project's problem.
    target_include_directories(vkminer_jansson SYSTEM PUBLIC
                               "${CMAKE_CURRENT_SOURCE_DIR}/compat/jansson")
    target_compile_definitions(vkminer_jansson PRIVATE HAVE_CONFIG_H)
    set(VKMINER_JANSSON "bundled 2.6")
endif()

# ------------------------------------------------------- scalar hash cores
#
# First-party, so these are held to the project's warning flags. Separate from
# the inherited library below only because that one is not.
#
# Each of these is the oracle some kernel is differentially tested against, so
# each is the plainest implementation that can be checked against the standard's
# own vectors by reading it, and none of them may be optimized: a bug shared
# between a reference and the shader it judges is a bug nothing can see.
add_library(vkminer_hashes STATIC
    src/core/sha256.c
    src/core/sha512.c
    src/core/ripemd160.c
    src/core/skein512.c
    src/core/groestl512.c
    src/core/bmw512.c
    src/core/heavyhash.c
    src/core/aes_round.c
    src/core/luffa512.c
    src/core/cubehash512.c
    src/core/shavite512.c
    src/core/simd512.c
    src/core/echo512.c
    src/core/blake512.c
    src/core/jh512.c
    src/core/keccak512.c
    src/core/hamsi512.c
    src/core/fugue512.c
    src/core/shabal512.c
    src/core/whirlpool512.c
    src/core/tiger192.c)
target_include_directories(vkminer_hashes PUBLIC src)
target_link_libraries(vkminer_hashes PRIVATE vkminer_warnings)

# ------------------------------------------------------------------- paths
#
# Where this program may leave files. Its own library because both the backend
# -- for the pipeline cache -- and the tuner need it, and neither is below the
# other.
add_library(vkminer_paths STATIC src/core/paths.cpp)
target_include_directories(vkminer_paths PUBLIC src)
target_link_libraries(vkminer_paths PRIVATE vkminer_warnings)

# ----------------------------------------------------------------- sensors
#
# Temperature, power, fan and clock. Its own library because nothing else in
# the tree wants what it needs: it is the one place that opens a shared library
# by name at run time, and so the one place that needs libdl.
#
# It links no vendor SDK and there is nothing to find at configure time. NVML is
# opened by name if the machine happens to have it, which keeps the promise that
# this builds against a Vulkan header set and nothing else.
add_library(vkminer_sensors STATIC src/core/sensors.cpp)
target_include_directories(vkminer_sensors PUBLIC src)
target_link_libraries(vkminer_sensors PRIVATE vkminer_warnings)
if(NOT WIN32)
    target_link_libraries(vkminer_sensors PUBLIC ${CMAKE_DL_LIBS})
endif()

# ----------------------------------------------------- inherited C sources
#
# Deliberately not linked against vkminer_warnings. This is cpuminer-opt's
# network and protocol code, ported rather than rewritten; its value is that
# it is debugged, and it is left alone.
set(VKMINER_INHERITED_SOURCES
    src/core/options.c
    src/core/util.c
    src/core/work.c
    src/net/json_rpc.c
    src/stratum/stratum.c
    src/stratum/stratum_thread.c)

if(WIN32)
    list(APPEND VKMINER_INHERITED_SOURCES compat/winansi.c)
endif()
if(NOT HAVE_GETOPT_LONG)
    list(APPEND VKMINER_INHERITED_SOURCES compat/getopt/getopt_long.c)
endif()

add_library(vkminer_inherited STATIC ${VKMINER_INHERITED_SOURCES})
target_include_directories(vkminer_inherited PUBLIC
    src
    compat
    "${CMAKE_CURRENT_BINARY_DIR}/generated")
if(NOT HAVE_GETOPT_LONG)
    target_include_directories(vkminer_inherited PUBLIC compat/getopt)
endif()
target_link_libraries(vkminer_inherited PUBLIC
    vkminer_jansson vkminer_curl Threads::Threads)
target_link_libraries(vkminer_inherited PRIVATE vkminer_hashes)
if(WIN32)
    target_link_libraries(vkminer_inherited PUBLIC ws2_32)
endif()

# --------------------------------------------------------------- algorithms
#
# The other axis. Nothing in here knows what a Vulkan device is; it holds each
# algorithm's scalar reference, the shader it wants, and the table that turns
# an --algo name into one of them.
add_library(vkminer_algorithms STATIC
    algorithms/algorithm.cpp
    algorithms/registry.cpp
    algorithms/sha256d/sha256d.cpp
    algorithms/blake2s/blake2s.cpp
    algorithms/scrypt/scrypt.cpp
    algorithms/sha3t/sha3t.cpp
    algorithms/lbry/lbry.cpp
    algorithms/sha512256d/sha512256d.cpp
    algorithms/skein/skein.cpp
    algorithms/skein2/skein2.cpp
    algorithms/groestl/groestl.cpp
    algorithms/myrgr/myrgr.cpp
    algorithms/bmw512/bmw512.cpp
    algorithms/heavyhash/heavyhash.cpp
    algorithms/qubit/qubit.cpp
    algorithms/x11/x11.cpp
    algorithms/x13/x13.cpp
    algorithms/x16rv2/x16rv2.cpp
    algorithms/x16rv2/x16rv2_order.cpp
    algorithms/progpow/progpow.cpp
    algorithms/progpow/progpow_dag.cpp
    algorithms/progpow/progpow_hash.cpp
    algorithms/progpow/progpow_params.cpp
    algorithms/progpow/progpow_program.cpp)

target_include_directories(vkminer_algorithms PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(vkminer_algorithms PUBLIC vkminer_inherited)
# ethash for the KawPoW DAG, and privately: what it computes is the reference a
# kernel is judged against, and nothing outside algorithms/progpow/ has any
# business including it.
target_link_libraries(vkminer_algorithms PRIVATE
    vkminer_hashes vkminer_warnings ethash)

# ------------------------------------------------------------------ shaders
if(VKMINER_BUILD_SHADERS)
    include(CompileShaders)

    # heavyhash's dot-product module is built only where the compiler knows
    # the extension.
    vkminer_glsl_extension_supported(GL_EXT_integer_dot_product
                                     VKMINER_GLSL_DOT_PRODUCT)
    set(vkminer_optional_kernels "")
    if(VKMINER_GLSL_DOT_PRODUCT)
        list(APPEND vkminer_optional_kernels
             algorithms/heavyhash/heavyhash_dot.comp)
    endif()
    message(STATUS "GL_EXT_integer_dot_product: ${VKMINER_GLSL_DOT_PRODUCT}")

    # x16rv2: one module per stage and input length (80 or 64 bytes), plus the
    # screen, generated here rather than kept as forty-odd wrapper files.
    # Stages with 64-bit words also get a module in 64-bit lanes.
    set(x16rv2_dir "${CMAKE_CURRENT_BINARY_DIR}/generated/x16rv2")
    set(x16rv2_kernels "")
    set(x16rv2_int64_stages 0 1 3 4 5 6 15)
    foreach(stage RANGE 16)
        if(stage EQUAL 16)
            set(widths 16)
        else()
            set(widths 16 20)
        endif()
        foreach(words IN LISTS widths)
            math(EXPR bytes "${words} * 4")
            set(lanes "")
            if(stage IN_LIST x16rv2_int64_stages)
                set(lanes "_int64")
            endif()
            foreach(lane "" ${lanes})
                if(stage EQUAL 16)
                    set(name x16rv2_screen)
                else()
                    set(name x16rv2_${stage}_${bytes}${lane})
                endif()
                set(ext "")
                set(defs "")
                if(lane)
                    set(ext "#extension GL_EXT_shader_explicit_arithmetic_types_int64 : require\n")
                    foreach(m BLAKE512 BMW SKEIN JH SHA3 SHA512 TIGER)
                        string(APPEND defs "#define VKMINER_${m}_INT64 1\n")
                    endforeach()
                endif()
                file(CONFIGURE OUTPUT "${x16rv2_dir}/${name}.comp" CONTENT
"// Generated by CMakeLists.txt: x16rv2 stage ${stage} over ${bytes} bytes${lane}.
#version 450
#extension GL_GOOGLE_include_directive : require
${ext}${defs}#define X16RV2_STAGE ${stage}
#define X16RV2_WORDS ${words}
#include \"algorithms/x16rv2/x16rv2_kernel.glsl\"
")
                list(APPEND x16rv2_kernels "${x16rv2_dir}/${name}.comp")
            endforeach()
        endforeach()
    endforeach()

    # Every module the binary carries. toolchain-check.comp is not one of the
    # miner's kernels: it exists so that a broken or missing GLSL toolchain is
    # a build failure here rather than a surprise later, and it is what the
    # embedding machinery is checked on independently of any algorithm.
    #
    # The include path is the root of the tree, so that a kernel names what it
    # includes the same way a .cpp does.
    add_spirv_shaders(vkminer_shader_kernels
                      SOURCES shaders/toolchain-check.comp
                              algorithms/sha256d/sha256d.comp
                              algorithms/blake2s/blake2s.comp
                              algorithms/scrypt/scrypt.comp
                              algorithms/sha3t/sha3t.comp
                              algorithms/sha3t/sha3t32.comp
                              algorithms/lbry/lbry.comp
                              algorithms/lbry/lbry32.comp
                              algorithms/sha512256d/sha512256d.comp
                              algorithms/sha512256d/sha512256d32.comp
                              algorithms/sha512256d/sha512256d_fold.comp
                              algorithms/skein/skein.comp
                              algorithms/skein/skein32.comp
                              algorithms/skein/skein_wide.comp
                              algorithms/skein2/skein2.comp
                              algorithms/skein2/skein2_32.comp
                              algorithms/skein2/skein2_wide.comp
                              algorithms/groestl/groestl.comp
                              algorithms/myrgr/myrgr.comp
                              algorithms/bmw512/bmw512.comp
                              algorithms/bmw512/bmw512_32.comp
                              algorithms/bmw512/bmw512_wide.comp
                              algorithms/heavyhash/heavyhash.comp
                              algorithms/heavyhash/heavyhash32.comp
                              algorithms/qubit/qubit.comp
                              algorithms/x11/x11.comp
                              algorithms/x11/x11_32.comp
                              algorithms/x13/x13.comp
                              algorithms/x13/x13_32.comp
                              algorithms/progpow/progpow.comp
                              algorithms/progpow/progpow_spec.comp
                              algorithms/progpow/progpow_spec_sub.comp
                              algorithms/progpow/dag.comp
                              ${x16rv2_kernels}
                              ${vkminer_optional_kernels}
                      INCLUDE_DIRS "${CMAKE_CURRENT_SOURCE_DIR}"
                      LIGHT ${x16rv2_kernels}
                      EMBED "${CMAKE_CURRENT_BINARY_DIR}/generated/embedded_spirv.cpp")

    # The kernels the binary carries, and the --algo-dir override that replaces
    # one of them at run time.
    add_library(vkminer_shaders STATIC
        shaders/shader_source.cpp
        "${vkminer_shader_kernels_EMBED_SOURCE}")
    add_dependencies(vkminer_shaders vkminer_shader_kernels)
    target_include_directories(vkminer_shaders PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(vkminer_shaders PUBLIC vkminer_inherited)
    target_link_libraries(vkminer_shaders PRIVATE vkminer_warnings)

    # Declared above this block, so it is linked here rather than there: an
    # algorithm is what asks for its own SPIR-V.
    target_link_libraries(vkminer_algorithms PUBLIC vkminer_shaders)
    target_compile_definitions(vkminer_algorithms PRIVATE VKMINER_HAVE_SHADERS=1)
    if(VKMINER_GLSL_DOT_PRODUCT)
        target_compile_definitions(vkminer_algorithms PRIVATE
                                   VKMINER_HAVE_DOT_PRODUCT_SHADERS=1)
    endif()

    if(VKMINER_BUILD_TESTS)
        add_spirv_shaders(vkminer_shader_vk_smoke
                          SOURCES shaders/vk-smoke.comp)
        set(VKMINER_VK_SMOKE_SPV "${CMAKE_CURRENT_BINARY_DIR}/spv/vk-smoke.spv")

        # Shabal, Whirlpool and Tiger on their own, one hash per invocation.
        add_spirv_shaders(vkminer_shader_primitives_test
                          SOURCES shaders/primitives-test.comp
                                  shaders/primitives-test64.comp
                          INCLUDE_DIRS "${CMAKE_CURRENT_SOURCE_DIR}")
        set(VKMINER_PRIMITIVES_TEST_SPV
            "${CMAKE_CURRENT_BINARY_DIR}/spv/primitives-test.spv")
        set(VKMINER_PRIMITIVES_TEST64_SPV
            "${CMAKE_CURRENT_BINARY_DIR}/spv/primitives-test64.spv")

        # The include dir is the candidate buffer's: this one goes through the
        # backend's own kernel path, so it reports what it read the way every
        # real kernel does.
        add_spirv_shaders(vkminer_shader_shared_state
                          SOURCES shaders/shared-state.comp
                          INCLUDE_DIRS "${CMAKE_CURRENT_SOURCE_DIR}")
        set(VKMINER_SHARED_STATE_SPV
            "${CMAKE_CURRENT_BINARY_DIR}/spv/shared-state.spv")

        # The DAG generation kernel is embedded with the rest, the KawPoW
        # algorithm having become the thing that dispatches it. It is still
        # written out as a loose .spv, which is what dag_test reads: that test
        # drives the setup pass through an algorithm of its own and never loads
        # the miner's shader table.
        set(VKMINER_DAG_SPV "${CMAKE_CURRENT_BINARY_DIR}/spv/dag.spv")
    endif()
endif()

# ---------------------------------------------------------------------- vma
#
# VulkanMemoryAllocator's implementation, in a library of its own so that it is
# compiled once and so that upstream's warnings are upstream's business. The
# header it includes decides how the allocator is configured; see vma.h.
add_library(vkminer_vma STATIC backends/vulkan/vma_impl.cpp)
target_include_directories(vkminer_vma PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(vkminer_vma PUBLIC vma volk)

# ----------------------------------------------------------------- backends
#
# A library rather than sources of the executable, so that a test can drive a
# real device without linking the miner's main().
add_library(vkminer_backends STATIC
    backends/backend.cpp
    backends/cpu/cpu_backend.cpp
    backends/null/null_backend.cpp
    backends/vulkan/command_ring.cpp
    backends/vulkan/pipeline_cache.cpp
    backends/vulkan/shared_state.cpp
    backends/vulkan/vulkan_backend.cpp
    backends/vulkan/vulkan_common.cpp
    backends/vulkan/vulkan_device.cpp
    backends/vulkan/vulkan_kernel.cpp
    backends/vulkan/vulkan_pipeline.cpp)

target_include_directories(vkminer_backends PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(vkminer_backends PUBLIC
    volk vkminer_vma vkminer_inherited vkminer_algorithms)
target_link_libraries(vkminer_backends PRIVATE vkminer_warnings vkminer_paths)

# -------------------------------------------------------------- tune cache
#
# The file a sweep's answer is kept in, separated from the sweep itself so that
# the format and its keying can be tested on a machine with no GPU -- which is
# every machine the CI runs on.
add_library(vkminer_tune_cache STATIC src/tune_cache.cpp)
target_include_directories(vkminer_tune_cache PUBLIC
    src "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(vkminer_tune_cache PUBLIC vkminer_jansson)
target_link_libraries(vkminer_tune_cache PRIVATE
    vkminer_hashes vkminer_paths vkminer_warnings)

# ----------------------------------------------------------------- control
#
# The run-state barrier and the pool re-target. Its own library, but not an
# independent one: it reads the pool globals and writes the log, and the
# stratum thread calls back into it to carry a change out. The two archives
# need each other, which cmake is told here so that it repeats them on the
# link line rather than leaving whichever came second unresolved.
add_library(vkminer_control STATIC src/api/api_control.cpp)
target_include_directories(vkminer_control PUBLIC
    src compat "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(vkminer_control PUBLIC
    vkminer_jansson vkminer_curl vkminer_inherited Threads::Threads)
target_link_libraries(vkminer_control PRIVATE vkminer_warnings)
target_link_libraries(vkminer_inherited PUBLIC vkminer_control)

# ------------------------------------------------------ shared API sources
#
# The HTTP transport and the Prometheus renderer are copies, kept byte-identical
# with the miners this API contract is shared with. Deliberately not linked
# against vkminer_warnings, for the reason the inherited C is not: a warning
# fixed here is a divergence, and the flags are not the same in all three trees
# anyway -- -Wformat=2 rejects %llu outright under mingw's printf attribute.
# They call no miner symbol, so a separate archive costs nothing but the line.
add_library(vkminer_api_shared STATIC
    src/api/api_http.c
    src/api/api_metrics.c)
target_include_directories(vkminer_api_shared PUBLIC src/api)
target_link_libraries(vkminer_api_shared PUBLIC vkminer_jansson)

# ------------------------------------------------------------------- binary
add_executable(vkminer
    src/main.cpp
    src/api/api_model.cpp
    src/api/api_routes.cpp
    src/api/api_server.cpp
    src/replay.cpp
    src/self_test.cpp
    src/tune.cpp
    src/scheduler/candidate_log.cpp
    src/scheduler/worker.cpp)

# src/api as well as src: the shared API files include each other by bare name,
# because they are byte-identical copies of files that sit at the repository
# root in the miners they came from.
target_include_directories(vkminer PRIVATE
    src src/api "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(vkminer PRIVATE
    vkminer_api_shared vkminer_backends vkminer_control vkminer_tune_cache
    vkminer_warnings vkminer_inherited vkminer_paths vkminer_sensors
    Threads::Threads)
target_compile_definitions(vkminer PRIVATE
    VKMINER_VERSION="${PROJECT_VERSION}-dev")

install(TARGETS vkminer RUNTIME DESTINATION bin)

# -------------------------------------------------------------------- tests
if(VKMINER_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

message(STATUS "")
message(STATUS "vkminer ${PROJECT_VERSION}")
message(STATUS "  target     ${CMAKE_SYSTEM_NAME} ${CMAKE_SYSTEM_PROCESSOR}")
message(STATUS "  compiler   ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "  build type ${CMAKE_BUILD_TYPE}")
message(STATUS "  shaders    ${VKMINER_SHADER_COMPILER}")
message(STATUS "  libcurl    ${VKMINER_CURL}")
message(STATUS "  jansson    ${VKMINER_JANSSON}")
message(STATUS "")
