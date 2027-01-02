# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

# Builds tarcac-llm, the embedded local GGUF runner on top of a pinned llama.cpp release.
# No web server, no sockets, no automatic downloads at runtime.
cmake_minimum_required(VERSION 3.24)
project(tarcac-llm LANGUAGES C CXX)

option(TARCAC_GPU "Enable Vulkan GPU acceleration for local GGUF models" OFF)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

foreach(kind LIBRARY RUNTIME)
    set(CMAKE_${kind}_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    set(CMAKE_${kind}_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/bin")
endforeach()

set(CMAKE_BUILD_WITH_INSTALL_RPATH ON)
set(CMAKE_INSTALL_RPATH "$ORIGIN")

set(BUILD_SHARED_LIBS ON CACHE BOOL "" FORCE)
set(GGML_BACKEND_DL ON CACHE BOOL "" FORCE)
set(GGML_CPU_ALL_VARIANTS ON CACHE BOOL "" FORCE)
set(GGML_NATIVE OFF CACHE BOOL "" FORCE)
set(GGML_VULKAN ${TARCAC_GPU} CACHE BOOL "" FORCE)
set(GGML_OPENMP OFF CACHE BOOL "" FORCE)
set(LLAMA_OPENSSL OFF CACHE BOOL "" FORCE)
set(LLAMA_SUBPROCESS OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_UI OFF CACHE BOOL "" FORCE)
set(LLAMA_USE_PREBUILT_UI OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_COMMON ON CACHE BOOL "" FORCE)
set(LLAMA_BUILD_TOOLS ON CACHE BOOL "" FORCE)
set(LLAMA_BUILD_SERVER ON CACHE BOOL "" FORCE)
set(LLAMA_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_APP OFF CACHE BOOL "" FORCE)

include(FetchContent)
FetchContent_Declare(
    llama
    GIT_REPOSITORY https://github.com/ggml-org/llama.cpp
    GIT_TAG 7b923e60af99239b876f33c192b736623ab573cf # v1.2.0
    GIT_CONFIG core.longpaths=true
    EXCLUDE_FROM_ALL
)
FetchContent_MakeAvailable(llama)

add_library(tarcac-llm SHARED tarcac_llm.cpp)
target_compile_features(tarcac-llm PRIVATE cxx_std_20)
target_include_directories(tarcac-llm PRIVATE "${llama_SOURCE_DIR}/tools/server" "${llama_SOURCE_DIR}/tools/mtmd")
target_link_libraries(tarcac-llm PRIVATE server-context llama-common llama cpp-httplib)
set_target_properties(tarcac-llm PROPERTIES CXX_VISIBILITY_PRESET hidden PREFIX "")

if(MSVC)
    set(CMAKE_INSTALL_SYSTEM_RUNTIME_LIBS_SKIP TRUE)
    include(InstallRequiredSystemLibraries)
    set(runtime_copies "")
    foreach(library IN LISTS CMAKE_INSTALL_SYSTEM_RUNTIME_LIBS)
        if(library MATCHES "/(msvcp140|vcruntime140|vcruntime140_1)\\.dll$")
            list(APPEND runtime_copies COMMAND ${CMAKE_COMMAND} -E copy_if_different "${library}" "${CMAKE_BINARY_DIR}/bin")
        endif()
    endforeach()
    if(runtime_copies)
        add_custom_command(TARGET tarcac-llm POST_BUILD ${runtime_copies})
    endif()
endif()
