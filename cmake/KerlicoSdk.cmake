# Locates the Kerlico SDK for a standalone protocol build and adds it.
# Canonical copy: kerlico/kerlico `sdk/cmake/KerlicoSdk.cmake`. Each protocol
# repository keeps an identical copy at `cmake/KerlicoSdk.cmake`.
#
# Resolution order:
#   1. -DKERLICO_SDK_DIR=<kerlico checkout or its sdk/ directory>
#   2. FetchContent of KERLICO_SDK_GIT_URL (https://github.com/kerlico/kerlico) at KERLICO_SDK_REF
#      (default `main`), without its protocol submodules.
if(TARGET kerlico-module)
    return()
endif()

set(KERLICO_SDK_DIR "" CACHE PATH "Path to a kerlico checkout (or its sdk/ directory)")
set(KERLICO_SDK_REF "main" CACHE STRING "kerlico/kerlico git ref used when fetching the SDK")
set(KERLICO_SDK_GIT_URL "https://github.com/kerlico/kerlico.git" CACHE STRING "Where to fetch the SDK from")

if(KERLICO_SDK_DIR)
    if(EXISTS "${KERLICO_SDK_DIR}/sdk/CMakeLists.txt")
        set(_kerlico_sdk "${KERLICO_SDK_DIR}/sdk")
    elseif(EXISTS "${KERLICO_SDK_DIR}/CMakeLists.txt" AND EXISTS "${KERLICO_SDK_DIR}/kerlico/module")
        set(_kerlico_sdk "${KERLICO_SDK_DIR}")
    else()
        message(FATAL_ERROR "KERLICO_SDK_DIR does not contain the Kerlico SDK: ${KERLICO_SDK_DIR}")
    endif()
else()
    include(FetchContent)
    FetchContent_Declare(kerlico_sdk
        GIT_REPOSITORY ${KERLICO_SDK_GIT_URL}
        GIT_TAG ${KERLICO_SDK_REF}
        GIT_SHALLOW TRUE
        GIT_SUBMODULES ""
        SOURCE_SUBDIR do-not-add)
    FetchContent_MakeAvailable(kerlico_sdk)
    set(_kerlico_sdk "${kerlico_sdk_SOURCE_DIR}/sdk")
endif()

include("${_kerlico_sdk}/cmake/KerlicoDefaults.cmake")
add_subdirectory("${_kerlico_sdk}" "${CMAKE_BINARY_DIR}/kerlico-sdk")
