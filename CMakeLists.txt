# kerlico/hysteria2 — builds standalone (top level) or as a submodule of kerlico/kerlico.
cmake_minimum_required(VERSION 3.22)
project(kerlico-hysteria2 LANGUAGES C CXX)

if(PROJECT_IS_TOP_LEVEL)
  include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/KerlicoSdk.cmake)
endif()
option(KERLICO_BUILD_TESTS "Build protocol tests" ON)

include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/BuildLsquic.cmake)
kerlico_build_lsquic()
add_library(kerlico-hysteria2 STATIC
  src/hy2.cpp
  src/hy2_bridge.cpp
  src/hy2_engine.cpp
  src/hy2_wire.cpp
  src/landing.cpp
  src/lsquic_raw.c
  src/module.cpp)
target_include_directories(kerlico-hysteria2 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(kerlico-hysteria2 PUBLIC kerlico-module kerlico-quic PRIVATE pthread z)
kerlico_add_protocol(NAME hysteria2 TARGET kerlico-hysteria2)

if(PROJECT_IS_TOP_LEVEL)
  # Single-protocol server: same config format as kerlico-server.
  kerlico_add_module_registry()
  kerlico_add_server_executable(kerlico-hysteria2-server)
endif()

if(KERLICO_BUILD_TESTS)
  kerlico_test_certificate()
  kerlico_add_test(hy2 SOURCES tests/hy2.cpp LIBS kerlico-hysteria2)
endif()
