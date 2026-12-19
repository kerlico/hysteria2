add_library(kerlico-hy2 STATIC
  hy2.cpp
  lsquic_raw.c
)
target_link_libraries(kerlico-hy2
  PRIVATE kerlico-quic kerlico-crypto kerlico-ssl pthread z
  PUBLIC kerlico-outbound)
target_include_directories(kerlico-hy2
  PUBLIC ${CMAKE_SOURCE_DIR}/third_party/boringssl/include
  PUBLIC ${CMAKE_SOURCE_DIR}/third_party/lsquic/include
  PUBLIC ${CMAKE_SOURCE_DIR}/third_party/lsquic/src/liblsquic
  PUBLIC ${CMAKE_SOURCE_DIR}/src)

add_executable(hy2_tests tests/hy2.cpp)
target_link_libraries(hy2_tests PRIVATE kerlico-hy2 kerlico-quic kerlico-crypto kerlico-ssl kerlico-outbound)
target_compile_definitions(hy2_tests PRIVATE
  KERLICO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
  KERLICO_BINARY_DIR="${CMAKE_BINARY_DIR}")
add_test(NAME hy2 COMMAND hy2_tests)
