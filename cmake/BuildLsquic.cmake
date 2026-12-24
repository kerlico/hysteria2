# Builds the vendored lsquic (with ls-qpack / ls-hpack) once per build tree
# against the SDK's BoringSSL and exposes liblsquic.a as the imported target
# `kerlico-quic`.
set(KERLICO_LSQUIC_SRC "${CMAKE_CURRENT_LIST_DIR}/../third_party/lsquic")

function(kerlico_build_lsquic)
    if(TARGET kerlico-quic)
        return()
    endif()
    set(src "${KERLICO_LSQUIC_SRC}")
    set(out "${CMAKE_BINARY_DIR}/third_party/lsquic")
    set(bssl "${KERLICO_BORINGSSL_OUT}")
    get_target_property(bssl_inc kerlico-crypto INTERFACE_INCLUDE_DIRECTORIES)
    if(NOT EXISTS "${out}/src/liblsquic/liblsquic.a")
        file(MAKE_DIRECTORY "${out}")
        set(args
            -DCMAKE_BUILD_TYPE=Release
            -DBORINGSSL_INCLUDE=${bssl_inc}
            -DBORINGSSL_DIR=${bssl}
            -DBORINGSSL_LIB=${bssl}
            -DLIBSSL_LIB_ssl=${bssl}/libssl.a
            -DLIBSSL_LIB_crypto=${bssl}/libcrypto.a
            -DLSQUIC_LIBSSL=BORINGSSL
            -DLSQUIC_BIN=OFF
            -DCMAKE_C_FLAGS=-Wno-unused-command-line-argument)
        if(CMAKE_TOOLCHAIN_FILE)
            list(APPEND args "-DCMAKE_TOOLCHAIN_FILE=${CMAKE_TOOLCHAIN_FILE}")
        endif()
        execute_process(COMMAND ${CMAKE_COMMAND} ${src} ${args}
                        WORKING_DIRECTORY "${out}" RESULT_VARIABLE configured)
        if(NOT configured EQUAL 0)
            message(FATAL_ERROR "lsquic configure failed")
        endif()
        execute_process(COMMAND ${CMAKE_COMMAND} --build "${out}" -j8 RESULT_VARIABLE built)
        if(NOT built EQUAL 0)
            message(FATAL_ERROR "lsquic build failed")
        endif()
    endif()
    add_library(kerlico-quic STATIC IMPORTED GLOBAL)
    set_target_properties(kerlico-quic PROPERTIES
        IMPORTED_LOCATION "${out}/src/liblsquic/liblsquic.a"
        INTERFACE_INCLUDE_DIRECTORIES "${src}/include;${src}/src/liblsquic;${src}/src/lshpack"
        INTERFACE_LINK_LIBRARIES "kerlico-ssl;kerlico-crypto;z")
endfunction()
