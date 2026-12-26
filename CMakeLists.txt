cmake_minimum_required(VERSION 3.20)
project(regml_preprocessor LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(REGML_SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../src" CACHE PATH "Path to reGML src directory")

add_executable(regml-preprocessor
    src/main.cpp
    src/pack_dsi.cpp
    src/pack_dsi_audio.cpp
    src/aot_compile.cpp
    "${REGML_SRC_DIR}/decoder.cpp"
    "${REGML_SRC_DIR}/package.cpp"
    "${REGML_SRC_DIR}/error.cpp"
)

target_include_directories(regml-preprocessor PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${REGML_SRC_DIR}"
)

target_compile_definitions(regml-preprocessor PRIVATE
    REGML_LOW_MEMORY=0
    REGML_GLMODERN=0
)

if(EMSCRIPTEN)
    target_compile_definitions(regml-preprocessor PRIVATE REGML_HAS_BZIP2=1)
    target_compile_options(regml-preprocessor PRIVATE
        -O3
        -fexceptions
        -sUSE_ZLIB=1
        -sUSE_BZIP2=1
        -sUSE_LIBPNG=1
        -sUSE_OGG=1
        -sUSE_VORBIS=1
    )
    target_link_options(regml-preprocessor PRIVATE
        -O3
        -fexceptions
        -sUSE_ZLIB=1
        -sUSE_BZIP2=1
        -sUSE_LIBPNG=1
        -sUSE_OGG=1
        -sUSE_VORBIS=1
        -sALLOW_MEMORY_GROWTH=1
        -sINVOKE_RUN=0
        -sMODULARIZE=1
        -sEXPORT_ES6=1
        -sEXPORT_NAME=createRegmlPreprocessor
        -sEXPORTED_RUNTIME_METHODS=FS,callMain,HEAPU8
        -sFORCE_FILESYSTEM=1
        -sEXIT_RUNTIME=0
        -sENVIRONMENT=web,worker
    )
    set_target_properties(regml-preprocessor PROPERTIES SUFFIX ".mjs")
else()
    find_package(ZLIB REQUIRED)
    find_package(PNG REQUIRED)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(VORBISFILE REQUIRED IMPORTED_TARGET vorbisfile)
    target_link_libraries(regml-preprocessor PRIVATE
        ZLIB::ZLIB
        PNG::PNG
        PkgConfig::VORBISFILE
    )
    find_package(BZip2)
    if(BZip2_FOUND)
        target_compile_definitions(regml-preprocessor PRIVATE REGML_HAS_BZIP2=1)
        target_link_libraries(regml-preprocessor PRIVATE BZip2::BZip2)
    endif()
endif()
