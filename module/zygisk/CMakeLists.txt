cmake_minimum_required(VERSION 3.22.1)
project(hidekit CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(hidekit SHARED
    jni/entry.cpp
    jni/common.cpp
    jni/gotpatch.cpp
    jni/sanitize.cpp
    jni/hooks.cpp
)

target_compile_options(hidekit PRIVATE
    -Wall
    -Wextra
    -Wno-unused-parameter
    -Wno-cast-function-type
    -fvisibility=hidden
    -fvisibility-inlines-hidden
    -fno-exceptions
    -fno-rtti
    -fno-stack-protector
    -Oz
    -ffunction-sections
    -fdata-sections
)

target_compile_definitions(hidekit PRIVATE
    HK_VERSION="1.0.0"
)

# Android 15 起 16 KB page size 是硬要求，Android 17 上更是默认。
# 不加 max-page-size=16384 的话，库在 16K 内核上根本映射不起来。
target_link_options(hidekit PRIVATE
    -Wl,--gc-sections
    -Wl,-z,max-page-size=16384
    -Wl,-z,now
    -Wl,-z,relro
    -Wl,--exclude-libs,ALL
    -Wl,--no-undefined
)

target_link_libraries(hidekit log)

# Zygisk 会按 zygisk/<abi>.so 的路径直接 dlopen，
# 所以输出名必须叫 arm64-v8a / armeabi-v7a / x86_64 / x86。
set_target_properties(hidekit PROPERTIES
    PREFIX ""
    OUTPUT_NAME "${ANDROID_ABI}"
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_SOURCE_DIR}/out/${ANDROID_ABI}"
)
