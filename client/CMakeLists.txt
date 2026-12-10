cmake_minimum_required(VERSION 3.16)
project(secure_license_client VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Keep built binaries directly in CMAKE_BINARY_DIR (e.g., client/build/license_cli)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
foreach(OUTPUTCONFIG Debug Release RelWithDebInfo MinSizeRel)
    string(TOUPPER "${OUTPUTCONFIG}" OUTPUTCONFIG_UPPER)
    set("CMAKE_RUNTIME_OUTPUT_DIRECTORY_${OUTPUTCONFIG_UPPER}" "${CMAKE_BINARY_DIR}")
    set("CMAKE_ARCHIVE_OUTPUT_DIRECTORY_${OUTPUTCONFIG_UPPER}" "${CMAKE_BINARY_DIR}")
    set("CMAKE_LIBRARY_OUTPUT_DIRECTORY_${OUTPUTCONFIG_UPPER}" "${CMAKE_BINARY_DIR}")
endforeach()

# 100% offline build: system OpenSSL 3.0+ and Threads only (zero FetchContent)
find_package(OpenSSL 3.0 REQUIRED)
find_package(Threads REQUIRED)

add_library(license_sdk STATIC
    src/crypto_utils.cpp
    src/json_utils.cpp
    src/hwid_utils.cpp
    src/license_manager.cpp
    src/socket_client.cpp
)

target_include_directories(license_sdk PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

target_link_libraries(license_sdk PUBLIC
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
)

if(WIN32)
    target_compile_definitions(license_sdk PUBLIC
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        _CRT_SECURE_NO_WARNINGS
    )
    target_link_libraries(license_sdk PUBLIC
        ws2_32
        iphlpapi
        advapi32
        crypt32
        bcrypt
    )
endif()

if(MSVC)
    target_compile_options(license_sdk PRIVATE /W4 /permissive-)
else()
    target_compile_options(license_sdk PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(license_cli
    src/main.cpp
)

target_link_libraries(license_cli PRIVATE license_sdk)

if(MSVC)
    target_compile_options(license_cli PRIVATE /W4 /permissive-)
else()
    target_compile_options(license_cli PRIVATE -Wall -Wextra -Wpedantic)
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(license_sdk_tests
        tests/test_sdk.cpp
    )
    target_link_libraries(license_sdk_tests PRIVATE license_sdk)
    if(MSVC)
        target_compile_options(license_sdk_tests PRIVATE /W4 /permissive-)
    else()
        target_compile_options(license_sdk_tests PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME license_sdk_tests COMMAND license_sdk_tests)
endif()
