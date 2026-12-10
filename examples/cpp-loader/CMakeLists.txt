cmake_minimum_required(VERSION 3.16)
project(sls_cpp_loader VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Build the core C++17 Secure License SDK from the parent repository (100% offline: OpenSSL 3 + Threads)
set(BUILD_TESTING OFF CACHE BOOL "Disable SDK unit tests when building loader example" FORCE)
add_subdirectory(
    "${CMAKE_CURRENT_SOURCE_DIR}/../../client"
    "${CMAKE_CURRENT_BINARY_DIR}/sls_client_sdk"
)

add_executable(sls_cpp_loader
    src/main.cpp
)

target_link_libraries(sls_cpp_loader PRIVATE license_sdk)

if(MSVC)
    target_compile_options(sls_cpp_loader PRIVATE /W4 /permissive-)
else()
    target_compile_options(sls_cpp_loader PRIVATE -Wall -Wextra -Wpedantic)
endif()
