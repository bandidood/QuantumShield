cmake_minimum_required(VERSION 3.15)
project(QuantumShield VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Build options
option(BUILD_SHARED_LIBS "Build shared libraries" ON)
option(BUILD_TESTS "Build test suite" ON)
option(BUILD_BENCHMARKS "Build benchmarks" ON)
option(BUILD_EXAMPLES "Build example applications" ON)
option(ENABLE_OPENSSL_INTEGRATION "Enable OpenSSL/TLS integration" ON)

# Find dependencies
find_package(OpenSSL REQUIRED)
find_library(OQS_LIBRARY NAMES oqs liboqs REQUIRED)
find_path(OQS_INCLUDE_DIR oqs/oqs.h REQUIRED)

# Include directories
include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${OQS_INCLUDE_DIR}
    ${OPENSSL_INCLUDE_DIR}
)

# Compiler flags for security
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(
        -Wall -Wextra -Wpedantic
        -fstack-protector-strong
        -D_FORTIFY_SOURCE=2
        -Wformat -Wformat-security
    )
endif()

# Main library sources
set(QUANTUMSHIELD_SOURCES
    src/kyber/kem.c
    src/dilithium/signature.c
)

# Create main library
add_library(quantumshield ${QUANTUMSHIELD_SOURCES})
target_link_libraries(quantumshield 
    ${OQS_LIBRARY}
    ${OPENSSL_LIBRARIES}
)

# TLS integration module (placeholder - not yet implemented)
# TODO: Implement TLS integration modules
# if(ENABLE_OPENSSL_INTEGRATION)
#     add_library(quantumshield_tls
#         src/tls/pqc_tls.c
#         src/tls/context.c
#         src/tls/handshake.c
#     )
#     target_link_libraries(quantumshield_tls
#         quantumshield
#         ${OPENSSL_LIBRARIES}
#     )
# endif()

# Install headers
install(DIRECTORY include/quantumshield
    DESTINATION include
    FILES_MATCHING PATTERN "*.h"
)

# Install libraries
install(TARGETS quantumshield
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
    RUNTIME DESTINATION bin
)

# TLS library installation (disabled until implementation)
# if(ENABLE_OPENSSL_INTEGRATION)
#     install(TARGETS quantumshield_tls
#         LIBRARY DESTINATION lib
#         ARCHIVE DESTINATION lib
#     )
# endif()

# Tests
if(BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# Benchmarks
if(BUILD_BENCHMARKS)
    add_subdirectory(benchmarks)
endif()

# Examples
if(BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

# Package configuration
include(CMakePackageConfigHelpers)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/QuantumShieldConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY AnyNewerVersion
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/QuantumShieldConfigVersion.cmake"
    DESTINATION lib/cmake/QuantumShield
)
