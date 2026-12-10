# Build Google Test with the same compiler and standard library as the project.
# This also avoids mixing a system libstdc++ binary with Clang/libc++ tests.
if(NOT TARGET GTest::gtest_main)
    if(EXISTS /usr/src/googletest/CMakeLists.txt)
        add_subdirectory(/usr/src/googletest ${CMAKE_CURRENT_BINARY_DIR}/googletest-build EXCLUDE_FROM_ALL)
    else()
        find_package(GTest CONFIG REQUIRED)
    endif()
endif()
find_package(Threads REQUIRED)
include(GoogleTest)

add_executable(crypto_tests
    rc6_tests.cpp
    coverage_tests.cpp
    camellia_tests.cpp
    hash_kdf_tests.cpp
    pbkdf2_tests.cpp
    diffie_hellman_tests.cpp
)
target_link_libraries(crypto_tests PRIVATE CryptoChat::Crypto GTest::gtest_main Threads::Threads)
gtest_discover_tests(crypto_tests DISCOVERY_TIMEOUT 30 PROPERTIES TIMEOUT 60)
