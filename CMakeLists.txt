cmake_minimum_required(VERSION 3.20)

project(
        CryptoChat
        VERSION 0.1.0
        LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_subdirectory(libs/crypto)
add_subdirectory(libs/protocol)
add_subdirectory(apps/client)
option(BUILD_TESTING "Build tests" ON)
if(BUILD_TESTING)
    enable_testing()
endif()
if(BUILD_TESTING)
    add_subdirectory(tests/crypto)
    add_subdirectory(tests/protocol)
    add_subdirectory(tests/client)
endif()
