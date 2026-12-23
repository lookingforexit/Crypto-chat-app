find_package(Qt6 6.4 REQUIRED COMPONENTS Core)

file(GLOB_RECURSE CRYPTO_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cc"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cxx"
)

file(GLOB_RECURSE CRYPTO_HEADERS CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/include/*.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/*.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/*.hxx"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/*.inl"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.hxx"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.inl"
)

add_library(chat_crypto STATIC ${CRYPTO_SOURCES} ${CRYPTO_HEADERS})
add_library(CryptoChat::Crypto ALIAS chat_crypto)
target_link_libraries(chat_crypto PUBLIC Qt6::Core)

target_include_directories(chat_crypto
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include"
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_compile_features(chat_crypto PUBLIC cxx_std_23)

if(MSVC)
    target_compile_options(chat_crypto PRIVATE /W4)
else()
    target_compile_options(chat_crypto PRIVATE
        -Wall -Wextra -Wpedantic -Wconversion
    )
endif()
