file(GLOB_RECURSE PROTOCOL_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cc"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cxx"
)

file(GLOB_RECURSE PROTOCOL_HEADERS CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/include/*.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/*.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/*.hxx"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/*.inl"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.hxx"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.inl"
)

add_library(chat_protocol STATIC ${PROTOCOL_SOURCES} ${PROTOCOL_HEADERS})
add_library(CryptoChat::Protocol ALIAS chat_protocol)

target_include_directories(chat_protocol
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include"
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_link_libraries(chat_protocol PUBLIC CryptoChat::Crypto)

target_compile_features(chat_protocol PUBLIC cxx_std_23)

if(MSVC)
    target_compile_options(chat_protocol PRIVATE /W4)
else()
    target_compile_options(chat_protocol PRIVATE
        -Wall -Wextra -Wpedantic -Wconversion
    )
endif()
