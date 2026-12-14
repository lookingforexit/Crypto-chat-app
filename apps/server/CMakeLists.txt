find_package(PkgConfig REQUIRED)
pkg_check_modules(RABBITMQ REQUIRED IMPORTED_TARGET librabbitmq)
find_package(Threads REQUIRED)
find_package(Qt6 REQUIRED COMPONENTS Sql)

add_library(chat_server_core STATIC
    src/rabbitmq_broker.cpp
    src/session_router.cpp
    src/session_server.cpp
    src/password.cpp
    src/postgres_users.cpp
    src/room_server.cpp
    src/client_session.cpp
    src/auth_session.cpp
)
add_library(CryptoChat::Server ALIAS chat_server_core)
target_include_directories(chat_server_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(chat_server_core PUBLIC CryptoChat::Protocol CryptoChat::Network PRIVATE PkgConfig::RABBITMQ Threads::Threads Qt6::Sql)
target_compile_features(chat_server_core PUBLIC cxx_std_23)
if(MSVC)
    target_compile_options(chat_server_core PRIVATE /W4)
else()
    target_compile_options(chat_server_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
endif()

add_executable(chat_server src/main.cpp)
target_link_libraries(chat_server PRIVATE CryptoChat::Network CryptoChat::Server)
