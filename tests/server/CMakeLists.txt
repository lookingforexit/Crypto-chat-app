if(NOT TARGET GTest::gtest_main)
    find_package(GTest CONFIG REQUIRED)
endif()
add_executable(server_tests
    rabbitmq_broker_tests.cpp
    session_router_tests.cpp
    session_server_tests.cpp
    password_tests.cpp
    postgres_users_tests.cpp
    room_server_tests.cpp
    client_session_tests.cpp
    auth_session_tests.cpp
)
target_link_libraries(server_tests PRIVATE CryptoChat::Server CryptoChat::Client GTest::gtest_main)
include(GoogleTest)
gtest_discover_tests(server_tests DISCOVERY_TIMEOUT 30 PROPERTIES TIMEOUT 180)
