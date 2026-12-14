if(NOT TARGET GTest::gtest)
    find_package(GTest CONFIG REQUIRED)
endif()
add_executable(network_tests room_message_tests.cpp contact_message_tests.cpp tls_tests.cpp framed_socket_tests.cpp session_message_tests.cpp auth_message_tests.cpp)
target_link_libraries(network_tests PRIVATE CryptoChat::Network GTest::gtest)
include(GoogleTest)
gtest_discover_tests(network_tests DISCOVERY_TIMEOUT 30 PROPERTIES TIMEOUT 15)

target_compile_definitions(network_tests PRIVATE TLS_TEST_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tls")
