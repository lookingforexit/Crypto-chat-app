# Google Test is provided by tests/crypto, configured before this directory.
if(NOT TARGET GTest::gtest_main)
    find_package(GTest CONFIG REQUIRED)
endif()
find_package(Threads REQUIRED)
include(GoogleTest)

add_executable(protocol_tests
    key_exchange_tests.cpp
    key_exchange_session_tests.cpp
    session_keys_tests.cpp
    key_confirmation_tests.cpp
    secure_message_tests.cpp
    control_message_tests.cpp
)
target_link_libraries(protocol_tests PRIVATE
    CryptoChat::Protocol
    GTest::gtest_main
    Threads::Threads
)
gtest_discover_tests(protocol_tests DISCOVERY_TIMEOUT 30 PROPERTIES TIMEOUT 60)
