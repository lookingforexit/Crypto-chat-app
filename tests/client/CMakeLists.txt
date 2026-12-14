if(NOT TARGET GTest::gtest_main)
    find_package(GTest CONFIG REQUIRED)
endif()
find_package(Threads REQUIRED)
include(GoogleTest)
add_executable(client_tests
    file_transfer_tests.cpp
    secure_chat_session_tests.cpp
)
target_link_libraries(client_tests PRIVATE CryptoChat::Client GTest::gtest_main Threads::Threads)
gtest_discover_tests(client_tests DISCOVERY_TIMEOUT 30 PROPERTIES TIMEOUT 60)

if(BUILD_APPS)
    target_sources(client_tests PRIVATE auth_client_tests.cpp room_client_tests.cpp text_chat_tests.cpp)
endif()
