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
    target_sources(client_tests PRIVATE history_journal_tests.cpp history_store_tests.cpp image_preview_tests.cpp auth_client_tests.cpp room_client_tests.cpp text_chat_tests.cpp)
endif()

if(BUILD_APPS)
    add_executable(client_gui_tests chat_pane_tests.cpp ../../apps/client/src/gui/chat_pane.cpp)
    target_link_libraries(client_gui_tests PRIVATE CryptoChat::Client Qt6::Widgets GTest::gtest)
    gtest_discover_tests(client_gui_tests DISCOVERY_TIMEOUT 30 PROPERTIES TIMEOUT 60)
endif()
