add_library(chat_client_core STATIC
    src/file_transfer.cpp
    src/secure_chat_session.cpp
)
add_library(CryptoChat::Client ALIAS chat_client_core)
target_include_directories(chat_client_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(chat_client_core PUBLIC CryptoChat::Protocol)
target_compile_features(chat_client_core PUBLIC cxx_std_23)
if(MSVC)
    target_compile_options(chat_client_core PRIVATE /W4)
else()
    target_compile_options(chat_client_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
endif()

if(BUILD_APPS)
    find_package(Threads REQUIRED)
    find_package(Qt6 REQUIRED COMPONENTS Sql)
    target_link_libraries(chat_client_core PRIVATE Threads::Threads)
    target_sources(chat_client_core PRIVATE src/history_journal.cpp src/history_store.cpp src/image_preview.cpp src/chat_file.cpp src/auth_client.cpp src/room_client.cpp src/text_chat.cpp src/text_worker.cpp)
    target_link_libraries(chat_client_core PUBLIC CryptoChat::Network Qt6::Gui Qt6::Sql)
    add_executable(chat_client src/gui/main.cpp src/gui/chat_pane.cpp)
    target_link_libraries(chat_client PRIVATE CryptoChat::Client CryptoChat::Network Qt6::Widgets)
endif()
