add_library(chat_network STATIC
    include/network/framed_socket.hpp
    src/tls.cpp
    src/framed_socket.cpp
    src/frame.cpp
    src/session_message.cpp
    src/room_message.cpp
    src/contact_message.cpp
    src/auth_message.cpp
)
add_library(CryptoChat::Network ALIAS chat_network)
set_target_properties(chat_network PROPERTIES AUTOMOC ON)
target_include_directories(chat_network PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(chat_network PUBLIC Qt6::Network CryptoChat::Protocol)
target_compile_features(chat_network PUBLIC cxx_std_23)
