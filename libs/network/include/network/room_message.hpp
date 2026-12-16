#ifndef CRYPTOCHAT_ROOM_MESSAGE_HPP
#define CRYPTOCHAT_ROOM_MESSAGE_HPP

#include <QByteArray>
#include <string>
#include "protocol/session_keys.hpp"

namespace network {
    enum class RoomAction : std::uint8_t { Create, Join, Close, Leave, LeaveBoth };
    enum class RoomState : std::uint8_t { Waiting, Invited, Ready, Closed, Disconnected, WaitingPeer };
    enum class RoomStatus : std::uint8_t { Success, Offline, NotContact, Busy, NotFound, ServerError };

    struct RoomRequest {
        RoomAction action{};
        protocol::SessionID id{};
        std::int64_t peer{};
        protocol::SessionParams params{};
    };

    struct RoomEvent {
        RoomState state{};
        RoomStatus status{};
        protocol::SessionID id{};
        protocol::Role role{};
        std::int64_t peer{};
        std::string login{};
        protocol::SessionParams params{};
        protocol::SessionID session_id{};
    };

    [[nodiscard]]
    QByteArray EncodeRoomRequest(const RoomRequest& request);
    [[nodiscard]]
    RoomRequest DecodeRoomRequest(QByteArrayView data);
    [[nodiscard]]
    QByteArray EncodeRoomEvent(const RoomEvent& event);
    [[nodiscard]]
    RoomEvent DecodeRoomEvent(QByteArrayView data);
}

#endif
