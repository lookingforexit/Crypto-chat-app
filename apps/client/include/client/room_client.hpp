#ifndef CRYPTOCHAT_ROOM_CLIENT_HPP
#define CRYPTOCHAT_ROOM_CLIENT_HPP

#include "client/secure_chat_session.hpp"
#include "network/room_message.hpp"
#include "network/session_message.hpp"

namespace client {
    class RoomClient final {
    public:
        [[nodiscard]]
        std::optional<network::Message> Apply(const network::RoomEvent& event);
        [[nodiscard]]
        std::optional<network::Message> Exchange(const network::SessionMessage& message);
        void Close(const protocol::SessionID& id);
        void Reset();
        [[nodiscard]]
        bool IsReady() const;
        [[nodiscard]]
        const std::optional<network::RoomEvent>& Current() const;
        [[nodiscard]]
        SecureChatSession& Session();
        [[nodiscard]]
        std::shared_ptr<SecureChatSession> SharedSession();

    private:
        network::Message Wrap(const std::vector<std::byte>& data) const;
        std::optional<network::RoomEvent> room_;
        std::optional<protocol::SessionID> last_session_;
        std::shared_ptr<SecureChatSession> session_;
    };
}

#endif
