#ifndef CRYPTOCHAT_SESSION_ROUTER_HPP
#define CRYPTOCHAT_SESSION_ROUTER_HPP

#include <map>
#include <vector>
#include "network/session_message.hpp"

namespace server {
    using ClientID = std::uint64_t;

    struct RoutedMessage {
        protocol::SessionID session_id{};
        ClientID receiver{};
        network::Message message;
    };

    class SessionRouter final {
    public:
        void AddSession(const protocol::SessionID& id, ClientID initiator, ClientID responder);
        [[nodiscard]]
        std::vector<std::uint64_t> RemoveSession(const protocol::SessionID& id);
        [[nodiscard]]
        std::vector<std::uint64_t> RemoveClient(ClientID client);
        [[nodiscard]]
        RoutedMessage Route(ClientID sender, const network::Message& message) const;
        void RegisterDelivery(const protocol::SessionID& id, ClientID receiver, std::uint64_t delivery_id);
        [[nodiscard]]
        std::uint64_t AcceptAck(ClientID receiver, QByteArrayView payload);

    private:
        struct Participants {
            ClientID initiator{};
            ClientID responder{};
        };

        struct PendingDelivery {
            protocol::SessionID session_id{};
            ClientID receiver{};
        };

        const Participants& FindSession(const protocol::SessionID& id, ClientID client) const;

    private:
        std::map<protocol::SessionID, Participants> sessions_;
        std::map<std::uint64_t, PendingDelivery> deliveries_;
    };
}

#endif
