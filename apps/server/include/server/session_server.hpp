#ifndef CRYPTOCHAT_SESSION_SERVER_HPP
#define CRYPTOCHAT_SESSION_SERVER_HPP

#include <chrono>
#include <memory>
#include <vector>
#include "server/fragment_broker.hpp"
#include "server/session_router.hpp"

namespace server {
    struct ServerEvent {
        ClientID client{};
        network::Message message;
        bool disconnect{};
    };

    class SessionServer final {
    public:
        explicit SessionServer(FragmentBroker& broker);
        ~SessionServer();
        SessionServer(const SessionServer&) = delete;
        SessionServer& operator=(const SessionServer&) = delete;

        [[nodiscard]]
        ClientID AddClient();
        void RemoveClient(ClientID client);
        void OpenSession(const protocol::SessionID& id, ClientID initiator, ClientID responder);
        void CloseSession(const protocol::SessionID& id);
        [[nodiscard]]
        bool IsReady(const protocol::SessionID& id) const;
        void Handle(ClientID client, const network::Message& message);
        void Tick(std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());
        [[nodiscard]]
        std::vector<ServerEvent> TakeEvents();

    private:
        class Impl;
        std::unique_ptr<Impl> impl_;
    };
}

#endif
