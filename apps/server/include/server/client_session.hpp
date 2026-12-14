#ifndef CRYPTOCHAT_CLIENT_SESSION_HPP
#define CRYPTOCHAT_CLIENT_SESSION_HPP

#include "server/auth_session.hpp"
#include "server/contact_store.hpp"
#include "server/session_server.hpp"

namespace server {
    class ClientSession final {
    public:
        ClientSession(SessionServer& sessions, UserStore& users, ContactStore& contacts, ClientID client);
        [[nodiscard]]
        std::optional<network::Message> Handle(const network::Message& message);
        [[nodiscard]]
        std::optional<network::Message> Poll();
        [[nodiscard]]
        const std::optional<User>& CurrentUser() const noexcept;

    private:
        SessionServer& sessions_;
        AuthSession auth_;
        ContactStore& contacts_;
        std::future<network::ContactReply> pending_contacts_;
        network::ContactAction contact_action_{};
        ClientID client_;
        bool greeted_{};
    };
}

#endif
