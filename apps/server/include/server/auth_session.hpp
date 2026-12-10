#ifndef CRYPTOCHAT_AUTH_SESSION_HPP
#define CRYPTOCHAT_AUTH_SESSION_HPP

#include <optional>
#include "network/auth_message.hpp"
#include "network/frame.hpp"
#include "server/user_store.hpp"

namespace server {
    class AuthSession final {
    public:
        explicit AuthSession(UserStore& users);
        AuthSession(const AuthSession&) = delete;
        AuthSession& operator=(const AuthSession&) = delete;

        [[nodiscard]]
        std::optional<network::Message> Handle(const network::Message& message);
        [[nodiscard]]
        std::optional<network::Message> Poll();
        [[nodiscard]]
        const std::optional<User>& CurrentUser() const noexcept;

    private:
        UserStore& users_;
        std::optional<User> user_;
        network::MessageType reply_type_{};
        std::future<std::optional<User>> pending_;
    };
}

#endif
