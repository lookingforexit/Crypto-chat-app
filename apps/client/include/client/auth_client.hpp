#ifndef CRYPTOCHAT_AUTH_CLIENT_HPP
#define CRYPTOCHAT_AUTH_CLIENT_HPP

#include <optional>
#include "network/auth_message.hpp"
#include "network/frame.hpp"

namespace client {
    enum class AuthState {
        Disconnected,
        WaitingHello,
        Ready,
        Registering,
        LoggingIn,
        Authenticated,
    };

    class AuthClient final {
    public:
        [[nodiscard]]
        network::Message Start();
        [[nodiscard]]
        network::Message Request(network::MessageType type, const network::Credentials& credentials);
        [[nodiscard]]
        std::optional<network::AuthReply> Receive(const network::Message& message);
        void Reset();
        [[nodiscard]]
        AuthState State() const noexcept;
        [[nodiscard]]
        const std::optional<network::AuthReply>& CurrentUser() const noexcept;

    private:
        AuthState state_ = AuthState::Disconnected;
        std::optional<network::AuthReply> user_;
    };
}

#endif
