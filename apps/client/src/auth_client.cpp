#include <stdexcept>
#include "client/auth_client.hpp"

namespace client {
    network::Message AuthClient::Start() {
        if (state_ != AuthState::Disconnected) {
            throw std::logic_error("connection already started");
        }
        state_ = AuthState::WaitingHello;

        return {network::MessageType::Hello, {}};
    }

    network::Message AuthClient::Request(network::MessageType type, const network::Credentials& credentials) {
        if (state_ != AuthState::Ready) {
            throw std::logic_error("client isnt ready");
        }
        if (type != network::MessageType::RegisterRequest && type != network::MessageType::LoginRequest) {
            throw std::invalid_argument("invalid auth request type");
        }
        auto payload = network::EncodeCredentials(credentials);
        state_ = type == network::MessageType::RegisterRequest ? AuthState::Registering : AuthState::LoggingIn;

        return {type, std::move(payload)};
    }

    std::optional<network::AuthReply> AuthClient::Receive(const network::Message& message) {
        if (state_ == AuthState::WaitingHello) {
            if (message.type != network::MessageType::HelloReply || !message.payload.isEmpty()) {
                throw std::invalid_argument("invalid server hello");
            }
            state_ = AuthState::Ready;

            return std::nullopt;
        }
        if ((state_ != AuthState::Registering || message.type != network::MessageType::RegisterReply) &&
            (state_ != AuthState::LoggingIn || message.type != network::MessageType::LoginReply)) {
            throw std::invalid_argument("unexpected auth reply");
        }
        auto reply = network::DecodeAuthReply(message.payload);
        if (state_ == AuthState::LoggingIn && reply.status == network::AuthStatus::Success) {
            user_ = reply;
            state_ = AuthState::Authenticated;
        } else {
            state_ = AuthState::Ready;
        }

        return reply;
    }

    void AuthClient::Reset() {
        user_.reset();
        state_ = AuthState::Disconnected;
    }

    AuthState AuthClient::State() const noexcept {
        return state_;
    }

    const std::optional<network::AuthReply>& AuthClient::CurrentUser() const noexcept {
        return user_;
    }
}
