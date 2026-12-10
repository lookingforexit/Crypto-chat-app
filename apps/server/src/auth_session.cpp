#include <chrono>
#include <stdexcept>
#include "server/auth_session.hpp"

namespace server {
    namespace {
        network::Message Reply(network::MessageType type, network::AuthStatus status) {
            return {.type = type, .payload = network::EncodeAuthReply({.status = status})};
        }
    }

    AuthSession::AuthSession(UserStore& users) : users_(users) {}

    std::optional<network::Message> AuthSession::Handle(const network::Message& message) {
        if (message.type != network::MessageType::RegisterRequest && message.type != network::MessageType::LoginRequest) {
            throw std::invalid_argument("invalid auth request type");
        }
        const auto type = message.type == network::MessageType::RegisterRequest
            ? network::MessageType::RegisterReply : network::MessageType::LoginReply;
        if (user_) {

            return Reply(type, network::AuthStatus::AlreadyAuthenticated);
        }
        if (pending_.valid()) {

            return Reply(type, network::AuthStatus::Busy);
        }

        try {
            auto [login, password] = network::DecodeCredentials(message.payload);
            auto result = message.type == network::MessageType::RegisterRequest
                ? users_.Register(std::move(login), std::move(password))
                : users_.Authenticate(std::move(login), std::move(password));
            if (!result.valid()) {
                throw std::runtime_error("invalid user store result");
            }
            pending_ = std::move(result);
            reply_type_ = type;

            return std::nullopt;
        } catch (const std::invalid_argument&) {

            return Reply(type, network::AuthStatus::InvalidInput);
        } catch (const std::length_error&) {

            return Reply(type, network::AuthStatus::Busy);
        } catch (const std::exception&) {

            return Reply(type, network::AuthStatus::ServerError);
        }
    }

    std::optional<network::Message> AuthSession::Poll() {
        if (!pending_.valid() || pending_.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {

            return std::nullopt;
        }
        auto pending = std::move(pending_);
        try {
            auto user = pending.get();
            if (!user) {

                return Reply(reply_type_, reply_type_ == network::MessageType::RegisterReply
                    ? network::AuthStatus::LoginTaken : network::AuthStatus::InvalidCredentials);
            }
            auto payload = network::EncodeAuthReply({network::AuthStatus::Success, user->id, user->login});
            if (reply_type_ == network::MessageType::LoginReply) {
                user_ = std::move(user);
            }

            return network::Message{reply_type_, std::move(payload)};
        } catch (const std::exception&) {

            return Reply(reply_type_, network::AuthStatus::ServerError);
        }
    }

    const std::optional<User>& AuthSession::CurrentUser() const noexcept {
        return user_;
    }
}
