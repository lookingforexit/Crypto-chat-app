#ifndef CRYPTOCHAT_AUTH_MESSAGE_HPP
#define CRYPTOCHAT_AUTH_MESSAGE_HPP

#include <QByteArray>
#include <cstdint>
#include <string>

namespace network {
    struct Credentials {
        std::string login;
        std::string password;
    };

    enum class AuthStatus : std::uint8_t {
        Success = 0,
        LoginTaken = 1,
        InvalidCredentials = 2,
        InvalidInput = 3,
        Busy = 4,
        ServerError = 5,
        AlreadyAuthenticated = 6,
    };

    struct AuthReply {
        AuthStatus status{};
        std::int64_t user_id{};
        std::string login{};
    };

    [[nodiscard]]
    QByteArray EncodeCredentials(const Credentials& credentials);
    [[nodiscard]]
    Credentials DecodeCredentials(QByteArrayView data);
    [[nodiscard]]
    QByteArray EncodeAuthReply(const AuthReply& reply);
    [[nodiscard]]
    AuthReply DecodeAuthReply(QByteArrayView data);
}

#endif
