#include <QtEndian>
#include <stdexcept>
#include "network/auth_message.hpp"

namespace network {
    namespace {
        void ValidateSizes(std::size_t login, std::size_t password) {
            if (login < 3 || login > 32 || password < 8 || password > 1024) {
                throw std::invalid_argument("invalid credentials size");
            }
        }

        void ValidateReply(const AuthReply& reply) {
            if (static_cast<unsigned>(reply.status) > static_cast<unsigned>(AuthStatus::AlreadyAuthenticated)) {
                throw std::invalid_argument("invalid auth status");
            }
            if (reply.status == AuthStatus::Success) {
                if (reply.user_id <= 0 || reply.login.size() < 3 || reply.login.size() > 32) {
                    throw std::invalid_argument("invalid auth user");
                }
            } else if (reply.user_id != 0 || !reply.login.empty()) {
                throw std::invalid_argument("unexpected auth user");
            }
        }

        std::string Text(QByteArrayView data) {
            return {data.data(), static_cast<std::size_t>(data.size())};
        }
    }

    QByteArray EncodeCredentials(const Credentials& credentials) {
        ValidateSizes(credentials.login.size(), credentials.password.size());
        QByteArray output(2 * sizeof(quint16), '\0');
        qToBigEndian<quint16>(static_cast<quint16>(credentials.login.size()), output.data());
        qToBigEndian<quint16>(static_cast<quint16>(credentials.password.size()), output.data() + sizeof(quint16));
        output.append(credentials.login.data(), static_cast<qsizetype>(credentials.login.size()));
        output.append(credentials.password.data(), static_cast<qsizetype>(credentials.password.size()));

        return output;
    }

    Credentials DecodeCredentials(QByteArrayView data) {
        constexpr qsizetype header = 2 * sizeof(quint16);
        if (data.size() < header || data.size() > header + 32 + 1024) {
            throw std::invalid_argument("invalid credentials msg size");
        }
        const auto login_size = qFromBigEndian<quint16>(data.data());
        const auto password_size = qFromBigEndian<quint16>(data.data() + sizeof(quint16));
        ValidateSizes(login_size, password_size);
        if (data.size() != header + login_size + password_size) {
            throw std::invalid_argument("credentials msg size mismatch");
        }

        return {.login = Text(data.sliced(header, login_size)), .password = Text(data.sliced(header + login_size, password_size))};
    }

    QByteArray EncodeAuthReply(const AuthReply& reply) {
        ValidateReply(reply);
        QByteArray output(1, static_cast<char>(reply.status));
        if (reply.status != AuthStatus::Success) {

            return output;
        }
        output.resize(1 + sizeof(qint64) + sizeof(quint16));
        qToBigEndian<qint64>(reply.user_id, output.data() + 1);
        qToBigEndian<quint16>(static_cast<quint16>(reply.login.size()), output.data() + 1 + sizeof(qint64));
        output.append(reply.login.data(), static_cast<qsizetype>(reply.login.size()));

        return output;
    }

    AuthReply DecodeAuthReply(QByteArrayView data) {
        constexpr qsizetype header = 1 + sizeof(qint64) + sizeof(quint16);
        if (data.empty() || data.size() > header + 32) {
            throw std::invalid_argument("invalid auth reply size");
        }
        AuthReply reply{.status = static_cast<AuthStatus>(static_cast<unsigned char>(data[0]))};
        if (reply.status == AuthStatus::Success) {
            if (data.size() < header) {
                throw std::invalid_argument("invalid auth reply size");
            }
            const auto login_size = qFromBigEndian<quint16>(data.data() + 1 + sizeof(qint64));
            if (data.size() != header + login_size) {
                throw std::invalid_argument("auth reply size mismatch");
            }
            reply.user_id = qFromBigEndian<qint64>(data.data() + 1);
            reply.login = Text(data.sliced(header));
        } else if (data.size() != 1) {
            throw std::invalid_argument("invalid auth reply size");
        }
        ValidateReply(reply);

        return reply;
    }
}
