#include <QCryptographicHash>
#include <algorithm>
#include <span>
#include <stdexcept>
#include "crypto/diffie_hellman.hpp"
#include "server/password.hpp"

namespace server {
    namespace {
        std::array<std::byte, 32> PasswordDigest(std::string_view password, std::span<const std::byte> salt) {
            QCryptographicHash hash(QCryptographicHash::Sha256);
            hash.addData(QByteArrayView(reinterpret_cast<const char*>(salt.data()), static_cast<qsizetype>(salt.size())));
            hash.addData(QByteArrayView(password.data(), static_cast<qsizetype>(password.size())));
            const auto digest = hash.result();
            if (digest.size() != 32) {
                throw std::runtime_error("unable to calculate password hash");
            }
            std::array<std::byte, 32> result;
            std::ranges::copy(std::as_bytes(std::span(digest.constData(), static_cast<std::size_t>(digest.size()))), result.begin());

            return result;
        }
    }

    std::string NormalizeLogin(std::string_view login) {
        if (login.size() < 3 || login.size() > 32) {
            throw std::invalid_argument("invalid login size");
        }

        std::string result(login);
        for (auto& value : result) {
            if (value >= 'A' && value <= 'Z') {
                value = static_cast<char>(value + ('a' - 'A'));
            }
            if ((value < 'a' || value > 'z') && (value < '0' || value > '9') && value != '_') {
                throw std::invalid_argument("invalid login");
            }
        }

        return result;
    }

    void ValidatePassword(std::string_view password) {
        if (password.size() < 8 || password.size() > 1024) {
            throw std::invalid_argument("invalid password size");
        }
    }

    PasswordHash HashPassword(std::string_view password) {
        ValidatePassword(password);
        PasswordHash result;
        const auto salt = crypto::GenerateRandomBytes(result.salt.size());
        std::ranges::copy(salt, result.salt.begin());
        result.digest = PasswordDigest(password, result.salt);

        return result;
    }

    bool VerifyPassword(std::string_view password, const PasswordHash& hash) {
        ValidatePassword(password);
        const auto digest = PasswordDigest(password, hash.salt);
        unsigned difference = 0;
        for (std::size_t i = 0; i < digest.size(); ++i) {
            difference |= std::to_integer<unsigned>(digest[i] ^ hash.digest[i]);
        }

        return difference == 0;
    }
}
