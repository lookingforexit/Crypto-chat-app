#ifndef CRYPTOCHAT_PASSWORD_HPP
#define CRYPTOCHAT_PASSWORD_HPP

#include <array>
#include <cstddef>
#include <string>
#include <string_view>

namespace server {
    struct PasswordHash {
        std::array<std::byte, 16> salt{};
        std::array<std::byte, 32> digest{};
    };

    [[nodiscard]]
    std::string NormalizeLogin(std::string_view login);
    void ValidatePassword(std::string_view password);
    [[nodiscard]]
    PasswordHash HashPassword(std::string_view password);
    [[nodiscard]]
    bool VerifyPassword(std::string_view password, const PasswordHash& hash);
}

#endif
