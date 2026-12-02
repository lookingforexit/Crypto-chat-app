#ifndef CRYPTOCHAT_KEY_DERIVATION_HPP
#define CRYPTOCHAT_KEY_DERIVATION_HPP

#include <vector>
#include "crypto/sha256.hpp"

namespace crypto {
    [[nodiscard]]
    std::array<std::byte, 32> HmacSha256(std::span<const std::byte> key, std::span<const std::byte> msg);

    [[nodiscard]]
    std::vector<std::byte> DeriveKey(
        std::span<const std::byte> secret, std::span<const std::byte> salt,
        std::span<const std::byte> info, std::size_t key_size
    );
}

#endif //CRYPTOCHAT_KEY_DERIVATION_HPP
