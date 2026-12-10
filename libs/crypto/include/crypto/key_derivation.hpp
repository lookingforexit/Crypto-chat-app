#ifndef CRYPTO_CHAT_KEY_DERIVATION_HPP
#define CRYPTO_CHAT_KEY_DERIVATION_HPP

#include <vector>
#include "crypto/sha256.hpp"

namespace crypto {
    class HmacSha256Context final {
    public:
        explicit HmacSha256Context(std::span<const std::byte> key);

        void Update(std::span<const std::byte> data);

        [[nodiscard]]
        std::array<std::byte, 32> Finalize() const;

    private:
        Sha256Context inner_;
        Sha256Context outer_;
    };

    [[nodiscard]]
    std::array<std::byte, 32> HmacSha256(std::span<const std::byte> key, std::span<const std::byte> msg);

    [[nodiscard]]
    std::vector<std::byte> DeriveKey(
        std::span<const std::byte> secret, std::span<const std::byte> salt,
        std::span<const std::byte> info, std::size_t key_size
    );

    [[nodiscard]]
    std::vector<std::byte> Pbkdf2HmacSha256(
        std::span<const std::byte> password,
        std::span<const std::byte> salt,
        std::uint32_t iterations,
        std::size_t key_size = 32
    );
}

#endif //CRYPTO_CHAT_KEY_DERIVATION_HPP
