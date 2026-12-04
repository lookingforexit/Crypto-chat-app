#include "crypto/key_derivation.hpp"

#include <algorithm>
#include <stdexcept>


namespace crypto {
    HmacSha256Context::HmacSha256Context(std::span<const std::byte> key) {
        std::array<std::byte, 64> key_block{};
        if (key.size() > key_block.size()) {
            const auto digest = Sha256(key);
            std::ranges::copy(digest, key_block.begin());
        } else {
            std::ranges::copy(key, key_block.begin());
        }
        std::array<std::byte, 64> inner_pad{};
        std::array<std::byte, 64> outer_pad{};
        for (std::size_t i = 0; i < key_block.size(); ++i) {
            inner_pad[i] = key_block[i] ^ std::byte{0x36};
            outer_pad[i] = key_block[i] ^ std::byte{0x5c};
        }
        inner_.Update(inner_pad);
        outer_.Update(outer_pad);
    }

    void HmacSha256Context::Update(std::span<const std::byte> data) {
        inner_.Update(data);
    }

    std::array<std::byte, 32> HmacSha256Context::Finalize() const {
        auto outer = outer_;
        outer.Update(inner_.Finalize());

        return outer.Finalize();
    }

    std::array<std::byte, 32> HmacSha256(std::span<const std::byte> key, std::span<const std::byte> msg) {
        HmacSha256Context context(key);
        context.Update(msg);

        return context.Finalize();
    }

    std::vector<std::byte> DeriveKey(
        std::span<const std::byte> secret, std::span<const std::byte> salt,
        std::span<const std::byte> info, std::size_t key_size
    ) {
        if (secret.empty()) {
            throw std::invalid_argument("secret must not be empty");
        }

        if (key_size != 16 && key_size != 24 && key_size != 32) {
            throw std::invalid_argument("key size must be 16, 24 or 32 bytes");
        }

        constexpr std::array<std::byte, 32> default_salt{};
        if (salt.empty()) {
            salt = std::span<const std::byte>{default_salt};
        }

        const auto prk = HmacSha256(salt, secret);

        std::vector expand_input(info.begin(), info.end());

        expand_input.push_back(std::byte{1});

        const auto block = HmacSha256(prk, expand_input);
        const auto key = std::span<const std::byte>{block}.first(key_size);

        return {key.begin(), key.end()};
    }
}