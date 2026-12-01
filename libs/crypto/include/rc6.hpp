#ifndef CRYPTO_CHAT_APP_RC6_HPP
#define CRYPTO_CHAT_APP_RC6_HPP

#include <vector>
#include <span>
#include <cstddef>
#include <cstdint>
#include "cipher.hpp"

namespace crypto::cipher {
    class RC6 final : public SymmetricCipher {
    public:
        ~RC6() override = default;

        [[nodiscard]]
        std::vector<std::byte> EncryptBlock(std::span<const std::byte> block) const override;
        [[nodiscard]]
        std::vector<std::byte> DecryptBlock(std::span<const std::byte> block) const override;

        void SetKey(std::span<const std::byte> key) override;

        [[nodiscard]]
        std::size_t BlockSize() const override;

    private:
        std::vector<std::vector<std::byte>> round_keys_;
    };
}

#endif //CRYPTO_CHAT_APP_RC6_HPP
