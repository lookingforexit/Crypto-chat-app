#ifndef CRYPTOCHAT_CAMELLIA_HPP
#define CRYPTOCHAT_CAMELLIA_HPP

#include <cstddef>
#include <span>
#include <vector>
#include "crypto/cipher.hpp"

namespace crypto::cipher {
    class Camellia final : public SymmetricCipher {
    public:
        ~Camellia() override = default;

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

#endif //CRYPTOCHAT_CAMELLIA_HPP