#ifndef CRYPTOGRAPHY_MODES_HPP
#define CRYPTOGRAPHY_MODES_HPP

#include <vector>
#include <span>
#include <cstddef>
#include <memory>
#include <iosfwd>
#include <functional>
#include <cstdint>
#include "crypto/cipher.hpp"
#include "crypto/padding.hpp"

namespace crypto::modes {
    enum class CipherMode {
        ECB = 0,
        CBC = 1,
        PCBC = 2,
        CFB = 3,
        OFB = 4,
        CTR = 5,
        RandomDelta = 6,
    };

    class CipherModeStrategy {
    public:
        virtual ~CipherModeStrategy() = default;

        [[nodiscard]]
        virtual std::vector<std::byte> Encrypt(
            const cipher::SymmetricCipher& cipher,
            std::span<const std::byte> data,
            padding::PaddingMode padding_mode
        ) const = 0;

        [[nodiscard]]
        virtual std::vector<std::byte> Decrypt(
            const cipher::SymmetricCipher& cipher,
            std::span<const std::byte> data,
            padding::PaddingMode padding_mode
        ) const = 0;
        virtual void EncryptStream(
            const cipher::SymmetricCipher& cipher,
            std::istream& input, std::ostream& output,
            padding::PaddingMode padding_mode,
            const std::function<void(std::uint64_t)>& progress = {}
        ) const = 0;

        virtual void DecryptStream(
            const cipher::SymmetricCipher& cipher,
            std::istream& input, std::ostream& output,
            padding::PaddingMode padding_mode,
            const std::function<void(std::uint64_t)>& progress = {}
        ) const = 0;
    };

    [[nodiscard]]
    std::unique_ptr<CipherModeStrategy> MakeCipherModeStrategy(
        CipherMode cipher_mode,
        std::span<const std::byte> iv = {},
        const std::vector<std::vector<std::byte>>& extra_parameters = {}
    );
}

#endif //CRYPTOGRAPHY_MODES_HPP