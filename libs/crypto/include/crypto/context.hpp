#ifndef CRYPTOGRAPHY_CONTEXT_HPP
#define CRYPTOGRAPHY_CONTEXT_HPP

#include <span>
#include <future>
#include <filesystem>
#include <memory>
#include "crypto/cipher.hpp"
#include "crypto/padding.hpp"
#include "crypto/modes.hpp"

namespace crypto::context {
    class SymmetricCipherContext final {
    public:
        SymmetricCipherContext(
            std::unique_ptr<cipher::SymmetricCipher> cipher,
            std::span<const std::byte> key,
            modes::CipherMode cipher_mode,
            padding::PaddingMode padding_mode,
            std::span<const std::byte> iv = {},
            const std::vector<std::vector<std::byte>>& extra_parameters = {}
        );

        ~SymmetricCipherContext();

        SymmetricCipherContext(const SymmetricCipherContext& rhs) = delete;
        SymmetricCipherContext& operator=(const SymmetricCipherContext& rhs) = delete;

        SymmetricCipherContext(SymmetricCipherContext&& rhs) noexcept;
        SymmetricCipherContext& operator=(SymmetricCipherContext&& rhs) noexcept;

        [[nodiscard]]
        std::future<std::vector<std::byte>> EncryptAsync(std::span<const std::byte> input) const;
        [[nodiscard]]
        std::future<std::vector<std::byte>> DecryptAsync(std::span<const std::byte> input) const;

        [[nodiscard]]
        std::future<void> EncryptFileAsync(
            const std::filesystem::path& input_path,
            const std::filesystem::path& output_path
        ) const;
        [[nodiscard]]
        std::future<void> DecryptFileAsync(
            const std::filesystem::path& input_path,
            const std::filesystem::path& output_path
        ) const;

    private:
        class SymmetricCipherContextImpl;
        std::shared_ptr<SymmetricCipherContextImpl> symmetric_cipher_context_impl_;
    };
}

#endif //CRYPTOGRAPHY_CONTEXT_HPP
