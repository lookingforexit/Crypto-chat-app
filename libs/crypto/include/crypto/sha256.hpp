#ifndef CRYPTO_CHAT_SHA256_HPP
#define CRYPTO_CHAT_SHA256_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace crypto {
    class Sha256Context final {
    public:
        void Update(std::span<const std::byte> data);

        [[nodiscard]]
        std::array<std::byte, 32> Finalize() const;

    private:
        void Compress(std::span<const std::byte, 64> block);

    private:
        std::array<std::uint32_t, 8> state_{
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        };
        std::array<std::byte, 64> buffer_{};
        std::size_t buffer_size_{};
        std::uint64_t total_size_{};
    };

    [[nodiscard]]
    std::array<std::byte, 32> Sha256(std::span<const std::byte> data);
}

#endif // CRYPTO_CHAT_SHA256_HPP
