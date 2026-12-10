#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>
#include "crypto/key_derivation.hpp"

namespace crypto {
    std::vector<std::byte> Pbkdf2HmacSha256(
        std::span<const std::byte> password,
        std::span<const std::byte> salt,
        std::uint32_t iterations,
        std::size_t key_size
    ) {
        constexpr std::size_t kBlockSize = 32;

        if (iterations == 0) {
            throw std::invalid_argument("invalid PBKDF2 iteration count");
        }

        if (key_size == 0) {
            throw std::invalid_argument("invalid PBKDF2 key size");
        }

        const auto blocks = key_size / kBlockSize + (key_size % kBlockSize != 0);
        if (blocks > std::numeric_limits<std::uint32_t>::max()) {
            throw std::length_error("PBKDF2 key is too big");
        }

        const HmacSha256Context base(password);
        auto salted = base;
        salted.Update(salt);
        std::vector<std::byte> output(key_size);

        for (std::size_t block = 0; block < blocks; ++block) {
            const auto index = static_cast<std::uint32_t>(block + 1);
            std::array<std::byte, sizeof(index)> counter{};
            for (std::size_t i = 0; i < counter.size(); ++i) {
                counter[i] = static_cast<std::byte>((index >> ((counter.size() - i - 1) << 3)) & 0xff);
            }

            auto first = salted;
            first.Update(counter);
            auto previous = first.Finalize();
            auto result = previous;

            for (std::uint32_t iteration = 1; iteration < iterations; ++iteration) {
                auto context = base;
                context.Update(previous);
                previous = context.Finalize();

                for (std::size_t i = 0; i < result.size(); ++i) {
                    result[i] ^= previous[i];
                }
            }

            const auto offset = block * kBlockSize;
            const auto count = std::min(kBlockSize, key_size - offset);
            std::ranges::copy(std::span(result).first(count), std::span(output).subspan(offset, count).begin());
        }

        return output;
    }
}
