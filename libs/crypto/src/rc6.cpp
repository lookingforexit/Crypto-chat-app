#include "crypto/rc6.hpp"

#include <bit>
#include <array>
#include <cstdint>
#include <stdexcept>

namespace crypto::cipher {
    namespace {
        inline constexpr std::uint32_t kP32{0xB7E15163};
        inline constexpr std::uint32_t kQ32{0x9E3779B9};

        inline constexpr std::uint8_t kBlockSize = 16;
        inline constexpr std::uint8_t kRoundCount = 20;

        enum class Direction {
            Encrypt = 0,
            Decrypt = 1,
        };

        std::uint32_t LoadLittleEndian(std::span<const std::byte> bytes) noexcept {
            std::uint32_t result{0};

            for (std::size_t i = 0; i < sizeof(std::uint32_t); ++i) {
                result |= static_cast<std::uint32_t>(bytes[i]) << (i << 3);
            }

            return result;
        }

        void StoreLittleEndian(std::uint32_t value, std::span<std::byte> bytes) noexcept {
            for (std::size_t i = 0; i < sizeof(std::uint32_t); ++i) {
                bytes[i] = static_cast<std::byte>(value >> (i << 3)) & std::byte{0xFF};
            }
        }

        std::array<std::uint32_t, 4> ReadState(std::span<const std::byte> block) {
            if (block.size() != kBlockSize) {
                throw std::invalid_argument("invalid block size");
            }

            std::array<std::uint32_t, 4> state{};

            for (std::size_t i = 0; i < state.size(); ++i) {
                state[i] = LoadLittleEndian(block.subspan(i * sizeof(std::uint32_t), sizeof(std::uint32_t)));
            }

            return state;
        }

        std::vector<std::byte> WriteState(const std::array<std::uint32_t, 4>& state) {
            std::vector<std::byte> result(kBlockSize);

            for (std::size_t i = 0; i < state.size(); ++i) {
                StoreLittleEndian(state[i], {result.begin() + static_cast<std::ptrdiff_t>(i * sizeof(std::uint32_t)), sizeof(std::uint32_t)});
            }

            return result;
        }

        class RC6KeyExpansion final : public KeyExpansion {
        public:
            ~RC6KeyExpansion() override = default;

            [[nodiscard]]
            std::vector<std::vector<std::byte>> GenerateRoundKeys(std::span<const std::byte> input_key) const override;
        };

        class RC6RoundTransformation : public RoundTransformation {
        public:
            explicit RC6RoundTransformation(Direction direction) : direction_{direction} {}

            ~RC6RoundTransformation() override = default;

            [[nodiscard]]
            std::vector<std::byte> Transform(std::span<const std::byte> input_block, std::span<const std::byte> round_key) const override;

        private:
            Direction direction_;
        };
    }

    std::vector<std::vector<std::byte> > RC6KeyExpansion::GenerateRoundKeys(std::span<const std::byte> input_key) const {
        if (input_key.size() != 16 && input_key.size() != 24 && input_key.size() != 32) {
            throw std::invalid_argument("invalid key size");
        }

        const std::size_t words_count = input_key.size() >> 2;
        std::vector<std::uint32_t> L(words_count);

        for (std::size_t i = 0; i < words_count; ++i) {
            L[i] = LoadLittleEndian(input_key.subspan(i << 2, 4));
        }

        std::array<std::uint32_t, 2 + (kRoundCount << 1) + 2> S{};
        S[0] = kP32;

        for (std::size_t i = 1; i < S.size(); ++i) {
            S[i] = S[i - 1] + kQ32;
        }

        std::uint32_t a{0};
        std::uint32_t b{0};

        std::size_t i{0};
        std::size_t j{0};

        const std::size_t iterations = 3 * std::max(L.size(), S.size());
        for (std::size_t k = 0; k < iterations; ++k) {
            S[i] = std::rotl(S[i] + a + b, 3);
            a = S[i];

            L[j] = std::rotl(L[j] + a + b, static_cast<int>(a + b & 31));
            b = L[j];

            i = (i + 1) % S.size();
            j = (j + 1) % L.size();
        }

        std::vector result(kRoundCount + 2, std::vector<std::byte>(sizeof(std::uint32_t) << 1));
        for (std::size_t k = 0; k < result.size(); ++k) {
            const std::span output{result[k]};

            StoreLittleEndian(S[k << 1], output.first(sizeof(std::uint32_t)));
            StoreLittleEndian(S[(k << 1) + 1], output.subspan(sizeof(std::uint32_t), sizeof(std::uint32_t)));
        }

        return result;
    }

    std::vector<std::byte> RC6RoundTransformation::Transform(std::span<const std::byte> input_block, std::span<const std::byte> round_key) const {
        if (round_key.size() != sizeof(std::uint32_t) << 1) {
            throw std::invalid_argument("invalid size of round key");
        }

        auto state = ReadState(input_block);
        auto& [a, b, c, d] = state;

        const auto rk1 = LoadLittleEndian(round_key.first(sizeof(std::uint32_t)));
        const auto rk2 = LoadLittleEndian(round_key.subspan(sizeof(std::uint32_t), sizeof(std::uint32_t)));

        if (direction_ == Direction::Decrypt) {
            const auto prev_d = d;
            d = c;
            c = b;
            b = a;
            a = prev_d;
        }

        const auto t = std::rotl(b * ((b << 1) + 1), 5);
        const auto u = std::rotl(d * ((d << 1) + 1), 5);

        if (direction_ == Direction::Encrypt) {
            a = std::rotl(a ^ t, static_cast<std::int32_t>(u & 31)) + rk1;
            c = std::rotl(c ^ u, static_cast<std::int32_t>(t & 31)) + rk2;

            const auto prev_a = a;
            a = b;
            b = c;
            c = d;
            d = prev_a;
        } else {
            a = std::rotr(a - rk1, static_cast<std::int32_t>(u & 31)) ^ t;
            c = std::rotr(c - rk2, static_cast<std::int32_t>(t & 31)) ^ u;
        }

        return WriteState(state);
    }

    void RC6::SetKey(std::span<const std::byte> key) {
        const RC6KeyExpansion key_expansion{};

        round_keys_ = key_expansion.GenerateRoundKeys(key);
    }

    std::size_t RC6::BlockSize() const {
        return kBlockSize;
    }

    std::vector<std::byte> RC6::EncryptBlock(std::span<const std::byte> block) const {
        if (round_keys_.empty()) {
            throw std::logic_error("key isnt set");
        }

        auto words = ReadState(block);
        const std::span iv{round_keys_.front()};

        words[1] += LoadLittleEndian(iv.first(sizeof(std::uint32_t)));
        words[3] += LoadLittleEndian(iv.subspan(sizeof(std::uint32_t), sizeof(std::uint32_t)));

        auto state = WriteState(words);

        const RC6RoundTransformation transform{Direction::Encrypt};
        const std::size_t last = round_keys_.size() - 1;

        for (std::size_t i = 1; i < last; ++i) {
            state = transform.Transform(state, round_keys_[i]);
        }

        words = ReadState(state);

        const std::span last_key{round_keys_.back()};

        words[0] += LoadLittleEndian(last_key.first(sizeof(std::uint32_t)));
        words[2] += LoadLittleEndian(last_key.subspan(sizeof(std::uint32_t), sizeof(std::uint32_t)));

        return WriteState(words);
    }

    std::vector<std::byte> RC6::DecryptBlock(std::span<const std::byte> block) const {
        if (round_keys_.empty()) {
            throw std::logic_error("key isnt set");
        }

        auto words = ReadState(block);

        const std::span last_key{round_keys_.back()};

        words[0] -= LoadLittleEndian(last_key.first(sizeof(std::uint32_t)));
        words[2] -= LoadLittleEndian(last_key.subspan(sizeof(std::uint32_t), sizeof(std::uint32_t)));

        auto state = WriteState(words);

        const RC6RoundTransformation transform{Direction::Decrypt};
        const std::size_t last = round_keys_.size() - 1;

        for (std::size_t i = last - 1; i > 0; --i) {
            state = transform.Transform(state, round_keys_[i]);
        }

        words = ReadState(state);

        const std::span iv{round_keys_.front()};

        words[1] -= LoadLittleEndian(iv.first(sizeof(std::uint32_t)));
        words[3] -= LoadLittleEndian(iv.subspan(sizeof(std::uint32_t), sizeof(std::uint32_t)));

        return WriteState(words);
    }
}
