#include "crypto/camellia.hpp"

namespace crypto::cipher {
    namespace {
        inline constexpr std::uint8_t kBlockSize = 16;

        inline constexpr std::array<std::uint64_t, 6> kSigma{
            0xA09E667F3BCC908B,
            0xB67AE8584CAA73B2,
            0xC6EF372FE94F82BE,
            0x54FF53A5F1D36F1C,
            0x10E527FADE682D1D,
            0xB05688C2B3E6C1FD
        };

        inline constexpr std::array<std::uint8_t, 256> kSBox{
            112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65,
            35, 239, 107, 147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189,
            134, 184, 175, 143, 124, 235, 31, 206, 62, 48, 220, 95, 94, 197, 11, 26,
            166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108, 77,
            139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153,
            223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215,
            20, 88, 58, 97, 222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34,
            254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252, 105, 80,
            170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210,
            16,196, 0, 72,163,247,117,219,138,  3,230,218,  9, 63,221,148,
            135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226,
            82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46,
            233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180, 89,
            120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250,
            114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164,
            64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158
        };

        enum class Direction {
            Encrypt = 0,
            Decrypt = 1,
        };

        std::uint64_t LoadBigEndian(std::span<const std::byte> bytes) noexcept {
            std::uint64_t result{0};

            for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
                result = (result << 8) | static_cast<std::uint64_t>(bytes[i]);
            }

            return result;
        }

        void StoreBigEndian(std::uint64_t value, std::span<std::byte> bytes) noexcept {
            for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
                const auto shift = (sizeof(std::uint64_t) - i - 1) << 3;
                bytes[i] = static_cast<std::byte>(value >> shift) & std::byte{0xFF};
            }
        }

        std::array<std::uint64_t, 2> ReadState(std::span<const std::byte> block) {
            if (block.size() != kBlockSize) {
                throw std::invalid_argument("invalid block size");
            }

            return {
                LoadBigEndian(block.first(sizeof(std::uint64_t))),
                LoadBigEndian(block.subspan(sizeof(std::uint64_t), sizeof(std::uint64_t)))
            };
        }

        std::vector<std::byte> WriteState(const std::array<std::uint64_t, 2>& state) {
            std::vector<std::byte> result(kBlockSize);
            const std::span output{result};

            StoreBigEndian(state[0], output.first(sizeof(std::uint64_t)));
            StoreBigEndian(state[1], output.subspan(sizeof(std::uint64_t), sizeof(std::uint64_t)));

            return result;
        }

        std::array<std::uint64_t, 2> RotateLeft128(std::array<std::uint64_t, 2> value, std::uint64_t shift) {
            shift &= 127;

            if (shift >= 64) {
                std::swap(value[0], value[1]);
                shift -= 64;
            }

            if (shift == 0) {
                return value;
            }

            return {
                (value[0] << shift) | (value[1] >> (64 - shift)),
                (value[1] << shift) | (value[0] >> (64 - shift))
            };
        }

        std::uint64_t F(std::uint64_t input, std::uint64_t key) noexcept {
            const auto value = input ^ key;

            std::array<std::uint8_t, 8> t{};

            for (std::size_t i = 0; i < t.size(); ++i) {
                const auto shift = (t.size() - i - 1) << 3;
                t[i] = static_cast<std::uint8_t>(value >> shift);
            }

            t[0] = kSBox[t[0]];
            t[1] = std::rotl(kSBox[t[1]], 1);
            t[2] = std::rotr(kSBox[t[2]], 1);
            t[3] = kSBox[std::rotl(t[3], 1)];
            t[4] = std::rotl(kSBox[t[4]], 1);
            t[5] = std::rotr(kSBox[t[5]], 1);
            t[6] = kSBox[std::rotl(t[6], 1)];
            t[7] = kSBox[t[7]];

            const std::array y{
                static_cast<std::uint8_t>(
                    t[0] ^ t[2] ^ t[3] ^ t[5] ^ t[6] ^ t[7]
                ),
                static_cast<std::uint8_t>(
                    t[0] ^ t[1] ^ t[3] ^ t[4] ^ t[6] ^ t[7]
                ),
                static_cast<std::uint8_t>(
                    t[0] ^ t[1] ^ t[2] ^ t[4] ^ t[5] ^ t[7]
                ),
                static_cast<std::uint8_t>(
                    t[1] ^ t[2] ^ t[3] ^ t[4] ^ t[5] ^ t[6]
                ),
                static_cast<std::uint8_t>(
                    t[0] ^ t[1] ^ t[5] ^ t[6] ^ t[7]
                ),
                static_cast<std::uint8_t>(
                    t[1] ^ t[2] ^ t[4] ^ t[6] ^ t[7]
                ),
                static_cast<std::uint8_t>(
                    t[2] ^ t[3] ^ t[4] ^ t[5] ^ t[7]
                ),
                static_cast<std::uint8_t>(
                    t[0] ^ t[3] ^ t[4] ^ t[5] ^ t[6]
                )
            };

            std::uint64_t result{0};

            for (const auto byte: y) {
                result = (result << 8) | byte;
            }

            return result;
        }

        std::uint64_t FL(std::uint64_t input, std::uint64_t key) noexcept {
            std::uint32_t x1 = input >> 32;
            std::uint32_t x2 = input;

            const std::uint32_t k1 = key >> 32;
            const std::uint32_t k2 = key;

            x2 ^= std::rotl(x1 & k1, 1);
            x1 ^= x2 | k2;

            return (std::uint64_t{x1} << 32) | x2;
        }

        std::uint64_t FLInverse(std::uint64_t input, std::uint64_t key) noexcept {
            std::uint32_t x1 = input >> 32;
            std::uint32_t x2 = input;

            const std::uint32_t k1 = key >> 32;
            const std::uint32_t k2 = key;

            x1 ^= x2 | k2;
            x2 ^= std::rotl(x1 & k1, 1);

            return (std::uint64_t{x1} << 32) | x2;
        }

        class CamelliaKeyExpansion final : public KeyExpansion {
        public:
            ~CamelliaKeyExpansion() override = default;

            [[nodiscard]]
            std::vector<std::vector<std::byte>> GenerateRoundKeys(std::span<const std::byte> input_key) const override;
        };

        class CamelliaRoundTransformation final : public RoundTransformation {
        public:
            explicit CamelliaRoundTransformation(Direction direction) : direction_(direction) {}

            ~CamelliaRoundTransformation() override = default;

            [[nodiscard]]
            std::vector<std::byte> Transform(std::span<const std::byte> input_block, std::span<const std::byte> round_key) const override;

        private:
            Direction direction_;
        };

        std::vector<std::byte> TransformLayer(
            std::span<const std::byte> block,
            std::span<const std::byte> layer_key,
            Direction direction
       ) {
            auto state = ReadState(block);
            const auto keys = ReadState(layer_key);

            if (direction == Direction::Encrypt) {
                state[0] = FL(state[0], keys[0]);
                state[1] = FLInverse(state[1], keys[1]);
            } else {
                state[0] = FLInverse(state[0], keys[0]);
                state[1] = FL(state[1], keys[1]);
            }

            return WriteState(state);
        }
    }

    std::vector<std::vector<std::byte> > CamelliaKeyExpansion::GenerateRoundKeys(std::span<const std::byte> input_key) const {
        if (input_key.size() != 16 && input_key.size() != 24 && input_key.size() != 32) {
            throw std::invalid_argument("invalid key size");
        }

        const bool is_small_key = input_key.size() == 16;

        const std::array<std::uint64_t, 2> kl = ReadState(input_key.first(kBlockSize));
        std::array<std::uint64_t, 2> kr{};

        if (input_key.size() == 24) {
            kr[0] = LoadBigEndian(
                input_key.subspan(kBlockSize, sizeof(std::uint64_t))
            );

            kr[1] = ~kr[0];
        } else if (input_key.size() == 32) {
            kr = ReadState(
                input_key.subspan(kBlockSize, kBlockSize)
            );
        }

        std::uint64_t d1 = kl[0] ^ kr[0];
        std::uint64_t d2 = kl[1] ^ kr[1];

        d2 ^= F(d1, kSigma[0]);
        d1 ^= F(d2, kSigma[1]);

        d1 ^= kl[0];
        d2 ^= kl[1];

        d2 ^= F(d1, kSigma[2]);
        d1 ^= F(d2, kSigma[3]);

        const std::array ka{d1, d2};

        std::vector<std::vector<std::byte>> keys;

        const auto append = [&keys](
            const std::array<std::uint64_t, 2>& value,
            unsigned shift
        ) {
            keys.push_back(WriteState(RotateLeft128(value, shift)));
        };

        append(kl, 0);

        if (is_small_key) {
            append(ka, 0);
            append(kl, 15);
            append(ka, 15);

            append(ka, 30);

            append(kl, 45);

            keys.push_back(WriteState(std::array{
                RotateLeft128(ka, 45)[0],
                RotateLeft128(kl, 60)[1]
            }));

            append(ka, 60);

            append(kl, 77);

            append(kl, 94);
            append(ka, 94);
            append(kl, 111);

            append(ka, 111);
        } else {
            d1 = ka[0] ^ kr[0];
            d2 = ka[1] ^ kr[1];

            d2 ^= F(d1, kSigma[4]);
            d1 ^= F(d2, kSigma[5]);

            const std::array kb{d1, d2};

            append(kb, 0);
            append(kr, 15);
            append(ka, 15);

            append(kr, 30);

            append(kb, 30);
            append(kl, 45);
            append(ka, 45);

            append(kl, 60);

            append(kr, 60);
            append(kb, 60);
            append(kl, 77);

            append(ka, 77);

            append(kr, 94);
            append(ka, 94);
            append(kl, 111);

            append(kb, 111);
        }

        return keys;
    }

    std::vector<std::byte> CamelliaRoundTransformation::Transform(std::span<const std::byte> input_block, std::span<const std::byte> round_key) const {
        auto state = ReadState(input_block);
        const auto keys = ReadState(round_key);

        auto& [left, right] = state;

        if (direction_ == Direction::Encrypt) {
            right ^= F(left, keys[0]);
            left ^= F(right, keys[1]);
        } else {
            left ^= F(right, keys[1]);
            right ^= F(left, keys[0]);
        }

        return WriteState(state);
    }

    std::size_t Camellia::BlockSize() const {
        return kBlockSize;
    }

    void Camellia::SetKey(std::span<const std::byte> key) {
        const CamelliaKeyExpansion expansion;

        round_keys_ = expansion.GenerateRoundKeys(key);
    }

    std::vector<std::byte> Camellia::EncryptBlock(std::span<const std::byte> block) const {
        if (round_keys_.empty()) {
            throw std::logic_error("key isnt set");
        }

        auto words = ReadState(block);
        const auto initial_key = ReadState(round_keys_.front());

        words[0] ^= initial_key[0];
        words[1] ^= initial_key[1];

        auto state = WriteState(words);

        const CamelliaRoundTransformation transformation{Direction::Encrypt};

        const std::size_t last = round_keys_.size() - 1;

        for (std::size_t i = 1; i < last; ++i) {
            if ((i & 3) == 0) {
                state = TransformLayer(
                    state,
                    round_keys_[i],
                    Direction::Encrypt
                );
            } else {
                state = transformation.Transform(
                    state,
                    round_keys_[i]
                );
            }
        }

        words = ReadState(state);
        const auto final_key = ReadState(round_keys_.back());

        return WriteState(std::array{
            words[1] ^ final_key[0],
            words[0] ^ final_key[1]
        });
    }

    std::vector<std::byte> Camellia::DecryptBlock(std::span<const std::byte> block) const {
        if (round_keys_.empty()) {
            throw std::logic_error("key is not set");
        }

        const auto encrypted = ReadState(block);
        const auto final_key = ReadState(round_keys_.back());

        auto state = WriteState(std::array{
            encrypted[1] ^ final_key[1],
            encrypted[0] ^ final_key[0]
        });

        const CamelliaRoundTransformation transformation{Direction::Decrypt};

        const std::size_t last = round_keys_.size() - 1;

        for (std::size_t i = last - 1; i > 0; --i) {
            if ((i & 3) == 0) {
                state = TransformLayer(
                    state,
                    round_keys_[i],
                    Direction::Decrypt
                );
            } else {
                state = transformation.Transform(
                    state,
                    round_keys_[i]
                );
            }
        }

        auto words = ReadState(state);
        const auto initial_key = ReadState(round_keys_.front());

        words[0] ^= initial_key[0];
        words[1] ^= initial_key[1];

        return WriteState(words);
    }
}
