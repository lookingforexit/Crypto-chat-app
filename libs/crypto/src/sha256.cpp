#include "crypto/sha256.hpp"

#include <algorithm>
#include <bit>
#include <limits>
#include <stdexcept>

namespace crypto {
    namespace {
        inline constexpr std::array<std::uint32_t, 64> kRoundConstants{
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
            0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
            0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
            0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
            0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
            0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
            0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
            0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        };
    }

    void Sha256Context::Compress(std::span<const std::byte, 64> block) {
        std::array<std::uint32_t, 64> words{};

        for (std::size_t i = 0; i < 16; ++i) {
            for (std::size_t j = 0; j < 4; ++j) {
                words[i] = (words[i] << 8) | std::to_integer<std::uint32_t>(block[i * 4 + j]);
            }
        }

        for (std::size_t i = 16; i < words.size(); ++i) {
            const auto x = words[i - 15];
            const auto y = words[i - 2];

            const auto sigma0 = std::rotr(x, 7) ^ std::rotr(x, 18) ^ (x >> 3);
            const auto sigma1 = std::rotr(y, 17) ^ std::rotr(y, 19) ^ (y >> 10);

            words[i] = words[i - 16] + sigma0 + words[i - 7] + sigma1;
        }

        auto a = state_[0];
        auto b = state_[1];
        auto c = state_[2];
        auto d = state_[3];
        auto e = state_[4];
        auto f = state_[5];
        auto g = state_[6];
        auto h = state_[7];

        for (std::size_t i = 0; i < words.size(); ++i) {
            const auto sum1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);

            const auto choose = (e & f) ^ (~e & g);

            const auto temp1 = h + sum1 + choose + kRoundConstants[i] + words[i];

            const auto sum0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);

            const auto majority = (a & b) ^ (a & c) ^ (b & c);

            const auto temp2 = sum0 + majority;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }

    void Sha256Context::Update(std::span<const std::byte> data) {
        constexpr auto max_bytes = std::numeric_limits<std::uint64_t>::max() >> 3;
        if (data.size() > max_bytes - total_size_) {
            throw std::length_error("SHA-256 input is too large");
        }
        total_size_ += data.size();

        if (buffer_size_ != 0) {
            const auto count = std::min(buffer_.size() - buffer_size_, data.size());
            std::copy_n(data.begin(), count, buffer_.begin() + buffer_size_);
            buffer_size_ += count;
            data = data.subspan(count);
            if (buffer_size_ == buffer_.size()) {
                Compress(buffer_);
                buffer_size_ = 0;
            }
        }
        while (data.size() >= buffer_.size()) {
            Compress(data.first<64>());
            data = data.subspan(buffer_.size());
        }
        if (!data.empty()) {
            std::ranges::copy(data, buffer_.begin());
            buffer_size_ = data.size();
        }
    }

    std::array<std::byte, 32> Sha256Context::Finalize() const {
        auto copy = *this;
        const auto bit_length = total_size_ << 3;
        copy.buffer_[copy.buffer_size_++] = std::byte{0x80};
        if (copy.buffer_size_ > 56) {
            std::fill(copy.buffer_.begin() + copy.buffer_size_, copy.buffer_.end(), std::byte{});
            copy.Compress(copy.buffer_);
            copy.buffer_size_ = 0;
        }
        std::fill(copy.buffer_.begin() + copy.buffer_size_, copy.buffer_.begin() + 56, std::byte{});
        for (std::size_t i = 0; i < 8; ++i) {
            copy.buffer_[56 + i] = static_cast<std::byte>((bit_length >> ((7 - i) << 3)) & 0xFF);
        }
        copy.Compress(copy.buffer_);
        std::array<std::byte, 32> result{};

        for (std::size_t i = 0; i < copy.state_.size(); ++i) {
            for (std::size_t j = 0; j < 4; ++j) {
                const auto shift = (3 - j) << 3;

                result[i * 4 + j] = static_cast<std::byte>((copy.state_[i] >> shift) & 0xFF);
            }
        }

        return result;
    }

    std::array<std::byte, 32> Sha256(std::span<const std::byte> data) {
        Sha256Context context;
        context.Update(data);

        return context.Finalize();
    }
}