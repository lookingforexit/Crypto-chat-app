#include "protocol/secure_message.hpp"
#include "crypto/key_derivation.hpp"

#include <gtest/gtest.h>
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <string>

namespace {
    protocol::SecureMessage Sample() {
        protocol::SecureMessage msg{};
        for (std::size_t i = 0; i < 16; ++i) {
            msg.header.session_id[i] = static_cast<std::byte>(i);
            msg.header.transfer_id[i] = static_cast<std::byte>(i + 16);
            msg.header.iv.push_back(static_cast<std::byte>(i + 32));
        }
        msg.header.sequence = 0x0102030405060708;
        msg.header.ciphertext_size = 257;
        for (std::size_t i = 0; i < msg.tag.size(); ++i) {
            msg.tag[i] = static_cast<std::byte>(i + 64);
        }
        return msg;
    }

    std::string Hex(std::span<const std::byte> bytes) {
        std::string result;
        for (const auto byte : bytes) {
            const auto value = std::to_integer<unsigned>(byte);
            result += "0123456789abcdef"[value >> 4];
            result += "0123456789abcdef"[value & 15];
        }
        return result;
    }

    std::array<std::byte, 32> Tag(const protocol::SecureMessageHeader& header,
                                 std::span<const std::byte> payload, std::size_t step) {
        std::array<std::byte, 32> key{};
        for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::byte>(i);
        crypto::HmacSha256Context mac(key);
        mac.Update(protocol::EncodeAuthenticatedHeader(header));
        while (!payload.empty()) {
            const auto count = std::min(step, payload.size());
            mac.Update(payload.first(count));
            payload = payload.subspan(count);
        }
        return mac.Finalize();
    }
}

TEST(SecureMessage, ExactWireLayout) {
    const auto bytes = protocol::EncodeSecureMessage(Sample());
    EXPECT_EQ(Hex(bytes),
        "000102030405060708090a0b0c0d0e0f"
        "101112131415161718191a1b1c1d1e1f"
        "0102030405060708" "0000000000000101" "10"
        "202122232425262728292a2b2c2d2e2f"
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
}

TEST(SecureMessage, RoundTripIncludesLargeSizesWithoutAllocatingCiphertext) {
    for (const auto size : {std::uint64_t{0}, std::uint64_t{1},
            std::uint64_t{1} << 32, std::numeric_limits<std::uint64_t>::max()}) {
        for (const bool with_iv : {false, true}) {
            auto msg = Sample();
            msg.header.ciphertext_size = size;
            msg.header.sequence = size;
            if (!with_iv) msg.header.iv.clear();
            const auto encoded = protocol::EncodeSecureMessage(msg);
            EXPECT_EQ(encoded.size(), with_iv ? 97u : 81u);
            const auto decoded = protocol::DecodeSecureMessage(encoded);
            EXPECT_EQ(decoded.header.session_id, msg.header.session_id);
            EXPECT_EQ(decoded.header.transfer_id, msg.header.transfer_id);
            EXPECT_EQ(decoded.header.sequence, size);
            EXPECT_EQ(decoded.header.ciphertext_size, size);
            EXPECT_EQ(decoded.header.iv, msg.header.iv);
            EXPECT_EQ(decoded.tag, msg.tag);
        }
    }
}

TEST(SecureMessage, RejectsEveryTruncationAndTrailingBytes) {
    for (const bool with_iv : {false, true}) {
        auto msg = Sample();
        if (!with_iv) msg.header.iv.clear();
        auto bytes = protocol::EncodeSecureMessage(msg);
        for (std::size_t size = 0; size < bytes.size(); ++size) {
            SCOPED_TRACE(size);
            EXPECT_THROW(protocol::DecodeSecureMessage(std::span(bytes).first(size)), std::invalid_argument);
        }
        bytes.push_back(std::byte{});
        EXPECT_THROW(protocol::DecodeSecureMessage(bytes), std::invalid_argument);
    }
}

TEST(SecureMessage, RejectsInvalidIVLengthsAndLengthMismatch) {
    for (unsigned size = 0; size < 256; ++size) {
        if (size == 0 || size == 16) continue;
        auto msg = Sample();
        msg.header.iv.resize(size);
        EXPECT_THROW(protocol::EncodeSecureMessage(msg), std::invalid_argument);
        EXPECT_THROW(protocol::EncodeAuthenticatedHeader(msg.header), std::invalid_argument);
        auto bytes = protocol::EncodeSecureMessage(Sample());
        bytes[48] = static_cast<std::byte>(size);
        EXPECT_THROW(protocol::DecodeSecureMessage(bytes), std::invalid_argument);
    }
    auto bytes = protocol::EncodeSecureMessage(Sample());
    bytes[48] = std::byte{};
    EXPECT_THROW(protocol::DecodeSecureMessage(bytes), std::invalid_argument);
}

TEST(SecureMessage, StreamingMACMatchesIndependentAnswer) {
    std::array<std::byte, 257> payload{};
    for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::byte>(i & 255u);
    // Fixed answer generated independently with Python hashlib/hmac.
    // Domain prefix: CryptoChat/secure-msg.
    for (const std::size_t step : {1u, 7u, 63u, 64u, 65u, 256u, 257u}) {
        EXPECT_EQ(Hex(Tag(Sample().header, payload, step)),
            "4e49bc16584074f02d93e713a90a5d39480d1dc3809f8c07ba6bb274fbd5ed60");
    }
}

TEST(SecureMessage, MACBindsEveryHeaderFieldAndCiphertextByte) {
    auto msg = Sample();
    std::array<std::byte, 257> payload{};
    const auto expected = Tag(msg.header, payload, 64);
    auto bytes = protocol::EncodeSecureMessage(msg);
    for (std::size_t i = 0; i < 65; ++i) {
        if (i == 48) continue; // IV length is validated by the decoder.
        auto changed = bytes;
        changed[i] ^= std::byte{1};
        const auto decoded = protocol::DecodeSecureMessage(changed);
        EXPECT_NE(Tag(decoded.header, payload, 64), expected) << i;
    }
    for (auto& byte : payload) {
        byte ^= std::byte{1};
        EXPECT_NE(Tag(msg.header, payload, 64), expected);
        byte ^= std::byte{1};
    }
    msg.tag.fill(std::byte{0xff});
    EXPECT_EQ(protocol::EncodeAuthenticatedHeader(msg.header),
              protocol::EncodeAuthenticatedHeader(Sample().header));
}

TEST(SecureMessage, DecodedMetadataOwnsItsBytes) {
    auto bytes = protocol::EncodeSecureMessage(Sample());
    const auto decoded = protocol::DecodeSecureMessage(bytes);
    std::fill(bytes.begin(), bytes.end(), std::byte{});
    EXPECT_EQ(protocol::EncodeSecureMessage(decoded), protocol::EncodeSecureMessage(Sample()));
}
