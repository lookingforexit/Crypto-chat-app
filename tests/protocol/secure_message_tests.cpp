#include <gtest/gtest.h>
#include <limits>
#include "protocol/secure_message.hpp"

TEST(SecureMessage, MetadataRoundTripAndExactSize) {
    for (const auto iv_size : {0u, 16u}) {
        protocol::SecureMessage message{};
        message.header.session_id[0] = std::byte{1};
        message.header.transfer_id[0] = std::byte{2};
        message.header.sequence = 7;
        message.header.ciphertext_size = std::numeric_limits<std::uint64_t>::max();
        message.header.iv.resize(iv_size, std::byte{3});
        const auto bytes = protocol::EncodeSecureMessage(message);
        EXPECT_EQ(bytes.size(), 49 + iv_size);
        const auto decoded = protocol::DecodeSecureMessage(bytes);
        EXPECT_EQ(decoded.header.ciphertext_size, message.header.ciphertext_size);
        EXPECT_EQ(protocol::EncodeSecureMessage(decoded), bytes);
        for (std::size_t size = 0; size < bytes.size(); ++size) {
            EXPECT_THROW((void)protocol::DecodeSecureMessage(std::span(bytes).first(size)), std::invalid_argument);
        }
        auto invalid = bytes;
        invalid.push_back(std::byte{});
        EXPECT_THROW((void)protocol::DecodeSecureMessage(invalid), std::invalid_argument);
        invalid = bytes;
        invalid[48] = std::byte{15};
        EXPECT_THROW((void)protocol::DecodeSecureMessage(invalid), std::invalid_argument);
    }
}
