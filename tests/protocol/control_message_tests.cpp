#include <gtest/gtest.h>
#include "protocol/control_message.hpp"

TEST(ControlMessage, RoundTripsAllPayloadsAndChecksLengths) {
    for (const auto iv_size : {0u, 16u}) {
        protocol::SecureMessage offer{};
        offer.header.iv.resize(iv_size);
        offer.header.ciphertext_size = 16;
        for (const protocol::ControlPayload payload : {protocol::ControlPayload{protocol::TransferOffer{offer}},
             protocol::ControlPayload{protocol::TransferCancel{}}, protocol::ControlPayload{protocol::ResendRequest{2, 5}}}) {
            protocol::ControlMessage message{{}, 7, payload};
            const auto bytes = protocol::EncodeControlMessage(message);
            EXPECT_EQ(protocol::EncodeControlMessage(protocol::DecodeControlMessage(bytes, {})), bytes);
            for (std::size_t size = 0; size < bytes.size(); ++size) {
                EXPECT_THROW((void)protocol::DecodeControlMessage(std::span(bytes).first(size), {}), std::invalid_argument);
            }
            auto extra = bytes;
            extra.push_back(std::byte{});
            EXPECT_THROW((void)protocol::DecodeControlMessage(extra, {}), std::invalid_argument);
            protocol::SessionID wrong{};
            wrong[0] = std::byte{1};
            EXPECT_THROW((void)protocol::DecodeControlMessage(bytes, wrong), std::invalid_argument);
            auto invalid = bytes;
            invalid[0] = std::byte{255};
            EXPECT_THROW((void)protocol::DecodeControlMessage(invalid, {}), std::invalid_argument);
        }
    }
}

TEST(ControlMessage, RejectsInvalidResendAndMismatchedOffer) {
    for (const auto range : {protocol::ResendRequest{4, 3}, protocol::ResendRequest{0, 64}}) {
        EXPECT_THROW((void)protocol::EncodeControlMessage({{}, 0, range}), std::invalid_argument);
    }
    protocol::SecureMessage offer{};
    offer.header.session_id[0] = std::byte{1};
    EXPECT_THROW((void)protocol::EncodeControlMessage({{}, 0, protocol::TransferOffer{offer}}), std::invalid_argument);
    EXPECT_EQ(protocol::EncodeControlMessage({{}, 0, protocol::TransferCancel{}}).size(), 41);
}
