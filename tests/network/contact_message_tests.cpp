#include <gtest/gtest.h>
#include <limits>
#include "network/contact_message.hpp"
#include "network/frame.hpp"

TEST(NetworkContacts, ExactRequestFormatAndEveryTruncation) {
    const std::vector<network::ContactRequest> requests{
        {network::ContactAction::List, {}, 0x0102030405060708},
        {network::ContactAction::Request, "alice"}, {network::ContactAction::Accept, "alice"},
        {network::ContactAction::Reject, "alice"}, {network::ContactAction::Remove, "alice"}
    };
    EXPECT_EQ(network::EncodeContactRequest(requests[0]), QByteArray::fromHex("000102030405060708"));
    EXPECT_EQ(network::EncodeContactRequest(requests[1]), QByteArray::fromHex("0105616c696365"));
    for (const auto& request : requests) {
        const auto bytes = network::EncodeContactRequest(request);
        EXPECT_EQ(network::EncodeContactRequest(network::DecodeContactRequest(bytes)), bytes);
        for (qsizetype size = 0; size < bytes.size(); ++size) {
            EXPECT_THROW((void)network::DecodeContactRequest(QByteArrayView(bytes).first(size)), std::invalid_argument);
        }
        EXPECT_THROW((void)network::DecodeContactRequest(bytes + 'x'), std::invalid_argument);
    }
}

TEST(NetworkContacts, RejectsInvalidRequests) {
    for (const auto size : {0u, 1u, 2u, 33u, 1000u}) {
        EXPECT_THROW((void)network::EncodeContactRequest({network::ContactAction::Request, std::string(size, 'a')}), std::invalid_argument);
    }
    EXPECT_THROW((void)network::EncodeContactRequest({network::ContactAction::List, "alice"}), std::invalid_argument);
    EXPECT_THROW((void)network::EncodeContactRequest({network::ContactAction::List, {}, -1}), std::invalid_argument);
    EXPECT_THROW((void)network::EncodeContactRequest({network::ContactAction::Accept, "alice", 1}), std::invalid_argument);
    for (unsigned action = 5; action < 256; ++action) {
        EXPECT_THROW((void)network::DecodeContactRequest(QByteArray(1, static_cast<char>(action))), std::invalid_argument);
    }
}

TEST(NetworkContacts, RoundTripsEveryStatusAndAction) {
    for (unsigned action = 0; action <= 4; ++action) {
        for (unsigned status = 0; status <= 6; ++status) {
            const network::ContactReply reply{static_cast<network::ContactAction>(action), static_cast<network::ContactStatus>(status)};
            const auto bytes = network::EncodeContactReply(reply);
            EXPECT_EQ(bytes.size(), 4);
            EXPECT_EQ(network::EncodeContactReply(network::DecodeContactReply(bytes)), bytes);
            EXPECT_THROW((void)network::DecodeContactReply(bytes + 'x'), std::invalid_argument);
        }
    }
}

TEST(NetworkContacts, MaximumPageFitsFrameAndPreservesStates) {
    network::ContactReply reply{network::ContactAction::List, network::ContactStatus::Success, true};
    for (unsigned i = 0; i < network::kContactPageSize; ++i) {
        reply.contacts.push_back({i + 1, std::string(32, 'a'), static_cast<network::ContactState>(i % 3)});
    }
    const auto bytes = network::EncodeContactReply(reply);
    EXPECT_EQ(bytes.size(), 4204);
    EXPECT_EQ(network::EncodeContactReply(network::DecodeContactReply(bytes)), bytes);
    for (qsizetype size = 0; size < bytes.size(); ++size) {
        EXPECT_THROW((void)network::DecodeContactReply(QByteArrayView(bytes).first(size)), std::invalid_argument);
    }
    const auto frame = network::EncodeFrame(network::MessageType::ContactReply, bytes);
    for (qsizetype split = 0; split <= frame.size(); ++split) {
        network::FrameDecoder decoder;
        auto messages = decoder.Feed(QByteArrayView(frame).first(split));
        messages.append(decoder.Feed(QByteArrayView(frame).sliced(split)));
        ASSERT_EQ(messages.size(), 1);
        EXPECT_EQ(messages[0].payload, bytes);
    }
    reply.contacts.push_back({101, "bob", network::ContactState::Incoming});
    EXPECT_THROW((void)network::EncodeContactReply(reply), std::invalid_argument);
}

TEST(NetworkContacts, RejectsInvalidReplyStructure) {
    network::ContactReply reply{network::ContactAction::List, network::ContactStatus::Success, false,
        {{1, "alice", network::ContactState::Incoming}, {2, "bob", network::ContactState::Outgoing}}};
    const auto valid = reply;
    for (const auto id : {std::int64_t{-1}, std::int64_t{0}, std::int64_t{1}}) {
        reply.contacts[1].id = id;
        EXPECT_THROW((void)network::EncodeContactReply(reply), std::invalid_argument);
    }
    reply = valid;
    reply.contacts[0].state = static_cast<network::ContactState>(3);
    EXPECT_THROW((void)network::EncodeContactReply(reply), std::invalid_argument);
    reply = valid;
    reply.status = network::ContactStatus::ServerError;
    EXPECT_THROW((void)network::EncodeContactReply(reply), std::invalid_argument);
    reply = valid;
    reply.action = network::ContactAction::Accept;
    EXPECT_THROW((void)network::EncodeContactReply(reply), std::invalid_argument);
    EXPECT_THROW((void)network::EncodeContactReply({network::ContactAction::List, network::ContactStatus::Success, true}), std::invalid_argument);
    const auto bytes = network::EncodeContactReply(valid);
    for (unsigned value = 7; value <= 255; ++value) {
        auto invalid = bytes;
        invalid[1] = static_cast<char>(value);
        EXPECT_THROW((void)network::DecodeContactReply(invalid), std::invalid_argument);
    }
    auto invalid = bytes;
    invalid[2] = 2;
    EXPECT_THROW((void)network::DecodeContactReply(invalid), std::invalid_argument);
    invalid = bytes;
    invalid[3] = 0;
    EXPECT_THROW((void)network::DecodeContactReply(invalid), std::invalid_argument);
}
