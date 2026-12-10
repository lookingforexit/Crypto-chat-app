#include <gtest/gtest.h>
#include <stdexcept>
#include "protocol/control_message.hpp"
#include "protocol/key_confirmation.hpp"
#include "server/session_router.hpp"

namespace {
    protocol::SessionID Session(unsigned value = 1) {
        protocol::SessionID id{};
        id[0] = static_cast<std::byte>(value);
        id[1] = static_cast<std::byte>(value >> 8);
        return id;
    }

    QByteArray Array(std::span<const std::byte> data) {
        return {reinterpret_cast<const char*>(data.data()), static_cast<qsizetype>(data.size())};
    }

    network::Message Exchange(const protocol::SessionID& id, unsigned role = 0) {
        QByteArray data(293, '\0');
        data[0] = static_cast<char>(role);
        return {network::MessageType::KeyExchange,
                network::EncodeSessionMessage(network::MessageType::KeyExchange, {id, data})};
    }

    network::Message Confirmation(const protocol::SessionID& id, protocol::Role role) {
        const std::array<std::byte, 32> key{};
        return {network::MessageType::KeyConfirmation, network::EncodeSessionMessage(
            network::MessageType::KeyConfirmation, {id, Array(protocol::CreateKeyConfirmation(id, role, key))})};
    }

    network::Message Control(const protocol::SessionID& id) {
        const std::array<std::byte, 32> key{};
        return {network::MessageType::Control, network::EncodeSessionMessage(network::MessageType::Control,
            {id, Array(protocol::EncodeControlMessage({id, 0, protocol::ResendRequest{0, 3}}, key))})};
    }

    network::Message Chunk(const protocol::SessionID& id) {
        protocol::TransferChunk chunk{};
        chunk.total_size = 1;
        chunk.data = {std::byte{255}};
        return {network::MessageType::PublishChunk, network::EncodeChunkMessage({id, chunk})};
    }

    class SessionRouterTest : public testing::Test {
    protected:
        server::SessionRouter router;

        void SetUp() override {
            router.AddSession(Session(), 1, 2);
            router.AddSession(Session(2), 1, 3);
            router.AddSession(Session(3), 4, 5);
        }
    };
}

TEST_F(SessionRouterTest, RoutesExchangeInBothDirectionsWithoutChangingBytes) {
    for (const auto sender : {1u, 2u}) {
        const auto message = Exchange(Session(), sender - 1);
        const auto result = router.Route(sender, message);
        EXPECT_EQ(result.session_id, Session());
        EXPECT_EQ(result.receiver, sender == 1 ? 2 : 1);
        EXPECT_EQ(result.message.type, message.type);
        EXPECT_EQ(result.message.payload, message.payload);
    }
}

TEST_F(SessionRouterTest, RoutesConfirmationControlAndChunks) {
    for (const auto sender : {1u, 2u}) {
        const auto role = sender == 1 ? protocol::Role::Initiator : protocol::Role::Responder;
        for (const auto& message : {Confirmation(Session(), role), Control(Session()), Chunk(Session())}) {
            const auto result = router.Route(sender, message);
            EXPECT_EQ(result.receiver, sender == 1 ? 2 : 1);
            EXPECT_EQ(result.message.type, message.type);
            EXPECT_EQ(result.message.payload, message.payload);
        }
    }
}

TEST_F(SessionRouterTest, RejectsOtherClientsAndUnknownSessions) {
    for (const auto& message : {Exchange(Session()), Confirmation(Session(), protocol::Role::Initiator),
                               Control(Session()), Chunk(Session())}) {
        for (const auto sender : {0u, 3u, 4u}) {
            EXPECT_THROW((void)router.Route(sender, message), std::invalid_argument);
        }
    }

    EXPECT_THROW((void)router.Route(1, Exchange(Session(4))), std::invalid_argument);
    EXPECT_EQ(router.Route(1, Exchange(Session(2))).receiver, 3);
}

TEST_F(SessionRouterTest, RejectsWrongExchangeAndConfirmationRoles) {
    EXPECT_THROW((void)router.Route(1, Exchange(Session(), 1)), std::invalid_argument);
    EXPECT_THROW((void)router.Route(2, Exchange(Session(), 0)), std::invalid_argument);
    EXPECT_THROW((void)router.Route(1, Confirmation(Session(), protocol::Role::Responder)), std::invalid_argument);
    EXPECT_THROW((void)router.Route(2, Confirmation(Session(), protocol::Role::Initiator)), std::invalid_argument);
    EXPECT_NO_THROW((void)router.Route(1, Exchange(Session())));
}

TEST_F(SessionRouterTest, RejectsServerMessagesAndAckForwarding) {
    for (const auto type : {network::MessageType::Hello, network::MessageType::HelloReply,
                           network::MessageType::ChunkPublished, network::MessageType::DeliverChunk,
                           network::MessageType::AckChunk, network::MessageType::SessionClosed,
                           static_cast<network::MessageType>(255)}) {
        EXPECT_THROW((void)router.Route(1, {type, {}}), std::invalid_argument);
    }
}

TEST_F(SessionRouterTest, RejectsMalformedMessagesWithoutChangingSession) {
    for (const auto type : {network::MessageType::KeyExchange, network::MessageType::KeyConfirmation,
                           network::MessageType::Control, network::MessageType::PublishChunk}) {
        EXPECT_THROW((void)router.Route(1, {type, QByteArray(1, '\0')}), std::invalid_argument);
    }

    EXPECT_EQ(router.Route(1, Exchange(Session())).receiver, 2);
}

TEST_F(SessionRouterTest, RejectsReplacingSessionAndInvalidParticipants) {
    EXPECT_THROW(router.AddSession(Session(), 3, 4), std::logic_error);
    EXPECT_THROW(router.AddSession(Session(4), 0, 4), std::invalid_argument);
    EXPECT_THROW(router.AddSession(Session(4), 4, 0), std::invalid_argument);
    EXPECT_THROW(router.AddSession(Session(4), 4, 4), std::invalid_argument);
    EXPECT_EQ(router.Route(1, Exchange(Session())).receiver, 2);
}

TEST_F(SessionRouterTest, OnlyAssignedReceiverCanAcknowledgeDelivery) {
    router.RegisterDelivery(Session(), 2, 10);
    const auto ack = network::EncodeChunkAck({Session(), 10});
    EXPECT_THROW((void)router.AcceptAck(1, ack), std::invalid_argument);
    EXPECT_THROW((void)router.AcceptAck(3, ack), std::invalid_argument);
    EXPECT_EQ(router.AcceptAck(2, ack), 10);
    EXPECT_THROW((void)router.AcceptAck(2, ack), std::invalid_argument);
}

TEST_F(SessionRouterTest, AckMustMatchSessionAndPendingDelivery) {
    router.RegisterDelivery(Session(), 1, 10);
    EXPECT_THROW((void)router.AcceptAck(1, network::EncodeChunkAck({Session(2), 10})), std::invalid_argument);
    EXPECT_THROW((void)router.AcceptAck(1, network::EncodeChunkAck({Session(), 11})), std::invalid_argument);
    EXPECT_THROW((void)router.AcceptAck(1, QByteArray(24, '\0')), std::invalid_argument);
    EXPECT_EQ(router.AcceptAck(1, network::EncodeChunkAck({Session(), 10})), 10);
}

TEST_F(SessionRouterTest, InvalidDeliveryDoesNotOverwriteExistingOne) {
    router.RegisterDelivery(Session(), 2, 10);
    EXPECT_THROW(router.RegisterDelivery(Session(2), 3, 10), std::logic_error);
    EXPECT_THROW(router.RegisterDelivery(Session(), 2, 0), std::invalid_argument);
    EXPECT_THROW(router.RegisterDelivery(Session(), 3, 11), std::invalid_argument);
    EXPECT_THROW(router.RegisterDelivery(Session(4), 2, 11), std::invalid_argument);
    EXPECT_EQ(router.AcceptAck(2, network::EncodeChunkAck({Session(), 10})), 10);
}

TEST_F(SessionRouterTest, PendingDeliveryLimitIsReleasedByAck) {
    for (std::uint64_t id = 1; id <= 64; ++id) {
        router.RegisterDelivery(Session(), 2, id);
    }

    EXPECT_THROW(router.RegisterDelivery(Session(), 2, 65), std::length_error);
    EXPECT_EQ(router.AcceptAck(2, network::EncodeChunkAck({Session(), 1})), 1);
    EXPECT_NO_THROW(router.RegisterDelivery(Session(), 2, 65));
}

TEST_F(SessionRouterTest, RemoveSessionReturnsOnlyUnacknowledgedDeliveryIds) {
    router.RegisterDelivery(Session(), 1, 10);
    router.RegisterDelivery(Session(), 2, 11);
    router.RegisterDelivery(Session(2), 3, 12);
    EXPECT_EQ(router.AcceptAck(1, network::EncodeChunkAck({Session(), 10})), 10);
    EXPECT_EQ(router.RemoveSession(Session()), (std::vector<std::uint64_t>{11}));
    EXPECT_TRUE(router.RemoveSession(Session()).empty());
    EXPECT_THROW((void)router.Route(1, Exchange(Session())), std::invalid_argument);
    EXPECT_EQ(router.AcceptAck(3, network::EncodeChunkAck({Session(2), 12})), 12);
}

TEST_F(SessionRouterTest, RemoveClientClosesAllItsSessionsAndPreservesOthers) {
    router.RegisterDelivery(Session(), 2, 10);
    router.RegisterDelivery(Session(2), 1, 11);
    router.RegisterDelivery(Session(3), 5, 12);
    EXPECT_EQ(router.RemoveClient(1), (std::vector<std::uint64_t>{10, 11}));
    EXPECT_TRUE(router.RemoveClient(1).empty());
    EXPECT_THROW((void)router.Route(2, Exchange(Session(), 1)), std::invalid_argument);
    EXPECT_THROW((void)router.Route(3, Exchange(Session(2), 1)), std::invalid_argument);
    EXPECT_EQ(router.Route(4, Exchange(Session(3))).receiver, 5);
    EXPECT_EQ(router.AcceptAck(5, network::EncodeChunkAck({Session(3), 12})), 12);
}

TEST_F(SessionRouterTest, RemovedSessionCanBeCreatedAgainWithoutOldAcks) {
    router.RegisterDelivery(Session(), 2, 10);
    EXPECT_EQ(router.RemoveSession(Session()), (std::vector<std::uint64_t>{10}));
    router.AddSession(Session(), 3, 4);
    EXPECT_EQ(router.Route(3, Exchange(Session())).receiver, 4);
    EXPECT_THROW((void)router.AcceptAck(4, network::EncodeChunkAck({Session(), 10})), std::invalid_argument);
}

TEST(SessionRouter, SessionLimitIsReleasedAfterRemoval) {
    server::SessionRouter router;
    for (unsigned i = 0; i < 1024; ++i) {
        router.AddSession(Session(i), 1, 2);
    }

    EXPECT_THROW(router.AddSession(Session(1024), 1, 2), std::length_error);
    EXPECT_TRUE(router.RemoveSession(Session(0)).empty());
    EXPECT_NO_THROW(router.AddSession(Session(1024), 1, 2));
}
