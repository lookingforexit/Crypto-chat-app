#include <gtest/gtest.h>
#include <limits>
#include <stdexcept>
#include "network/session_message.hpp"
#include "protocol/control_message.hpp"
#include "protocol/key_confirmation.hpp"

namespace {
    protocol::SessionID Session() {
        protocol::SessionID id{};

        for (std::size_t i = 0; i < id.size(); ++i) {
            id[i] = static_cast<std::byte>(i);
        }

        return id;
    }

    protocol::TransferChunk Chunk(std::size_t size = 3) {
        protocol::TransferChunk chunk{};

        for (std::size_t i = 0; i < chunk.transfer_id.size(); ++i) {
            chunk.transfer_id[i] = static_cast<std::byte>(i + 16);
        }

        chunk.total_size = size;
        chunk.data.resize(size);

        for (std::size_t i = 0; i < size; ++i) {
            chunk.data[i] = static_cast<std::byte>(i);
        }

        return chunk;
    }

    QByteArray Array(std::span<const std::byte> data) {
        return {reinterpret_cast<const char*>(data.data()), static_cast<qsizetype>(data.size())};
    }

    template<class Decode>
    void RejectPrefixesAndSuffix(const QByteArray& data, Decode decode) {
        for (qsizetype size = 0; size < data.size(); ++size) {
            SCOPED_TRACE(size);
            EXPECT_THROW((void)decode(QByteArrayView(data).first(size)), std::invalid_argument);
        }

        EXPECT_THROW((void)decode(data + QByteArray(1, '\0')), std::invalid_argument);
    }
}

TEST(NetworkSession, ChunkExactWireFormat) {
    const auto data = network::EncodeChunkMessage({Session(), Chunk()});
    EXPECT_EQ(data, QByteArray::fromHex(
        "000102030405060708090a0b0c0d0e0f"
        "101112131415161718191a1b1c1d1e1f"
        "00000000000000030000000000000000000102"));
    const auto decoded = network::DecodeChunkMessage(data);
    EXPECT_EQ(decoded.session_id, Session());
    EXPECT_EQ(decoded.chunk.transfer_id, Chunk().transfer_id);
    EXPECT_EQ(decoded.chunk.total_size, 3);
    EXPECT_EQ(decoded.chunk.offset, 0);
    EXPECT_EQ(decoded.chunk.data, Chunk().data);
}

TEST(NetworkSession, EmptyAndMaximumChunks) {
    for (const auto size : {std::size_t{0}, protocol::kMaxChunkDataSize}) {
        const auto chunk = Chunk(size);
        const auto decoded = network::DecodeChunkMessage(network::EncodeChunkMessage({Session(), chunk}));
        EXPECT_EQ(decoded.chunk.data, chunk.data);
        EXPECT_EQ(decoded.chunk.total_size, chunk.total_size);
    }

    EXPECT_THROW((void)network::EncodeChunkMessage({Session(), Chunk(protocol::kMaxChunkDataSize + 1)}),
                 std::invalid_argument);
}

TEST(NetworkSession, ChunkRejectsTruncatedHeaderOversizeAndInvalidBounds) {
    const auto empty = network::EncodeChunkMessage({Session(), Chunk(0)});
    RejectPrefixesAndSuffix(empty, network::DecodeChunkMessage);
    EXPECT_THROW((void)network::DecodeChunkMessage(empty + QByteArray(protocol::kMaxChunkDataSize + 1, 'x')),
                 std::invalid_argument);
    auto chunk = Chunk();
    chunk.offset = chunk.total_size;
    EXPECT_THROW((void)network::EncodeChunkMessage({Session(), chunk}), std::invalid_argument);
    auto bytes = network::EncodeChunkMessage({Session(), Chunk()});
    bytes[47] = 4;
    EXPECT_THROW((void)network::DecodeChunkMessage(bytes), std::invalid_argument);
}

TEST(NetworkSession, ChunkSupportsMaximumUint64WithoutOverflow) {
    auto chunk = Chunk(1);
    chunk.total_size = std::numeric_limits<std::uint64_t>::max();
    chunk.offset = chunk.total_size - 1;
    const auto decoded = network::DecodeChunkMessage(network::EncodeChunkMessage({Session(), chunk}));
    EXPECT_EQ(decoded.chunk.total_size, chunk.total_size);
    EXPECT_EQ(decoded.chunk.offset, chunk.offset);
}

TEST(NetworkSession, PublishedExactWireFormatAndSize) {
    const auto data = network::EncodeChunkPublished({Session(), Chunk().transfer_id, 0x0102030405060708});
    EXPECT_EQ(data, QByteArray::fromHex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0102030405060708"));
    const auto decoded = network::DecodeChunkPublished(data);
    EXPECT_EQ(decoded.session_id, Session());
    EXPECT_EQ(decoded.transfer_id, Chunk().transfer_id);
    EXPECT_EQ(decoded.offset, 0x0102030405060708);
    RejectPrefixesAndSuffix(data, network::DecodeChunkPublished);
}

TEST(NetworkSession, DeliveryExactWireFormat) {
    const auto data = network::EncodeChunkDelivery({Session(), 0x0102030405060708, Chunk()});
    EXPECT_EQ(data, QByteArray::fromHex(
        "000102030405060708090a0b0c0d0e0f0102030405060708"
        "101112131415161718191a1b1c1d1e1f00000000000000030000000000000000000102"));
    const auto decoded = network::DecodeChunkDelivery(data);
    EXPECT_EQ(decoded.session_id, Session());
    EXPECT_EQ(decoded.delivery_id, 0x0102030405060708);
    EXPECT_EQ(decoded.chunk.data, Chunk().data);
    EXPECT_EQ(decoded.chunk.transfer_id, Chunk().transfer_id);
}

TEST(NetworkSession, DeliveryBoundsAndInvalidId) {
    const auto data = network::EncodeChunkDelivery({Session(), 1, Chunk(0)});
    RejectPrefixesAndSuffix(data, network::DecodeChunkDelivery);
    EXPECT_THROW((void)network::EncodeChunkDelivery({Session(), 0, Chunk()}), std::invalid_argument);
    auto invalid = data;
    invalid[23] = 0;
    EXPECT_THROW((void)network::DecodeChunkDelivery(invalid), std::invalid_argument);
    const auto maximum = network::EncodeChunkDelivery(
        {Session(), std::numeric_limits<std::uint64_t>::max(), Chunk(protocol::kMaxChunkDataSize)});
    EXPECT_EQ(network::DecodeChunkDelivery(maximum).delivery_id, std::numeric_limits<std::uint64_t>::max());
    EXPECT_THROW((void)network::DecodeChunkDelivery(maximum + QByteArray(1, 'x')), std::invalid_argument);
}

TEST(NetworkSession, AckExactWireFormatAndSize) {
    const auto data = network::EncodeChunkAck({Session(), 0x0102030405060708});
    EXPECT_EQ(data, QByteArray::fromHex("000102030405060708090a0b0c0d0e0f0102030405060708"));
    EXPECT_EQ(network::DecodeChunkAck(data).session_id, Session());
    EXPECT_EQ(network::DecodeChunkAck(data).delivery_id, 0x0102030405060708);
    RejectPrefixesAndSuffix(data, network::DecodeChunkAck);
    EXPECT_THROW((void)network::EncodeChunkAck({Session(), 0}), std::invalid_argument);
    EXPECT_THROW((void)network::DecodeChunkAck(Array(Session()) + QByteArray(8, '\0')), std::invalid_argument);
}

TEST(NetworkSession, KeyExchangePreservesProtocolBytes) {
    protocol::KeyExchangeMsg exchange{};
    exchange.type = protocol::KeyExchangeType::Request;
    exchange.session_params = {crypto::Algorithm::RC6, 16, crypto::modes::CipherMode::ECB,
                               crypto::padding::PaddingMode::PKCS7};
    exchange.public_key = 2;
    const auto data = Array(protocol::EncodeKeyExchange(exchange));
    const auto encoded = network::EncodeSessionMessage(network::MessageType::KeyExchange, {Session(), data});
    EXPECT_EQ(encoded, Array(Session()) + data);
    const auto decoded = network::DecodeSessionMessage(network::MessageType::KeyExchange, encoded);
    EXPECT_EQ(decoded.session_id, Session());
    EXPECT_EQ(decoded.data, data);
    RejectPrefixesAndSuffix(encoded, [](QByteArrayView bytes) {
        return network::DecodeSessionMessage(network::MessageType::KeyExchange, bytes);
    });
}

TEST(NetworkSession, ConfirmationPreservesMacAndChecksSession) {
    const std::array<std::byte, 32> key{};
    const auto data = Array(protocol::CreateKeyConfirmation(Session(), protocol::Role::Initiator, key));
    auto encoded = network::EncodeSessionMessage(network::MessageType::KeyConfirmation, {Session(), data});
    const auto decoded = network::DecodeSessionMessage(network::MessageType::KeyConfirmation, encoded);
    EXPECT_EQ(decoded.data, data);
    EXPECT_NO_THROW(protocol::VerifyKeyConfirmation(
        std::as_bytes(std::span(decoded.data.constData(), static_cast<std::size_t>(decoded.data.size()))),
        Session(), protocol::Role::Initiator, key));
    RejectPrefixesAndSuffix(encoded, [](QByteArrayView bytes) {
        return network::DecodeSessionMessage(network::MessageType::KeyConfirmation, bytes);
    });
    encoded[0] = static_cast<char>(255);
    EXPECT_THROW((void)network::DecodeSessionMessage(network::MessageType::KeyConfirmation, encoded), std::invalid_argument);
}

TEST(NetworkSession, AllControlPayloadsPreserveProtocolBytes) {
    const std::array<std::byte, 32> key{};
    protocol::SecureMessage offer{};
    offer.header.session_id = Session();
    offer.header.transfer_id = Chunk().transfer_id;
    offer.header.ciphertext_size = 16;
    for (const auto iv_size : {0u, 16u}) {
        offer.header.iv.resize(iv_size);
        for (const protocol::ControlPayload payload : {
                 protocol::ControlPayload{protocol::TransferOffer{offer}},
                 protocol::ControlPayload{protocol::TransferCancel{Chunk().transfer_id}},
                 protocol::ControlPayload{protocol::ResendRequest{2, 4}}}) {
            const auto bytes = Array(protocol::EncodeControlMessage({Session(), 7, payload}, key));
            auto encoded = network::EncodeSessionMessage(network::MessageType::Control, {Session(), bytes});
            EXPECT_EQ(network::DecodeSessionMessage(network::MessageType::Control, encoded).data, bytes);
            RejectPrefixesAndSuffix(encoded, [](QByteArrayView data) {
                return network::DecodeSessionMessage(network::MessageType::Control, data);
            });
            encoded[0] = static_cast<char>(255);
            EXPECT_THROW((void)network::DecodeSessionMessage(network::MessageType::Control, encoded), std::invalid_argument);
        }
    }
}

TEST(NetworkSession, RejectsInvalidSessionTypesAndRoles) {
    for (const auto type : {network::MessageType::Hello, network::MessageType::HelloReply,
                           network::MessageType::PublishChunk, network::MessageType::ChunkPublished,
                           network::MessageType::DeliverChunk, network::MessageType::AckChunk,
                           static_cast<network::MessageType>(255)}) {
        EXPECT_THROW((void)network::EncodeSessionMessage(type, {Session(), {}}), std::invalid_argument);
        EXPECT_THROW((void)network::DecodeSessionMessage(type, Array(Session())), std::invalid_argument);
    }

    for (const auto type : {network::MessageType::KeyExchange, network::MessageType::KeyConfirmation}) {
        QByteArray data(type == network::MessageType::KeyExchange ? 293 : 49, '\0');
        data[0] = 2;
        EXPECT_THROW((void)network::EncodeSessionMessage(type, {Session(), data}), std::invalid_argument);
        EXPECT_THROW((void)network::DecodeSessionMessage(type, Array(Session()) + data), std::invalid_argument);
    }
}

TEST(NetworkSession, NewTypesSurviveEveryFrameSplit) {
    const auto id = Session();
    const auto chunk = Chunk();
    const std::array<std::byte, 32> key{};
    const std::vector<network::Message> messages{
        {network::MessageType::KeyExchange, network::EncodeSessionMessage(
            network::MessageType::KeyExchange, {id, QByteArray(293, '\0')})},
        {network::MessageType::KeyConfirmation, network::EncodeSessionMessage(
            network::MessageType::KeyConfirmation, {id, Array(protocol::CreateKeyConfirmation(id, protocol::Role::Initiator, key))})},
        {network::MessageType::Control, network::EncodeSessionMessage(network::MessageType::Control,
            {id, Array(protocol::EncodeControlMessage({id, 0, protocol::TransferCancel{chunk.transfer_id}}, key))})},
        {network::MessageType::PublishChunk, network::EncodeChunkMessage({id, chunk})},
        {network::MessageType::ChunkPublished, network::EncodeChunkPublished({id, chunk.transfer_id, chunk.offset})},
        {network::MessageType::DeliverChunk, network::EncodeChunkDelivery({id, 1, chunk})},
        {network::MessageType::AckChunk, network::EncodeChunkAck({id, 1})},
    };

    for (const auto& message : messages) {
        const auto frame = network::EncodeFrame(message.type, message.payload);
        for (qsizetype split = 0; split <= frame.size(); ++split) {
            network::FrameDecoder decoder;
            auto decoded = decoder.Feed(QByteArrayView(frame).first(split));
            decoded.append(decoder.Feed(QByteArrayView(frame).sliced(split)));
            ASSERT_EQ(decoded.size(), 1);
            EXPECT_EQ(decoded[0].type, message.type);
            EXPECT_EQ(decoded[0].payload, message.payload);
        }
    }
}

TEST(NetworkSession, RejectsInvalidControlTypeAndNestedOfferSession) {
    const std::array<std::byte, 32> key{};
    protocol::SecureMessage offer{};
    offer.header.session_id = Session();
    const auto payload = Array(protocol::EncodeControlMessage({Session(), 0, protocol::TransferOffer{offer}}, key));
    auto encoded = network::EncodeSessionMessage(network::MessageType::Control, {Session(), payload});
    encoded[16 + 1 + 16 + 8] = static_cast<char>(255);
    EXPECT_THROW((void)network::DecodeSessionMessage(network::MessageType::Control, encoded), std::invalid_argument);

    encoded = network::EncodeSessionMessage(network::MessageType::Control, {Session(), payload});
    for (unsigned type = 1; type <= 255; ++type) {
        encoded[16] = static_cast<char>(type);
        EXPECT_THROW((void)network::DecodeSessionMessage(network::MessageType::Control, encoded), std::invalid_argument);
    }
}

TEST(NetworkSession, EveryUnknownFrameTypeIsRejected) {
    for (unsigned type = static_cast<unsigned>(network::MessageType::SessionClosed) + 1; type <= 255; ++type) {
        EXPECT_THROW((void)network::EncodeFrame(static_cast<network::MessageType>(type), {}), std::invalid_argument);
        auto bytes = QByteArray::fromHex("0000000100");
        bytes[4] = static_cast<char>(type);
        network::FrameDecoder decoder;
        EXPECT_THROW((void)decoder.Feed(bytes), std::invalid_argument);
        EXPECT_EQ(decoder.Feed(network::EncodeFrame(network::MessageType::Hello, {})).size(), 1);
    }
}

TEST(NetworkSession, SessionClosedHasExactSizeAndWireFormat) {
    const auto bytes = network::EncodeSessionClosed(Session());
    EXPECT_EQ(bytes, QByteArray::fromHex("000102030405060708090a0b0c0d0e0f"));
    EXPECT_EQ(network::DecodeSessionClosed(bytes), Session());
    RejectPrefixesAndSuffix(bytes, network::DecodeSessionClosed);
    network::FrameDecoder decoder;
    const auto decoded = decoder.Feed(network::EncodeFrame(network::MessageType::SessionClosed, bytes));
    ASSERT_EQ(decoded.size(), 1);
    EXPECT_EQ(decoded[0].type, network::MessageType::SessionClosed);
    EXPECT_EQ(decoded[0].payload, bytes);
}
