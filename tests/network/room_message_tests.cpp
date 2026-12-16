#include <gtest/gtest.h>
#include "network/frame.hpp"
#include "network/room_message.hpp"

namespace {
    protocol::SessionParams Params() {
        return {crypto::Algorithm::RC6, 16, crypto::modes::CipherMode::CBC, crypto::padding::PaddingMode::PKCS7};
    }
}

TEST(NetworkRooms, RequestsHaveExactFormatAndRejectEveryTruncation) {
    network::RoomRequest create{network::RoomAction::Create, {}, 42, Params()};
    EXPECT_EQ(network::EncodeRoomRequest(create), QByteArray::fromHex("00000000000000002a00100102"));
    for (const auto request : {create, network::RoomRequest{network::RoomAction::Join}, network::RoomRequest{network::RoomAction::Close}, network::RoomRequest{network::RoomAction::Leave}, network::RoomRequest{network::RoomAction::LeaveBoth}}) {
        const auto data = network::EncodeRoomRequest(request);
        EXPECT_EQ(network::EncodeRoomRequest(network::DecodeRoomRequest(data)), data);
        for (qsizetype size = 0; size < data.size(); ++size) {
            EXPECT_THROW((void)network::DecodeRoomRequest(QByteArrayView(data).first(size)), std::invalid_argument);
        }
        EXPECT_THROW((void)network::DecodeRoomRequest(data + 'x'), std::invalid_argument);
    }
}

TEST(NetworkRooms, ValidatesPeerAndAllCipherParameters) {
    network::RoomRequest request{network::RoomAction::Create, {}, 42, Params()};
    for (const auto peer : {-1, 0}) {
        request.peer = peer;
        EXPECT_THROW((void)network::EncodeRoomRequest(request), std::invalid_argument);
    }
    request.peer = 42;
    for (const auto offset : {0, 9, 10, 11, 12}) {
        auto data = network::EncodeRoomRequest(request);
        data[offset] = static_cast<char>(255);
        EXPECT_THROW((void)network::DecodeRoomRequest(data), std::invalid_argument);
    }
    request.id[0] = std::byte{1};
    EXPECT_THROW((void)network::EncodeRoomRequest(request), std::invalid_argument);
    EXPECT_THROW((void)network::EncodeRoomRequest({network::RoomAction::Join, {}, 42}), std::invalid_argument);
}

TEST(NetworkRooms, EventsRoundTripStatesRolesAndParameters) {
    for (const auto algorithm : {crypto::Algorithm::RC6, crypto::Algorithm::Camellia}) {
        for (const auto size : {16u, 24u, 32u}) {
            for (unsigned state = 0; state < 6; ++state) {
                for (const auto role : {protocol::Role::Initiator, protocol::Role::Responder}) {
                    auto params = Params();
                    params.algorithm = algorithm;
                    params.key_size = size;
                    network::RoomEvent event{static_cast<network::RoomState>(state), network::RoomStatus::Success, {}, role, 42, "alice", params};
                    event.id[0] = std::byte{7};
                    const auto bytes = network::EncodeRoomEvent(event);
                    EXPECT_EQ(network::EncodeRoomEvent(network::DecodeRoomEvent(bytes)), bytes);
                    for (qsizetype split = 0; split < bytes.size(); ++split) {
                        EXPECT_THROW((void)network::DecodeRoomEvent(QByteArrayView(bytes).first(split)), std::invalid_argument);
                    }
                    EXPECT_THROW((void)network::DecodeRoomEvent(bytes + 'x'), std::invalid_argument);
                }
            }
        }
    }
}

TEST(NetworkRooms, ErrorRepliesContainNoParticipantData) {
    for (unsigned status = 1; status <= 5; ++status) {
        network::RoomEvent event{network::RoomState::Waiting, static_cast<network::RoomStatus>(status)};
        const auto data = network::EncodeRoomEvent(event);
        EXPECT_EQ(data.size(), 18);
        EXPECT_EQ(network::EncodeRoomEvent(network::DecodeRoomEvent(data)), data);
        event.peer = 42;
        EXPECT_THROW((void)network::EncodeRoomEvent(event), std::invalid_argument);
    }
    for (unsigned status = 6; status < 256; ++status) {
        EXPECT_THROW((void)network::DecodeRoomEvent(QByteArray(1, '\0') + static_cast<char>(status)), std::invalid_argument);
    }
}

TEST(NetworkRooms, InvalidEventFieldsAndFrameSplits) {
    const auto data = network::EncodeRoomEvent({network::RoomState::Ready, network::RoomStatus::Success, {}, protocol::Role::Initiator, 42, "alice", Params()});
    for (const auto offset : {0, 18, 27, 33, 34, 35, 36}) {
        auto invalid = data;
        invalid[offset] = static_cast<char>(255);
        EXPECT_THROW((void)network::DecodeRoomEvent(invalid), std::invalid_argument);
    }
    const auto frame = network::EncodeFrame(network::MessageType::RoomEvent, data);
    for (qsizetype split = 0; split <= frame.size(); ++split) {
        network::FrameDecoder decoder;
        auto messages = decoder.Feed(QByteArrayView(frame).first(split));
        messages.append(decoder.Feed(QByteArrayView(frame).sliced(split)));
        ASSERT_EQ(messages.size(), 1);
        EXPECT_EQ(messages[0].payload, data);
    }
}

TEST(NetworkRooms, ScopedErrorsPreserveRoomAndRejectTruncations) {
    for (unsigned status = 1; status <= 5; ++status) {
        network::RoomEvent event{network::RoomState::Waiting, static_cast<network::RoomStatus>(status)};
        event.id[0] = std::byte{42};
        const auto data = network::EncodeRoomEvent(event);
        const auto restored = network::DecodeRoomEvent(data);
        EXPECT_EQ(restored.id, event.id);
        EXPECT_EQ(restored.status, event.status);
        for (qsizetype size = 0; size < data.size(); ++size) {
            EXPECT_THROW((void)network::DecodeRoomEvent(QByteArrayView(data).first(size)), std::invalid_argument);
        }
        EXPECT_THROW((void)network::DecodeRoomEvent(data + 'x'), std::invalid_argument);
    }
}
