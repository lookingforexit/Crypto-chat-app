#include <gtest/gtest.h>
#include "client/room_client.hpp"

namespace {
    network::RoomEvent Invitation() {
        network::RoomEvent event{network::RoomState::Invited, network::RoomStatus::Success, {}, protocol::Role::Responder,
            42, "alice", {crypto::Algorithm::RC6, 16, crypto::modes::CipherMode::CBC, crypto::padding::PaddingMode::PKCS7}};
        event.id[0] = std::byte{1};
        event.session_id = event.id;

        return event;
    }
}

TEST(RoomClient, RejectsReadyWithoutInvitationAndExchangeBeforeReady) {
    client::RoomClient client;
    auto event = Invitation();
    event.state = network::RoomState::Ready;
    EXPECT_THROW((void)client.Apply(event), std::invalid_argument);
    EXPECT_THROW((void)client.Exchange({event.id, {}}), std::invalid_argument);
    EXPECT_THROW((void)client.Session(), std::logic_error);
    EXPECT_FALSE(client.Current());
    event.state = network::RoomState::Invited;
    EXPECT_FALSE(client.Apply(event));
    EXPECT_THROW((void)client.Exchange({event.id, {}}), std::invalid_argument);
    EXPECT_FALSE(client.IsReady());
}

TEST(RoomClient, RejectsChangedParametersIdentityAndRepeatedInvitation) {
    client::RoomClient client;
    const auto invitation = Invitation();
    EXPECT_FALSE(client.Apply(invitation));
    EXPECT_THROW((void)client.Apply(invitation), std::logic_error);
    for (unsigned field = 0; field < 7; ++field) {
        auto changed = invitation;
        changed.state = network::RoomState::Ready;
        switch (field) {
            case 0: changed.id[0] = std::byte{2}; break;
            case 1: changed.role = protocol::Role::Initiator; break;
            case 2: changed.peer = 43; break;
            case 3: changed.login = "mallory"; break;
            case 4: changed.params.algorithm = crypto::Algorithm::Camellia; break;
            case 5: changed.params.key_size = 32; break;
            case 6: changed.params.cipher_mode = crypto::modes::CipherMode::CTR; break;
        }
        EXPECT_THROW((void)client.Apply(changed), std::invalid_argument);
        EXPECT_EQ(client.Current()->state, network::RoomState::Invited);
    }
    auto ready = invitation;
    ready.state = network::RoomState::Ready;
    EXPECT_FALSE(client.Apply(ready));
    EXPECT_THROW((void)client.Apply(ready), std::invalid_argument);
    EXPECT_THROW((void)client.Exchange({{}, {}}), std::invalid_argument);
    EXPECT_THROW((void)client.Exchange({ready.id, QByteArray(3, 'x')}), std::invalid_argument);
    EXPECT_FALSE(client.IsReady());
}

TEST(RoomClient, CloseOnlyAffectsMatchingRoomAndResetAllowsAnotherInvitation) {
    client::RoomClient client;
    const auto invitation = Invitation();
    (void)client.Apply(invitation);
    client.Close({});
    ASSERT_TRUE(client.Current());
    auto closed = invitation;
    closed.state = network::RoomState::Closed;
    (void)client.Apply(closed);
    EXPECT_FALSE(client.Current());
    EXPECT_FALSE(client.IsReady());
    EXPECT_NO_THROW((void)client.Apply(invitation));
    client.Reset();
    EXPECT_FALSE(client.Current());
    EXPECT_THROW((void)client.Session(), std::logic_error);
}

TEST(RoomClient, ErrorEventsDoNotReplaceExistingInvitation) {
    client::RoomClient client;
    (void)client.Apply(Invitation());
    EXPECT_FALSE(client.Apply({network::RoomState::Waiting, network::RoomStatus::Busy}));
    ASSERT_TRUE(client.Current());
    EXPECT_EQ(client.Current()->state, network::RoomState::Invited);
    auto incorrect_role = Invitation();
    incorrect_role.role = protocol::Role::Initiator;
    client.Reset();
    EXPECT_THROW((void)client.Apply(incorrect_role), std::logic_error);
}

TEST(RoomClient, RejoinUsesFreshExchangeAndRejectsOldSessionMessages) {
    auto event = Invitation();
    client::RoomClient client;
    (void)client.Apply(event);
    event.state = network::RoomState::Ready;
    (void)client.Apply(event);
    client::SecureChatSession sender(protocol::Role::Initiator, event.params, event.session_id);
    auto request = sender.CreateRequest();
    const network::SessionMessage old_request{event.session_id, QByteArray(reinterpret_cast<const char*>(request.data()), request.size())};
    ASSERT_TRUE(client.Exchange(old_request));
    ASSERT_TRUE(client.IsReady());
    event.state = network::RoomState::Disconnected;
    (void)client.Apply(event);
    EXPECT_FALSE(client.IsReady());
    EXPECT_THROW((void)client.Session(), std::logic_error);
    EXPECT_THROW((void)client.Exchange(old_request), std::invalid_argument);
    event.state = network::RoomState::Ready;
    EXPECT_THROW((void)client.Apply(event), std::invalid_argument);
    event.session_id[0] = std::byte{2};
    (void)client.Apply(event);
    EXPECT_THROW((void)client.Exchange(old_request), std::invalid_argument);
    client::SecureChatSession new_sender(protocol::Role::Initiator, event.params, event.session_id);
    request = new_sender.CreateRequest();
    const auto response = client.Exchange({event.session_id, QByteArray(reinterpret_cast<const char*>(request.data()), request.size())});
    ASSERT_TRUE(response);
    const auto decoded = network::DecodeSessionMessage(response->type, response->payload);
    EXPECT_EQ(decoded.session_id, event.session_id);
    EXPECT_NE(client.Current()->id, decoded.session_id);
    new_sender.AcceptResponse(std::as_bytes(std::span(decoded.data.constData(), static_cast<std::size_t>(decoded.data.size()))));
    EXPECT_TRUE(client.IsReady());
}
