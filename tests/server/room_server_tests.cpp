#include <gtest/gtest.h>
#include <sstream>
#include "client/room_client.hpp"
#include "server/room_server.hpp"

namespace {
    template<class T>
    std::future<T> Ready(T value) {
        std::promise<T> promise;
        promise.set_value(std::move(value));

        return promise.get_future();
    }

    std::future<void> Ready() {
        std::promise<void> promise;
        promise.set_value();

        return promise.get_future();
    }

    class Broker final : public server::FragmentBroker {
    public:
        unsigned declared{};
        unsigned deleted{};
        std::future<void> DeclareQueue(std::string) override { ++declared; return Ready(); }
        std::future<void> DeleteQueue(std::string) override { ++deleted; return Ready(); }
        std::future<void> Publish(std::string, protocol::TransferChunk) override { return Ready(); }
        std::future<std::optional<server::BrokerDelivery>> Get(std::string) override { return Ready(std::optional<server::BrokerDelivery>{}); }
        std::future<void> Ack(std::uint64_t) override { return Ready(); }
        std::future<void> Requeue(std::uint64_t) override { return Ready(); }
    };

    class TestContacts final : public server::ContactStore {
    public:
        bool accepted = true;
        bool hold{};
        bool fail{};
        unsigned calls{};
        std::promise<bool> pending;
        std::pair<server::UserID, server::UserID> checked;
        std::future<network::ContactReply> Contacts(server::UserID, network::ContactRequest) override { throw std::logic_error("unexpected list"); }
        std::future<bool> IsContact(server::UserID user, server::UserID peer) override {
            ++calls;
            checked = {user, peer};
            if (fail) {
                throw std::runtime_error("database disconnected");
            }
            if (hold) {

                return pending.get_future();
            }

            return Ready(accepted);
        }
    };

    protocol::SessionParams Params() {
        return {crypto::Algorithm::RC6, 16, crypto::modes::CipherMode::CBC, crypto::padding::PaddingMode::PKCS7};
    }

    class RoomServerTest : public testing::Test {
    protected:
        Broker broker;
        TestContacts contacts;
        server::SessionServer sessions{broker};
        server::RoomServer rooms{sessions, contacts};
        server::ClientID alice = sessions.AddClient();
        server::ClientID bob = sessions.AddClient();
        server::ClientID eve = sessions.AddClient();

        void SetUp() override {
            for (const auto client : {alice, bob, eve}) {
                sessions.Handle(client, {network::MessageType::Hello, {}});
            }
            (void)sessions.TakeEvents();
            rooms.Bind(alice, {10, "alice"});
            rooms.Bind(bob, {20, "bob"});
            rooms.Bind(eve, {30, "eve"});
        }

        std::vector<server::ServerEvent> Create(protocol::SessionParams params = Params()) {
            rooms.Handle(alice, {network::RoomAction::Create, {}, 20, params});
            rooms.Tick();

            return rooms.TakeEvents();
        }

        void Pump() {
            for (int i = 0; i < 12; ++i) {
                sessions.Tick();
                rooms.Tick();
            }
        }

        network::RoomEvent Event(const server::ServerEvent& event) {
            EXPECT_EQ(event.message.type, network::MessageType::RoomEvent);

            return network::DecodeRoomEvent(event.message.payload);
        }
    };
}

TEST_F(RoomServerTest, CreatesInvitationOnlyForAcceptedOnlineContact) {
    contacts.accepted = false;
    auto events = Create();
    ASSERT_EQ(events.size(), 1);
    EXPECT_EQ(Event(events[0]).status, network::RoomStatus::NotContact);
    EXPECT_EQ(contacts.checked, (std::pair<server::UserID, server::UserID>{10, 20}));
    EXPECT_EQ(broker.declared, 0);
    contacts.accepted = true;
    events = Create();
    ASSERT_EQ(events.size(), 2);
    const auto waiting = Event(events[0]);
    const auto invitation = Event(events[1]);
    EXPECT_EQ(events[0].client, alice);
    EXPECT_EQ(events[1].client, bob);
    EXPECT_EQ(waiting.state, network::RoomState::Waiting);
    EXPECT_EQ(invitation.state, network::RoomState::Invited);
    EXPECT_EQ(waiting.id, invitation.id);
    EXPECT_EQ(waiting.peer, 20);
    EXPECT_EQ(invitation.peer, 10);
    EXPECT_EQ(waiting.role, protocol::Role::Initiator);
    EXPECT_EQ(invitation.role, protocol::Role::Responder);
    EXPECT_EQ(broker.declared, 0);
}

TEST_F(RoomServerTest, RejectsUnauthenticatedOfflineAndAmbiguousConnections) {
    EXPECT_THROW(rooms.Handle(100, {network::RoomAction::Create, {}, 20, Params()}), std::logic_error);
    rooms.Handle(alice, {network::RoomAction::Create, {}, 50, Params()});
    auto events = rooms.TakeEvents();
    ASSERT_EQ(events.size(), 1);
    EXPECT_EQ(Event(events[0]).status, network::RoomStatus::Offline);
    rooms.Bind(99, {20, "bob"});
    events = Create();
    ASSERT_EQ(events.size(), 1);
    EXPECT_EQ(Event(events[0]).status, network::RoomStatus::Busy);
    EXPECT_THROW(rooms.Bind(alice, {30, "eve"}), std::logic_error);
}

TEST_F(RoomServerTest, OnlyRecipientCanJoinAndStrangersCannotClose) {
    const auto initial = Create();
    const auto id = Event(initial[0]).id;
    rooms.Handle(eve, {network::RoomAction::Close, id});
    rooms.Handle(alice, {network::RoomAction::Join, id});
    auto errors = rooms.TakeEvents();
    ASSERT_EQ(errors.size(), 2);
    EXPECT_EQ(Event(errors[0]).status, network::RoomStatus::NotFound);
    EXPECT_EQ(Event(errors[1]).status, network::RoomStatus::Busy);
    rooms.Handle(bob, {network::RoomAction::Join, id});
    rooms.Handle(bob, {network::RoomAction::Join, id});
    errors = rooms.TakeEvents();
    ASSERT_EQ(errors.size(), 1);
    EXPECT_EQ(Event(errors[0]).status, network::RoomStatus::Busy);
    EXPECT_FALSE(sessions.IsReady(id));
    Pump();
    const auto ready = rooms.TakeEvents();
    ASSERT_EQ(ready.size(), 2);
    EXPECT_EQ(ready[0].client, bob);
    EXPECT_EQ(Event(ready[0]).state, network::RoomState::Ready);
    EXPECT_EQ(Event(ready[1]).state, network::RoomState::Ready);
    EXPECT_EQ(broker.declared, 2);
    EXPECT_TRUE(sessions.IsReady(id));
}

TEST_F(RoomServerTest, RechecksContactBeforeJoining) {
    const auto initial = Create();
    const auto id = Event(initial[0]).id;
    contacts.accepted = false;
    rooms.Handle(bob, {network::RoomAction::Join, id});
    Pump();
    const auto events = rooms.TakeEvents();
    ASSERT_EQ(events.size(), 3);
    EXPECT_EQ(Event(events[0]).state, network::RoomState::Closed);
    EXPECT_EQ(Event(events[1]).state, network::RoomState::Closed);
    EXPECT_EQ(Event(events[2]).status, network::RoomStatus::NotContact);
    EXPECT_EQ(broker.declared, 0);
}

TEST_F(RoomServerTest, CloseAndDisconnectReleaseRoomAndQueues) {
    const auto initial = Create();
    const auto id = Event(initial[0]).id;
    rooms.Handle(bob, {network::RoomAction::Join, id});
    Pump();
    (void)rooms.TakeEvents();
    rooms.RemoveClient(bob);
    sessions.RemoveClient(bob);
    Pump();
    EXPECT_FALSE(sessions.IsReady(id));
    EXPECT_EQ(broker.deleted, 2);
    const auto events = rooms.TakeEvents();
    ASSERT_EQ(events.size(), 1);
    EXPECT_EQ(events[0].client, alice);
    EXPECT_EQ(Event(events[0]).state, network::RoomState::Closed);
}

TEST_F(RoomServerTest, InviteCanBeDeclinedAndBothParticipantsBecomeAvailable) {
    const auto initial = Create();
    const auto id = Event(initial[0]).id;
    rooms.Handle(bob, {network::RoomAction::Close, id});
    const auto closed = rooms.TakeEvents();
    ASSERT_EQ(closed.size(), 2);
    EXPECT_EQ(Event(closed[0]).state, network::RoomState::Closed);
    EXPECT_EQ(Create().size(), 2);
    EXPECT_EQ(broker.declared, 0);
}

TEST_F(RoomServerTest, PendingCheckReservesParticipantsAndIgnoresDisconnectedResult) {
    contacts.hold = true;
    EXPECT_TRUE(Create().empty());
    rooms.Handle(bob, {network::RoomAction::Create, {}, 10, Params()});
    const auto busy = rooms.TakeEvents();
    ASSERT_EQ(busy.size(), 1);
    EXPECT_EQ(Event(busy[0]).status, network::RoomStatus::Busy);
    rooms.RemoveClient(bob);
    contacts.pending.set_value(true);
    Pump();
    const auto events = rooms.TakeEvents();
    ASSERT_EQ(events.size(), 1);
    EXPECT_EQ(Event(events[0]).status, network::RoomStatus::Offline);
    EXPECT_EQ(broker.declared, 0);
}

TEST_F(RoomServerTest, DatabaseFailureAndTimeoutDoNotLeaveReservedRoom) {
    contacts.fail = true;
    auto events = Create();
    ASSERT_EQ(events.size(), 1);
    EXPECT_EQ(Event(events[0]).status, network::RoomStatus::ServerError);
    contacts.fail = false;
    contacts.hold = true;
    EXPECT_TRUE(Create().empty());
    rooms.Tick(std::chrono::steady_clock::now() + std::chrono::seconds(11));
    events = rooms.TakeEvents();
    ASSERT_EQ(events.size(), 1);
    EXPECT_EQ(Event(events[0]).status, network::RoomStatus::ServerError);
    contacts.pending.set_value(true);
    contacts.hold = false;
    EXPECT_EQ(Create().size(), 2);
    rooms.Tick(std::chrono::steady_clock::now() + std::chrono::seconds(61));
    events = rooms.TakeEvents();
    ASSERT_EQ(events.size(), 2);
    EXPECT_EQ(Event(events[0]).state, network::RoomState::Closed);
    EXPECT_EQ(Create().size(), 2);
}

TEST_F(RoomServerTest, FullExchangeUsesSameCipherKeyForEveryAlgorithmAndKeySize) {
    for (const auto algorithm : {crypto::Algorithm::RC6, crypto::Algorithm::Camellia}) {
        for (const auto key_size : {16u, 24u, 32u}) {
            auto params = Params();
            params.algorithm = algorithm;
            params.key_size = key_size;
            auto initial = Create(params);
            ASSERT_EQ(initial.size(), 2);
            client::RoomClient initiator;
            client::RoomClient responder;
            EXPECT_FALSE(initiator.Apply(Event(initial[0])));
            EXPECT_FALSE(responder.Apply(Event(initial[1])));
            const auto id = initiator.Current()->id;
            rooms.Handle(bob, {network::RoomAction::Join, id});
            Pump();
            const auto ready = rooms.TakeEvents();
            ASSERT_EQ(ready.size(), 2);
            EXPECT_FALSE(responder.Apply(Event(ready[0])));
            const auto request = initiator.Apply(Event(ready[1]));
            ASSERT_TRUE(request);
            sessions.Handle(alice, *request);
            auto messages = sessions.TakeEvents();
            ASSERT_EQ(messages.size(), 1);
            EXPECT_EQ(messages[0].client, bob);
            const auto response = responder.Exchange(network::DecodeSessionMessage(messages[0].message.type, messages[0].message.payload));
            ASSERT_TRUE(response);
            sessions.Handle(bob, *response);
            messages = sessions.TakeEvents();
            ASSERT_EQ(messages.size(), 1);
            EXPECT_EQ(messages[0].client, alice);
            EXPECT_FALSE(initiator.Exchange(network::DecodeSessionMessage(messages[0].message.type, messages[0].message.payload)));
            EXPECT_TRUE(initiator.IsReady());
            EXPECT_TRUE(responder.IsReady());
            std::istringstream input("secret chat payload");
            std::stringstream encrypted;
            const auto offer = initiator.Session().PrepareTransfer(input, encrypted);
            const auto controls = responder.Session().AcceptControl(offer);
            ASSERT_EQ(controls.size(), 1);
            const auto transfer = std::get<protocol::TransferOffer>(controls[0].payload).message.header.transfer_id;
            std::stringstream received;
            responder.Session().StartReceive(transfer, received);
            while (const auto chunk = initiator.Session().NextChunk(transfer)) {
                (void)responder.Session().AcceptChunk(*chunk);
            }
            std::ostringstream plaintext;
            responder.Session().DecryptTransfer(transfer, plaintext);
            responder.Session().FinishReceiving(transfer);
            EXPECT_EQ(plaintext.str(), "secret chat payload");
            rooms.Handle(alice, {network::RoomAction::Close, id});
            for (const auto& event : rooms.TakeEvents()) {
                (void)(event.client == alice ? initiator : responder).Apply(Event(event));
            }
            EXPECT_FALSE(initiator.IsReady());
            EXPECT_FALSE(responder.IsReady());
            EXPECT_THROW((void)initiator.Session(), std::logic_error);
            Pump();
            (void)sessions.TakeEvents();
        }
    }
}

TEST_F(RoomServerTest, CloseDuringQueueCreationNeverEmitsReady) {
    const auto initial = Create();
    const auto id = Event(initial[0]).id;
    rooms.Handle(bob, {network::RoomAction::Join, id});
    rooms.Tick();
    EXPECT_FALSE(sessions.IsReady(id));
    rooms.Handle(alice, {network::RoomAction::Close, id});
    Pump();
    const auto events = rooms.TakeEvents();
    ASSERT_EQ(events.size(), 2);
    for (const auto& event : events) {
        EXPECT_EQ(Event(event).state, network::RoomState::Closed);
    }
    EXPECT_FALSE(sessions.IsReady(id));
    EXPECT_EQ(Create().size(), 2);
}

TEST_F(RoomServerTest, FailedAsyncContactCheckDoesNotInvitePeer) {
    contacts.hold = true;
    EXPECT_TRUE(Create().empty());
    contacts.pending.set_exception(std::make_exception_ptr(std::runtime_error("database disconnected")));
    rooms.Tick();
    const auto events = rooms.TakeEvents();
    ASSERT_EQ(events.size(), 1);
    EXPECT_EQ(events[0].client, alice);
    EXPECT_EQ(Event(events[0]).status, network::RoomStatus::ServerError);
    EXPECT_EQ(broker.declared, 0);
}

TEST_F(RoomServerTest, SessionClosureAlsoReleasesRoomReservation) {
    const auto initial = Create();
    const auto id = Event(initial[0]).id;
    rooms.Handle(bob, {network::RoomAction::Join, id});
    Pump();
    (void)rooms.TakeEvents();
    sessions.CloseSession(id);
    rooms.Tick();
    const auto events = rooms.TakeEvents();
    ASSERT_EQ(events.size(), 2);
    EXPECT_EQ(Event(events[0]).state, network::RoomState::Closed);
    EXPECT_EQ(Event(events[1]).state, network::RoomState::Closed);
    EXPECT_EQ(Create().size(), 2);
}

TEST_F(RoomServerTest, MultipleChatsAreIndependentAndDuplicatePairsAreRejected) {
    const auto first = Create();
    const auto first_id = Event(first[0]).id;
    rooms.Handle(alice, {network::RoomAction::Create, {}, 30, Params()});
    Pump();
    const auto second = rooms.TakeEvents();
    ASSERT_EQ(second.size(), 2);
    const auto second_id = Event(second[0]).id;
    EXPECT_NE(first_id, second_id);
    rooms.Handle(bob, {network::RoomAction::Create, {}, 10, Params()});
    const auto duplicate = rooms.TakeEvents();
    ASSERT_EQ(duplicate.size(), 1);
    EXPECT_EQ(Event(duplicate[0]).status, network::RoomStatus::Busy);
    rooms.Handle(bob, {network::RoomAction::Join, first_id});
    rooms.Handle(eve, {network::RoomAction::Join, second_id});
    Pump();
    EXPECT_TRUE(sessions.IsReady(first_id));
    EXPECT_TRUE(sessions.IsReady(second_id));
    (void)rooms.TakeEvents();
    rooms.Handle(bob, {network::RoomAction::Close, first_id});
    Pump();
    EXPECT_FALSE(sessions.IsReady(first_id));
    EXPECT_TRUE(sessions.IsReady(second_id));
    const auto closed = rooms.TakeEvents();
    ASSERT_EQ(closed.size(), 2);
    for (const auto& event : closed) {
        EXPECT_EQ(Event(event).id, first_id);
    }
    rooms.RemoveClient(alice);
    Pump();
    EXPECT_FALSE(sessions.IsReady(second_id));
}

TEST_F(RoomServerTest, LimitsRoomsPerClientIncludingInvitations) {
    for (int i = 0; i < 8; ++i) {
        const auto client = sessions.AddClient();
        sessions.Handle(client, {network::MessageType::Hello, {}});
        rooms.Bind(client, {100 + i, "contact"});
        rooms.Handle(alice, {network::RoomAction::Create, {}, 100 + i, Params()});
        Pump();
        const auto invitation = rooms.TakeEvents();
        ASSERT_EQ(invitation.size(), 2);
        EXPECT_EQ(Event(invitation[0]).status, network::RoomStatus::Success);
    }
    rooms.Handle(alice, {network::RoomAction::Create, {}, 20, Params()});
    rooms.Handle(bob, {network::RoomAction::Create, {}, 10, Params()});
    const auto errors = rooms.TakeEvents();
    ASSERT_EQ(errors.size(), 2);
    for (const auto& event : errors) {
        EXPECT_EQ(Event(event).status, network::RoomStatus::Busy);
    }
    rooms.RemoveClient(alice);
    Pump();
    EXPECT_EQ(rooms.TakeEvents().size(), 8);
}

TEST_F(RoomServerTest, LeaveKeepsRoomAndRejoinCreatesFreshSession) {
    const auto initial = Create();
    const auto id = Event(initial[0]).id;
    rooms.Handle(bob, {network::RoomAction::Join, id});
    Pump();
    (void)rooms.TakeEvents();
    ASSERT_TRUE(sessions.IsReady(id));
    rooms.Handle(bob, {network::RoomAction::Leave, id});
    const auto detached = rooms.TakeEvents();
    ASSERT_EQ(detached.size(), 2);
    EXPECT_EQ(Event(detached[0]).state, network::RoomState::WaitingPeer);
    EXPECT_EQ(Event(detached[1]).state, network::RoomState::Disconnected);
    Pump();
    EXPECT_FALSE(sessions.IsReady(id));
    EXPECT_EQ(broker.deleted, 2);
    rooms.Tick(std::chrono::steady_clock::now() + std::chrono::hours(1));
    EXPECT_TRUE(rooms.TakeEvents().empty());
    rooms.Handle(bob, {network::RoomAction::Join, id});
    Pump();
    auto events = rooms.TakeEvents();
    protocol::SessionID next{};
    unsigned ready = 0;
    for (const auto& message : events) {
        const auto event = Event(message);
        EXPECT_EQ(event.id, id);
        if (event.state == network::RoomState::Ready) {
            next = event.session_id;
            ++ready;
        }
    }
    ASSERT_EQ(ready, 2);
    EXPECT_NE(next, id);
    EXPECT_TRUE(sessions.IsReady(next));
    EXPECT_FALSE(sessions.IsReady(id));
    EXPECT_EQ(contacts.calls, 3);
    rooms.Handle(alice, {network::RoomAction::Close, id});
    Pump();
    EXPECT_FALSE(sessions.IsReady(next));
    EXPECT_EQ(broker.deleted, 4);
}

TEST_F(RoomServerTest, LeaveBothRequiresBothParticipantsToRejoin) {
    const auto initial = Create();
    const auto id = Event(initial[0]).id;
    rooms.Handle(bob, {network::RoomAction::Join, id});
    Pump();
    (void)rooms.TakeEvents();
    rooms.Handle(alice, {network::RoomAction::LeaveBoth, id});
    auto events = rooms.TakeEvents();
    ASSERT_EQ(events.size(), 2);
    for (const auto& event : events) {
        EXPECT_EQ(Event(event).state, network::RoomState::Disconnected);
    }
    rooms.Handle(alice, {network::RoomAction::Join, id});
    Pump();
    events = rooms.TakeEvents();
    ASSERT_EQ(events.size(), 2);
    EXPECT_EQ(Event(events[0]).state, network::RoomState::WaitingPeer);
    EXPECT_EQ(Event(events[1]).state, network::RoomState::Disconnected);
    EXPECT_FALSE(sessions.IsReady(id));
    EXPECT_EQ(broker.declared, 2);
    rooms.Handle(bob, {network::RoomAction::Join, id});
    Pump();
    events = rooms.TakeEvents();
    EXPECT_EQ(std::count_if(events.begin(), events.end(), [&](const auto& event) {
        return Event(event).state == network::RoomState::Ready;
    }), 2);
    EXPECT_EQ(broker.declared, 4);
}

TEST_F(RoomServerTest, RejoinChecksContactsAgainAndStrangersCannotDisconnect) {
    const auto initial = Create();
    const auto id = Event(initial[0]).id;
    rooms.Handle(eve, {network::RoomAction::LeaveBoth, id});
    ASSERT_EQ(Event(rooms.TakeEvents().at(0)).status, network::RoomStatus::NotFound);
    rooms.Handle(bob, {network::RoomAction::Join, id});
    Pump();
    (void)rooms.TakeEvents();
    rooms.Handle(bob, {network::RoomAction::Leave, id});
    (void)rooms.TakeEvents();
    contacts.accepted = false;
    rooms.Handle(bob, {network::RoomAction::Join, id});
    Pump();
    const auto events = rooms.TakeEvents();
    EXPECT_EQ(std::count_if(events.begin(), events.end(), [&](const auto& event) {
        return Event(event).state == network::RoomState::Closed;
    }), 2);
    EXPECT_EQ(broker.declared, 2);
    EXPECT_FALSE(sessions.IsReady(id));
}

TEST_F(RoomServerTest, LeaveDuringQueueCreationSuppressesReady) {
    const auto initial = Create();
    const auto id = Event(initial[0]).id;
    rooms.Handle(bob, {network::RoomAction::Join, id});
    rooms.Tick();
    rooms.Handle(bob, {network::RoomAction::Leave, id});
    Pump();
    const auto events = rooms.TakeEvents();
    ASSERT_EQ(events.size(), 2);
    EXPECT_EQ(Event(events[0]).state, network::RoomState::WaitingPeer);
    EXPECT_EQ(Event(events[1]).state, network::RoomState::Disconnected);
    EXPECT_FALSE(sessions.IsReady(id));
}
