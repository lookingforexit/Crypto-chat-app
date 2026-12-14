#include <gtest/gtest.h>
#include <map>
#include "client/auth_client.hpp"
#include "server/client_session.hpp"
#include "server/password.hpp"

namespace {
    class UnusedBroker final : public server::FragmentBroker {
    public:
        std::future<void> DeclareQueue(std::string) override { throw std::logic_error("unexpected broker operation"); }
        std::future<void> DeleteQueue(std::string) override { throw std::logic_error("unexpected broker operation"); }
        std::future<void> Publish(std::string, protocol::TransferChunk) override { throw std::logic_error("unexpected broker operation"); }
        std::future<std::optional<server::BrokerDelivery>> Get(std::string) override { throw std::logic_error("unexpected broker operation"); }
        std::future<void> Ack(std::uint64_t) override { throw std::logic_error("unexpected broker operation"); }
        std::future<void> Requeue(std::uint64_t) override { throw std::logic_error("unexpected broker operation"); }
    };

    class Users final : public server::UserStore, public server::ContactStore {
    public:
        std::future<bool> IsContact(server::UserID, server::UserID) override { throw std::logic_error("unexpected contact check"); }
        std::int64_t contact_user{};
        network::ContactRequest contact_request;
        std::promise<network::ContactReply> contact_result;
        std::future<network::ContactReply> Contacts(server::UserID user, network::ContactRequest request) override {
            contact_user = user;
            contact_request = std::move(request);

            return contact_result.get_future();
        }

        std::map<std::string, server::PasswordHash> records;
        std::optional<std::promise<std::optional<server::User>>> pending;
        bool unavailable{};
        bool hold{};
        unsigned calls{};

        std::future<std::optional<server::User>> Register(std::string login, std::string password) override {
            ++calls;
            if (unavailable) {
                throw std::runtime_error("database unavailable");
            }
            login = server::NormalizeLogin(login);
            const auto hash = server::HashPassword(password);
            const bool added = records.emplace(login, hash).second;
            std::promise<std::optional<server::User>> result;
            result.set_value(added ? std::optional(server::User{42, login}) : std::nullopt);

            return result.get_future();
        }

        std::future<std::optional<server::User>> Authenticate(std::string login, std::string password) override {
            ++calls;
            if (unavailable) {
                throw std::runtime_error("database unavailable");
            }
            login = server::NormalizeLogin(login);
            server::ValidatePassword(password);
            if (hold) {
                pending.emplace();

                return pending->get_future();
            }
            const auto found = records.find(login);
            std::promise<std::optional<server::User>> result;
            result.set_value(found != records.end() && server::VerifyPassword(password, found->second)
                ? std::optional(server::User{42, login}) : std::nullopt);

            return result.get_future();
        }
    };

    class ClientSessionTest : public testing::Test {
    protected:
        UnusedBroker broker;
        Users users;
        server::SessionServer sessions{broker};
        server::ClientID id = sessions.AddClient();
        server::ClientSession server{sessions, users, users, id};
        client::AuthClient client;

        void Hello() {
            EXPECT_FALSE(server.Handle(client.Start()));
            const auto events = sessions.TakeEvents();
            ASSERT_EQ(events.size(), 1);
            EXPECT_EQ(events[0].client, id);
            EXPECT_FALSE(client.Receive(events[0].message));
        }

        network::AuthReply Exchange(network::MessageType type, std::string password = "password123") {
            auto reply = server.Handle(client.Request(type, {"ALICE", std::move(password)}));
            if (!reply) {
                reply = server.Poll();
            }
            if (!reply) {
                throw std::logic_error("missing auth reply");
            }

            return *client.Receive(*reply);
        }
    };
}

TEST_F(ClientSessionTest, RegisterDuplicateWrongPasswordAndLogin) {
    Hello();
    EXPECT_EQ(Exchange(network::MessageType::RegisterRequest).status, network::AuthStatus::Success);
    EXPECT_FALSE(server.CurrentUser());
    EXPECT_FALSE(client.CurrentUser());
    EXPECT_EQ(Exchange(network::MessageType::RegisterRequest).status, network::AuthStatus::LoginTaken);
    EXPECT_EQ(Exchange(network::MessageType::LoginRequest, "wrongpassword").status, network::AuthStatus::InvalidCredentials);
    EXPECT_FALSE(server.CurrentUser());
    EXPECT_EQ(Exchange(network::MessageType::LoginRequest).status, network::AuthStatus::Success);
    ASSERT_TRUE(server.CurrentUser());
    ASSERT_TRUE(client.CurrentUser());
    EXPECT_EQ(server.CurrentUser()->id, client.CurrentUser()->user_id);
    EXPECT_EQ(server.CurrentUser()->login, "alice");
    EXPECT_FALSE(server.Poll());
}

TEST_F(ClientSessionTest, RequiresHelloBeforeCredentials) {
    EXPECT_THROW((void)server.Handle({network::MessageType::LoginRequest,
        network::EncodeCredentials({"alice", "password123"})}), std::invalid_argument);
    EXPECT_THROW((void)server.Handle({network::MessageType::Hello, "extra"}), std::invalid_argument);
    EXPECT_EQ(users.calls, 0);
    Hello();
}

TEST_F(ClientSessionTest, RejectsChatBeforeLoginIncludingAfterRegistration) {
    Hello();
    for (int stage = 0; stage < 2; ++stage) {
        for (const auto type : {network::MessageType::KeyExchange, network::MessageType::Control,
             network::MessageType::PublishChunk, network::MessageType::AckChunk}) {
            EXPECT_THROW((void)server.Handle({type, {}}), std::logic_error);
        }
        if (stage == 0) {
            EXPECT_EQ(Exchange(network::MessageType::RegisterRequest).status, network::AuthStatus::Success);
        }
    }
    EXPECT_TRUE(sessions.TakeEvents().empty());
}

TEST_F(ClientSessionTest, UnavailableDatabaseAllowsRetry) {
    Hello();
    users.unavailable = true;
    EXPECT_EQ(Exchange(network::MessageType::RegisterRequest).status, network::AuthStatus::ServerError);
    EXPECT_FALSE(server.CurrentUser());
    users.unavailable = false;
    EXPECT_EQ(Exchange(network::MessageType::RegisterRequest).status, network::AuthStatus::Success);
    EXPECT_EQ(Exchange(network::MessageType::LoginRequest).status, network::AuthStatus::Success);
}

TEST_F(ClientSessionTest, MalformedCredentialsAndRepeatedHelloDoNotAuthenticate) {
    Hello();
    const auto reply = server.Handle({network::MessageType::LoginRequest, "bad"});
    ASSERT_TRUE(reply);
    EXPECT_EQ(network::DecodeAuthReply(reply->payload).status, network::AuthStatus::InvalidInput);
    EXPECT_EQ(users.calls, 0);
    EXPECT_THROW((void)server.Handle({network::MessageType::Hello, {}}), std::logic_error);
    EXPECT_FALSE(server.CurrentUser());
}

TEST_F(ClientSessionTest, PendingLoginDoesNotGrantAccessOrStartAnotherQuery) {
    Hello();
    users.hold = true;
    const auto request = client.Request(network::MessageType::LoginRequest, {"alice", "password123"});
    EXPECT_FALSE(server.Handle(request));
    EXPECT_FALSE(server.Poll());
    EXPECT_FALSE(server.CurrentUser());
    EXPECT_THROW((void)server.Handle({network::MessageType::Control, {}}), std::logic_error);
    const auto busy = server.Handle(request);
    ASSERT_TRUE(busy);
    EXPECT_EQ(network::DecodeAuthReply(busy->payload).status, network::AuthStatus::Busy);
    EXPECT_EQ(users.calls, 1);
    users.pending->set_value(server::User{42, "alice"});
    const auto reply = server.Poll();
    ASSERT_TRUE(reply);
    EXPECT_EQ(client.Receive(*reply)->status, network::AuthStatus::Success);
}

TEST_F(ClientSessionTest, NewConnectionDoesNotInheritAuthenticatedUser) {
    Hello();
    (void)Exchange(network::MessageType::RegisterRequest);
    (void)Exchange(network::MessageType::LoginRequest);
    sessions.RemoveClient(id);
    const auto other_id = sessions.AddClient();
    server::ClientSession other(sessions, users, users, other_id);
    EXPECT_FALSE(other.CurrentUser());
    EXPECT_FALSE(other.Handle({network::MessageType::Hello, {}}));
    EXPECT_THROW((void)other.Handle({network::MessageType::Control, {}}), std::logic_error);
}

TEST_F(ClientSessionTest, DisconnectedPendingLoginCannotAuthenticateNewConnection) {
    users.hold = true;
    {
        const auto old_id = sessions.AddClient();
        server::ClientSession old(sessions, users, users, old_id);
        (void)old.Handle({network::MessageType::Hello, {}});
        (void)old.Handle({network::MessageType::LoginRequest, network::EncodeCredentials({"alice", "password123"})});
        sessions.RemoveClient(old_id);
    }
    users.pending->set_value(server::User{42, "alice"});
    Hello();
    EXPECT_FALSE(server.CurrentUser());
    EXPECT_FALSE(server.Poll());
}

TEST_F(ClientSessionTest, AuthenticatedClientReachesChatValidation) {
    Hello();
    (void)Exchange(network::MessageType::RegisterRequest);
    (void)Exchange(network::MessageType::LoginRequest);
    EXPECT_THROW((void)server.Handle({network::MessageType::AckChunk, {}}), std::invalid_argument);
    const auto calls = users.calls;
    const auto reply = server.Handle({network::MessageType::LoginRequest,
        network::EncodeCredentials({"alice", "password123"})});
    ASSERT_TRUE(reply);
    EXPECT_EQ(network::DecodeAuthReply(reply->payload).status, network::AuthStatus::AlreadyAuthenticated);
    EXPECT_EQ(users.calls, calls);
    ASSERT_TRUE(server.CurrentUser());
    EXPECT_EQ(server.CurrentUser()->id, 42);
}

TEST_F(ClientSessionTest, AsynchronousDatabaseFailureReturnsErrorWithoutLogin) {
    Hello();
    users.hold = true;
    EXPECT_FALSE(server.Handle(client.Request(network::MessageType::LoginRequest, {"alice", "password123"})));
    users.pending->set_exception(std::make_exception_ptr(std::runtime_error("database disconnected")));
    const auto reply = server.Poll();
    ASSERT_TRUE(reply);
    EXPECT_EQ(client.Receive(*reply)->status, network::AuthStatus::ServerError);
    EXPECT_EQ(client.State(), client::AuthState::Ready);
    EXPECT_FALSE(server.CurrentUser());
    EXPECT_FALSE(client.CurrentUser());
    users.hold = false;
    EXPECT_EQ(Exchange(network::MessageType::RegisterRequest).status, network::AuthStatus::Success);
}

TEST_F(ClientSessionTest, ContactsRequireLoginAndUseAuthenticatedActor) {
    Hello();
    const network::Message request{network::MessageType::ContactRequest,
        network::EncodeContactRequest({network::ContactAction::Request, "bob"})};
    EXPECT_THROW((void)server.Handle(request), std::logic_error);
    EXPECT_EQ(users.contact_user, 0);
    (void)Exchange(network::MessageType::RegisterRequest);
    EXPECT_THROW((void)server.Handle(request), std::logic_error);
    (void)Exchange(network::MessageType::LoginRequest);
    EXPECT_FALSE(server.Handle(request));
    EXPECT_EQ(users.contact_user, 42);
    EXPECT_EQ(users.contact_request.action, network::ContactAction::Request);
    EXPECT_EQ(users.contact_request.login, "bob");
    EXPECT_FALSE(server.Poll());
    const auto busy = server.Handle(request);
    ASSERT_TRUE(busy);
    EXPECT_EQ(network::DecodeContactReply(busy->payload).status, network::ContactStatus::Busy);
    users.contact_result.set_value({network::ContactAction::Request, network::ContactStatus::Success});
    const auto reply = server.Poll();
    ASSERT_TRUE(reply);
    EXPECT_EQ(reply->type, network::MessageType::ContactReply);
    EXPECT_EQ(network::DecodeContactReply(reply->payload).status, network::ContactStatus::Success);
    EXPECT_FALSE(server.Poll());
}

TEST_F(ClientSessionTest, ReturnsContactPagesAndForwardsRecipientActions) {
    Hello();
    (void)Exchange(network::MessageType::RegisterRequest);
    (void)Exchange(network::MessageType::LoginRequest);
    for (const auto action : {network::ContactAction::List, network::ContactAction::Accept,
         network::ContactAction::Reject, network::ContactAction::Remove}) {
        users.contact_result = std::promise<network::ContactReply>();
        const network::ContactRequest request{action, action == network::ContactAction::List ? "" : "bob",
            action == network::ContactAction::List ? 11 : 0};
        EXPECT_FALSE(server.Handle({network::MessageType::ContactRequest, network::EncodeContactRequest(request)}));
        EXPECT_EQ(users.contact_user, 42);
        EXPECT_EQ(users.contact_request.after, request.after);
        EXPECT_EQ(users.contact_request.login, request.login);
        network::ContactReply result{action};
        if (action == network::ContactAction::List) {
            result.contacts.push_back({12, "bob", network::ContactState::Incoming});
        }
        users.contact_result.set_value(result);
        const auto reply = server.Poll();
        ASSERT_TRUE(reply);
        EXPECT_EQ(reply->payload, network::EncodeContactReply(result));
    }
}

TEST_F(ClientSessionTest, ContactFailureAndWrongActionDoNotEscapePoll) {
    Hello();
    (void)Exchange(network::MessageType::RegisterRequest);
    (void)Exchange(network::MessageType::LoginRequest);
    for (int failure = 0; failure < 2; ++failure) {
        users.contact_result = std::promise<network::ContactReply>();
        EXPECT_FALSE(server.Handle({network::MessageType::ContactRequest, network::EncodeContactRequest({})}));
        if (failure == 0) {
            users.contact_result.set_exception(std::make_exception_ptr(std::runtime_error("database disconnected")));
        } else {
            users.contact_result.set_value({network::ContactAction::Accept});
        }
        const auto reply = server.Poll();
        ASSERT_TRUE(reply);
        EXPECT_EQ(network::DecodeContactReply(reply->payload).status, network::ContactStatus::ServerError);
        EXPECT_TRUE(server.CurrentUser());
        EXPECT_FALSE(server.Poll());
    }
}
