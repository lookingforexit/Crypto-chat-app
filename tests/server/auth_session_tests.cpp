#include <gtest/gtest.h>
#include <stdexcept>
#include "server/auth_session.hpp"

namespace {
    class TestUsers final : public server::UserStore {
    public:
        std::future<std::optional<server::User>> Register(std::string login, std::string password) override {
            ++registrations;

            return Start(std::move(login), std::move(password));
        }

        std::future<std::optional<server::User>> Authenticate(std::string login, std::string password) override {
            ++logins;

            return Start(std::move(login), std::move(password));
        }

        std::future<std::optional<server::User>> Start(std::string login, std::string password) {
            received_login = std::move(login);
            received_password = std::move(password);
            if (failure == 1) {
                throw std::invalid_argument("invalid login");
            }
            if (failure == 2) {
                throw std::length_error("too many database requests");
            }
            if (failure == 3) {
                throw std::runtime_error("private database error");
            }
            if (failure == 4) {

                return {};
            }
            promise.emplace();

            return promise->get_future();
        }

        unsigned registrations{};
        unsigned logins{};
        unsigned failure{};
        std::string received_login;
        std::string received_password;
        std::optional<std::promise<std::optional<server::User>>> promise;
    };

    network::Message Request(network::MessageType type = network::MessageType::LoginRequest) {
        return {type, network::EncodeCredentials({"ALICE", "password123"})};
    }

    network::AuthReply Reply(const std::optional<network::Message>& message) {
        if (!message) {
            throw std::runtime_error("test reply wasnt found");
        }

        return network::DecodeAuthReply(message->payload);
    }
}

TEST(AuthSession, WaitsForStoreWithoutAuthenticatingEarly) {
    TestUsers users;
    server::AuthSession session(users);
    EXPECT_FALSE(session.Poll());
    EXPECT_FALSE(session.Handle(Request()));
    EXPECT_EQ(users.received_login, "ALICE");
    EXPECT_EQ(users.received_password, "password123");
    for (unsigned i = 0; i < 10; ++i) {
        EXPECT_FALSE(session.Poll());
        EXPECT_FALSE(session.CurrentUser());
    }
    users.promise->set_value(server::User{42, "alice"});
    const auto message = session.Poll();
    ASSERT_TRUE(message);
    EXPECT_EQ(message->type, network::MessageType::LoginReply);
    EXPECT_EQ(Reply(message).status, network::AuthStatus::Success);
    EXPECT_EQ(Reply(message).user_id, 42);
    EXPECT_EQ(Reply(message).login, "alice");
    ASSERT_TRUE(session.CurrentUser());
    EXPECT_EQ(session.CurrentUser()->id, 42);
    EXPECT_FALSE(session.Poll());
}

TEST(AuthSession, RegistrationDoesNotLogUserIn) {
    TestUsers users;
    server::AuthSession session(users);
    EXPECT_FALSE(session.Handle(Request(network::MessageType::RegisterRequest)));
    users.promise->set_value(server::User{42, "alice"});
    const auto message = session.Poll();
    ASSERT_TRUE(message);
    EXPECT_EQ(message->type, network::MessageType::RegisterReply);
    EXPECT_EQ(Reply(message).status, network::AuthStatus::Success);
    EXPECT_FALSE(session.CurrentUser());
    EXPECT_FALSE(session.Handle(Request()));
    users.promise->set_value(server::User{42, "alice"});
    EXPECT_EQ(Reply(session.Poll()).status, network::AuthStatus::Success);
    EXPECT_TRUE(session.CurrentUser());
}

TEST(AuthSession, DuplicateLoginAndWrongPasswordHaveDifferentStatuses) {
    TestUsers users;
    server::AuthSession session(users);
    EXPECT_FALSE(session.Handle(Request(network::MessageType::RegisterRequest)));
    users.promise->set_value(std::nullopt);
    EXPECT_EQ(Reply(session.Poll()).status, network::AuthStatus::LoginTaken);
    EXPECT_FALSE(session.Handle(Request()));
    users.promise->set_value(std::nullopt);
    EXPECT_EQ(Reply(session.Poll()).status, network::AuthStatus::InvalidCredentials);
    EXPECT_FALSE(session.CurrentUser());
}

TEST(AuthSession, BusyRequestCannotReplacePendingOperation) {
    TestUsers users;
    server::AuthSession session(users);
    EXPECT_FALSE(session.Handle(Request()));
    const auto busy = session.Handle(Request(network::MessageType::RegisterRequest));
    ASSERT_TRUE(busy);
    EXPECT_EQ(busy->type, network::MessageType::RegisterReply);
    EXPECT_EQ(Reply(busy).status, network::AuthStatus::Busy);
    EXPECT_EQ(users.registrations, 0);
    EXPECT_EQ(users.logins, 1);
    users.promise->set_value(server::User{42, "alice"});
    EXPECT_EQ(Reply(session.Poll()).status, network::AuthStatus::Success);
}

TEST(AuthSession, AlreadyAuthenticatedConnectionCannotSwitchIdentity) {
    TestUsers users;
    server::AuthSession session(users);
    EXPECT_FALSE(session.Handle(Request()));
    users.promise->set_value(server::User{42, "alice"});
    (void)session.Poll();
    for (const auto type : {network::MessageType::LoginRequest, network::MessageType::RegisterRequest}) {
        EXPECT_EQ(Reply(session.Handle(Request(type))).status, network::AuthStatus::AlreadyAuthenticated);
    }
    EXPECT_EQ(users.logins, 1);
    EXPECT_EQ(users.registrations, 0);
    EXPECT_EQ(session.CurrentUser()->id, 42);
}

TEST(AuthSession, MalformedRequestDoesNotReachStore) {
    TestUsers users;
    server::AuthSession session(users);
    const auto reply = session.Handle({network::MessageType::LoginRequest, QByteArray(4, '\0')});
    EXPECT_EQ(Reply(reply).status, network::AuthStatus::InvalidInput);
    EXPECT_EQ(users.logins, 0);
    EXPECT_FALSE(session.CurrentUser());
    EXPECT_THROW((void)session.Handle({network::MessageType::LoginReply, {}}), std::invalid_argument);
}

TEST(AuthSession, MapsImmediateStoreErrorsAndAllowsRetry) {
    TestUsers users;
    server::AuthSession session(users);
    for (unsigned failure = 1; failure <= 4; ++failure) {
        users.failure = failure;
        const auto expected = failure == 1 ? network::AuthStatus::InvalidInput
                            : failure == 2 ? network::AuthStatus::Busy : network::AuthStatus::ServerError;
        EXPECT_EQ(Reply(session.Handle(Request())).status, expected);
        EXPECT_FALSE(session.CurrentUser());
        EXPECT_FALSE(session.Poll());
    }
    users.failure = 0;
    EXPECT_FALSE(session.Handle(Request()));
    users.promise->set_value(server::User{42, "alice"});
    EXPECT_EQ(Reply(session.Poll()).status, network::AuthStatus::Success);
}

TEST(AuthSession, DeferredStoreErrorDoesNotExposeExceptionOrBlockRetry) {
    TestUsers users;
    server::AuthSession session(users);
    EXPECT_FALSE(session.Handle(Request()));
    users.promise->set_exception(std::make_exception_ptr(std::runtime_error("private database error")));
    const auto reply = session.Poll();
    EXPECT_EQ(Reply(reply).status, network::AuthStatus::ServerError);
    EXPECT_EQ(reply->payload.size(), 1);
    EXPECT_FALSE(session.CurrentUser());
    EXPECT_FALSE(session.Handle(Request()));
}

TEST(AuthSession, BrokenPromiseBecomesServerError) {
    TestUsers users;
    server::AuthSession session(users);
    EXPECT_FALSE(session.Handle(Request()));
    users.promise.reset();
    EXPECT_EQ(Reply(session.Poll()).status, network::AuthStatus::ServerError);
    EXPECT_FALSE(session.CurrentUser());
}

TEST(AuthSession, InvalidStoredUserCannotAuthorizeConnection) {
    for (const server::User user : {server::User{0, "alice"}, server::User{-1, "alice"}, server::User{1, ""}}) {
        TestUsers users;
        server::AuthSession session(users);
        EXPECT_FALSE(session.Handle(Request()));
        users.promise->set_value(user);
        EXPECT_EQ(Reply(session.Poll()).status, network::AuthStatus::ServerError);
        EXPECT_FALSE(session.CurrentUser());
    }
}

TEST(AuthSession, DestroyedConnectionCannotAuthenticateNewConnection) {
    TestUsers users;
    {
        server::AuthSession first(users);
        EXPECT_FALSE(first.Handle(Request()));
    }
    users.promise->set_value(server::User{42, "alice"});
    server::AuthSession second(users);
    EXPECT_FALSE(second.Poll());
    EXPECT_FALSE(second.CurrentUser());
    EXPECT_FALSE(second.Handle(Request()));
    users.promise->set_value(std::nullopt);
    EXPECT_EQ(Reply(second.Poll()).status, network::AuthStatus::InvalidCredentials);
}
