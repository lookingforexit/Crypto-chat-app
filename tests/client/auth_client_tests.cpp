#include <gtest/gtest.h>
#include "client/auth_client.hpp"

namespace {
    void Connect(client::AuthClient& client) {
        const auto hello = client.Start();
        EXPECT_EQ(hello.type, network::MessageType::Hello);
        EXPECT_TRUE(hello.payload.isEmpty());
        EXPECT_FALSE(client.Receive({network::MessageType::HelloReply, {}}));
    }

    network::Message Reply(network::MessageType type, network::AuthStatus status = network::AuthStatus::Success) {
        network::AuthReply reply{status};
        if (status == network::AuthStatus::Success) {
            reply.user_id = 42;
            reply.login = "alice";
        }

        return {type, network::EncodeAuthReply(reply)};
    }
}

TEST(AuthClient, RegisterThenLoginKeepsUserOnlyAfterLogin) {
    client::AuthClient client;
    EXPECT_EQ(client.State(), client::AuthState::Disconnected);
    Connect(client);
    auto request = client.Request(network::MessageType::RegisterRequest, {"ALICE", "password123"});
    EXPECT_EQ(network::DecodeCredentials(request.payload).login, "ALICE");
    EXPECT_EQ(client.State(), client::AuthState::Registering);
    EXPECT_FALSE(client.CurrentUser());
    ASSERT_TRUE(client.Receive(Reply(network::MessageType::RegisterReply)));
    EXPECT_EQ(client.State(), client::AuthState::Ready);
    EXPECT_FALSE(client.CurrentUser());
    request = client.Request(network::MessageType::LoginRequest, {"alice", "password123"});
    EXPECT_EQ(request.type, network::MessageType::LoginRequest);
    EXPECT_EQ(client.State(), client::AuthState::LoggingIn);
    EXPECT_FALSE(client.CurrentUser());
    ASSERT_TRUE(client.Receive(Reply(network::MessageType::LoginReply)));
    EXPECT_EQ(client.State(), client::AuthState::Authenticated);
    ASSERT_TRUE(client.CurrentUser());
    EXPECT_EQ(client.CurrentUser()->user_id, 42);
    EXPECT_EQ(client.CurrentUser()->login, "alice");
    EXPECT_THROW((void)client.Request(network::MessageType::LoginRequest, {"alice", "password123"}), std::logic_error);
}

TEST(AuthClient, RejectsRequestsBeforeHelloAndWhileBusy) {
    client::AuthClient client;
    EXPECT_THROW((void)client.Request(network::MessageType::LoginRequest, {"alice", "password123"}), std::logic_error);
    (void)client.Start();
    EXPECT_THROW((void)client.Start(), std::logic_error);
    EXPECT_THROW((void)client.Request(network::MessageType::LoginRequest, {"alice", "password123"}), std::logic_error);
    (void)client.Receive({network::MessageType::HelloReply, {}});
    (void)client.Request(network::MessageType::RegisterRequest, {"alice", "password123"});
    for (const auto type : {network::MessageType::LoginRequest, network::MessageType::RegisterRequest}) {
        EXPECT_THROW((void)client.Request(type, {"alice", "password123"}), std::logic_error);
    }
}

TEST(AuthClient, RejectsWrongHelloAndUnexpectedReplies) {
    client::AuthClient client;
    EXPECT_THROW((void)client.Receive(Reply(network::MessageType::LoginReply)), std::invalid_argument);
    (void)client.Start();
    EXPECT_THROW((void)client.Receive({network::MessageType::HelloReply, "extra"}), std::invalid_argument);
    EXPECT_THROW((void)client.Receive(Reply(network::MessageType::LoginReply)), std::invalid_argument);
    EXPECT_EQ(client.State(), client::AuthState::WaitingHello);
    (void)client.Receive({network::MessageType::HelloReply, {}});
    EXPECT_THROW((void)client.Receive(Reply(network::MessageType::LoginReply)), std::invalid_argument);
    (void)client.Request(network::MessageType::RegisterRequest, {"alice", "password123"});
    EXPECT_THROW((void)client.Receive(Reply(network::MessageType::LoginReply)), std::invalid_argument);
    EXPECT_THROW((void)client.Receive({network::MessageType::RegisterReply, {}}), std::invalid_argument);
    EXPECT_EQ(client.State(), client::AuthState::Registering);
}

TEST(AuthClient, FailedRepliesAllowRetryWithoutAuthenticating) {
    for (const auto type : {network::MessageType::RegisterRequest, network::MessageType::LoginRequest}) {
        for (const auto status : {network::AuthStatus::LoginTaken, network::AuthStatus::InvalidCredentials,
             network::AuthStatus::InvalidInput, network::AuthStatus::Busy, network::AuthStatus::ServerError,
             network::AuthStatus::AlreadyAuthenticated}) {
            client::AuthClient client;
            Connect(client);
            (void)client.Request(type, {"alice", "password123"});
            const auto reply_type = type == network::MessageType::RegisterRequest
                ? network::MessageType::RegisterReply : network::MessageType::LoginReply;
            EXPECT_EQ(client.Receive(Reply(reply_type, status))->status, status);
            EXPECT_FALSE(client.CurrentUser());
            EXPECT_EQ(client.State(), client::AuthState::Ready);
            EXPECT_NO_THROW((void)client.Request(type, {"alice", "password123"}));
        }
    }
}

TEST(AuthClient, InvalidCredentialsDoNotLeavePendingRequest) {
    client::AuthClient client;
    Connect(client);
    EXPECT_THROW((void)client.Request(network::MessageType::Hello, {"alice", "password123"}), std::invalid_argument);
    for (const auto password : {std::string{}, std::string(7, 'x'), std::string(1025, 'x')}) {
        EXPECT_THROW((void)client.Request(network::MessageType::LoginRequest, {"alice", password}), std::invalid_argument);
        EXPECT_EQ(client.State(), client::AuthState::Ready);
    }
}

TEST(AuthClient, ResetClearsPendingAndAuthenticatedState) {
    for (int stage = 0; stage < 5; ++stage) {
        client::AuthClient client;
        if (stage > 0) {
            (void)client.Start();
        }
        if (stage > 1) {
            (void)client.Receive({network::MessageType::HelloReply, {}});
        }
        if (stage > 2) {
            (void)client.Request(network::MessageType::LoginRequest, {"alice", "password123"});
        }
        if (stage > 3) {
            (void)client.Receive(Reply(network::MessageType::LoginReply));
        }
        client.Reset();
        EXPECT_FALSE(client.CurrentUser());
        EXPECT_EQ(client.State(), client::AuthState::Disconnected);
        EXPECT_THROW((void)client.Receive(Reply(network::MessageType::LoginReply)), std::invalid_argument);
        Connect(client);
        EXPECT_FALSE(client.CurrentUser());
    }
}
