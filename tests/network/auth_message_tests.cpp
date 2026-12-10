#include <gtest/gtest.h>
#include <limits>
#include <stdexcept>
#include "network/auth_message.hpp"
#include "network/frame.hpp"

TEST(NetworkAuth, CredentialsExactWireFormat) {
    const network::Credentials credentials{"alice", "password123"};
    const auto bytes = network::EncodeCredentials(credentials);
    EXPECT_EQ(bytes, QByteArray::fromHex("0005000b616c69636570617373776f7264313233"));
    const auto decoded = network::DecodeCredentials(bytes);
    EXPECT_EQ(decoded.login, credentials.login);
    EXPECT_EQ(decoded.password, credentials.password);
}

TEST(NetworkAuth, CredentialsRejectAllTruncatedPrefixesAndTrailingData) {
    const auto bytes = network::EncodeCredentials({"alice", "password123"});
    for (qsizetype size = 0; size < bytes.size(); ++size) {
        EXPECT_THROW((void)network::DecodeCredentials(QByteArrayView(bytes).first(size)), std::invalid_argument);
    }
    EXPECT_THROW((void)network::DecodeCredentials(bytes + "x"), std::invalid_argument);
}

TEST(NetworkAuth, ChecksEveryCredentialLengthBoundary) {
    for (const std::size_t login : {0, 2, 3, 32, 33}) {
        for (const std::size_t password : {0, 7, 8, 1024, 1025}) {
            const network::Credentials credentials{std::string(login, 'a'), std::string(password, 'b')};
            if (login >= 3 && login <= 32 && password >= 8 && password <= 1024) {
                const auto decoded = network::DecodeCredentials(network::EncodeCredentials(credentials));
                EXPECT_EQ(decoded.login, credentials.login);
                EXPECT_EQ(decoded.password, credentials.password);
            } else {
                EXPECT_THROW((void)network::EncodeCredentials(credentials), std::invalid_argument);
            }
        }
    }
}

TEST(NetworkAuth, RejectsForgedCredentialLengthsBeforeReadingStrings) {
    auto bytes = network::EncodeCredentials({"alice", "password123"});
    for (const qsizetype position : {0, 1, 2, 3}) {
        auto invalid = bytes;
        invalid[position] = static_cast<char>(255);
        EXPECT_THROW((void)network::DecodeCredentials(invalid), std::invalid_argument);
    }
    EXPECT_THROW((void)network::DecodeCredentials(QByteArray(1061, 'x')), std::invalid_argument);
}

TEST(NetworkAuth, PreservesPasswordBytesIncludingNullAndHighBits) {
    network::Credentials credentials{"alice", std::string(256, '\0')};
    for (unsigned i = 0; i <= 255; ++i) {
        credentials.password[i] = static_cast<char>(i);
    }
    EXPECT_EQ(network::DecodeCredentials(network::EncodeCredentials(credentials)).password, credentials.password);
}

TEST(NetworkAuth, SuccessfulReplyExactWireFormat) {
    const network::AuthReply reply{network::AuthStatus::Success, 0x0102030405060708, "alice"};
    const auto bytes = network::EncodeAuthReply(reply);
    EXPECT_EQ(bytes, QByteArray::fromHex("0001020304050607080005616c696365"));
    const auto decoded = network::DecodeAuthReply(bytes);
    EXPECT_EQ(decoded.status, reply.status);
    EXPECT_EQ(decoded.user_id, reply.user_id);
    EXPECT_EQ(decoded.login, reply.login);
}

TEST(NetworkAuth, FailureRepliesContainOnlyStatus) {
    for (unsigned status = 1; status <= 6; ++status) {
        const network::AuthReply reply{.status = static_cast<network::AuthStatus>(status)};
        const auto bytes = network::EncodeAuthReply(reply);
        ASSERT_EQ(bytes.size(), 1);
        EXPECT_EQ(static_cast<unsigned char>(bytes[0]), status);
        const auto decoded = network::DecodeAuthReply(bytes);
        EXPECT_EQ(decoded.status, reply.status);
        EXPECT_EQ(decoded.user_id, 0);
        EXPECT_TRUE(decoded.login.empty());
        EXPECT_THROW((void)network::DecodeAuthReply(bytes + "x"), std::invalid_argument);
        EXPECT_THROW((void)network::EncodeAuthReply({reply.status, 1, "alice"}), std::invalid_argument);
    }
}

TEST(NetworkAuth, RejectsUnknownStatusesAndTruncatedSuccessfulReply) {
    EXPECT_THROW((void)network::DecodeAuthReply({}), std::invalid_argument);
    for (unsigned status = 7; status <= 255; ++status) {
        EXPECT_THROW((void)network::DecodeAuthReply(QByteArray(1, static_cast<char>(status))), std::invalid_argument);
        EXPECT_THROW((void)network::EncodeAuthReply({.status = static_cast<network::AuthStatus>(status)}), std::invalid_argument);
    }
    const auto bytes = network::EncodeAuthReply({network::AuthStatus::Success, 1, "alice"});
    for (qsizetype size = 0; size < bytes.size(); ++size) {
        EXPECT_THROW((void)network::DecodeAuthReply(QByteArrayView(bytes).first(size)), std::invalid_argument);
    }
    EXPECT_THROW((void)network::DecodeAuthReply(bytes + "x"), std::invalid_argument);
}

TEST(NetworkAuth, ValidatesUserIdAndLoginInSuccessfulReply) {
    for (const std::int64_t id : {-1, 0}) {
        EXPECT_THROW((void)network::EncodeAuthReply({network::AuthStatus::Success, id, "alice"}), std::invalid_argument);
    }
    for (const std::size_t size : {0, 2, 33}) {
        EXPECT_THROW((void)network::EncodeAuthReply({network::AuthStatus::Success, 1, std::string(size, 'a')}), std::invalid_argument);
    }
    const auto maximum = std::numeric_limits<std::int64_t>::max();
    EXPECT_EQ(network::DecodeAuthReply(network::EncodeAuthReply({network::AuthStatus::Success, maximum, "alice"})).user_id,
              maximum);
    auto bytes = network::EncodeAuthReply({network::AuthStatus::Success, 1, "alice"});
    bytes[1] = static_cast<char>(255);
    EXPECT_THROW((void)network::DecodeAuthReply(bytes), std::invalid_argument);
}

TEST(NetworkAuth, AuthMessagesSurviveEveryFrameSplit) {
    for (const auto type : {network::MessageType::RegisterRequest, network::MessageType::LoginRequest,
                           network::MessageType::RegisterReply, network::MessageType::LoginReply}) {
        const bool request = type == network::MessageType::RegisterRequest || type == network::MessageType::LoginRequest;
        const auto payload = request ? network::EncodeCredentials({"alice", "password123"})
                                     : network::EncodeAuthReply({network::AuthStatus::Success, 1, "alice"});
        const auto bytes = network::EncodeFrame(type, payload);
        for (qsizetype split = 0; split <= bytes.size(); ++split) {
            network::FrameDecoder decoder;
            auto decoded = decoder.Feed(QByteArrayView(bytes).first(split));
            decoded.append(decoder.Feed(QByteArrayView(bytes).sliced(split)));
            ASSERT_EQ(decoded.size(), 1);
            EXPECT_EQ(decoded[0].type, type);
            EXPECT_EQ(decoded[0].payload, payload);
        }
    }
}
