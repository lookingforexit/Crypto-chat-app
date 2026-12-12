#include <gtest/gtest.h>
#include "crypto/sha256.hpp"
#include "protocol/session_keys.hpp"

TEST(SessionKeys, SharedSecretHashProducesSameKeyForBothRoles) {
    for (const auto algorithm : {crypto::Algorithm::RC6, crypto::Algorithm::Camellia}) {
        for (const auto size : {16u, 24u, 32u}) {
            protocol::KeyExchangeMsg request{};
            request.type = protocol::KeyExchangeType::Request;
            request.public_key = 2;
            request.session_params = {algorithm, size, crypto::modes::CipherMode::CBC, crypto::padding::PaddingMode::PKCS7};
            auto response = request;
            response.type = protocol::KeyExchangeType::Response;
            const auto first = protocol::DeriveSessionKeys(64, {}, request, response, protocol::Role::Initiator);
            const auto second = protocol::DeriveSessionKeys(64, {}, request, response, protocol::Role::Responder);
            const auto digest = crypto::Sha256(crypto::DiffieHellman::Encode(64));
            EXPECT_EQ(first.encryption, second.encryption);
            EXPECT_EQ(first.encryption, (std::vector<std::byte>(digest.begin(), digest.begin() + size)));
            EXPECT_THROW((void)protocol::DeriveSessionKeys(1, {}, request, response, protocol::Role::Initiator), std::invalid_argument);
            response.session_params.key_size = 15;
            EXPECT_THROW((void)protocol::DeriveSessionKeys(64, {}, request, response, protocol::Role::Initiator), std::invalid_argument);
        }
    }
}

TEST(SessionKeys, RejectsInvalidExchangeParameters) {
    protocol::KeyExchangeMsg request{};
    request.type = protocol::KeyExchangeType::Request;
    request.public_key = 2;
    request.session_params = {crypto::Algorithm::RC6, 32, crypto::modes::CipherMode::CBC, crypto::padding::PaddingMode::PKCS7};
    auto response = request;
    response.type = protocol::KeyExchangeType::Response;
    const auto derive = [&] {
        return protocol::DeriveSessionKeys(64, {}, request, response, protocol::Role::Initiator);
    };

    EXPECT_THROW((void)protocol::DeriveSessionKeys(64, {}, request, response, static_cast<protocol::Role>(2)), std::invalid_argument);
    EXPECT_THROW((void)protocol::DeriveSessionKeys(0, {}, request, response, protocol::Role::Initiator), std::invalid_argument);
    EXPECT_THROW((void)protocol::DeriveSessionKeys(-1, {}, request, response, protocol::Role::Initiator), std::invalid_argument);
    response.type = protocol::KeyExchangeType::Request;
    EXPECT_THROW((void)derive(), std::invalid_argument);
    response.type = protocol::KeyExchangeType::Response;
    request.type = protocol::KeyExchangeType::Response;
    EXPECT_THROW((void)derive(), std::invalid_argument);
    request.type = protocol::KeyExchangeType::Request;
    response.salt[0] = std::byte{1};
    EXPECT_THROW((void)derive(), std::invalid_argument);
    response.salt = request.salt;
    response.session_params.key_size = 16;
    EXPECT_THROW((void)derive(), std::invalid_argument);
    response.session_params = request.session_params;
    response.session_params.algorithm = crypto::Algorithm::Camellia;
    EXPECT_THROW((void)derive(), std::invalid_argument);
    response.session_params = request.session_params;
    response.session_params.cipher_mode = crypto::modes::CipherMode::ECB;
    EXPECT_THROW((void)derive(), std::invalid_argument);
    response.session_params = request.session_params;
    EXPECT_NO_THROW((void)derive());
}
