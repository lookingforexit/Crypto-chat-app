#include "protocol/session_keys.hpp"

#include "crypto/key_derivation.hpp"
#include "crypto/sha256.hpp"

namespace protocol {
    namespace {
        bool IsSameParams(const SessionParams& lhs, const SessionParams& rhs) {
            return lhs.algorithm == rhs.algorithm &&
                lhs.key_size == rhs.key_size &&
                lhs.cipher_mode == rhs.cipher_mode &&
                lhs.padding_mode == rhs.padding_mode;
        }

        std::vector<std::byte> MakeInfo(std::string_view label, std::span<const std::byte> context_hash) {
            const auto label_bytes = std::as_bytes(std::span{
                label.data(),
                label.size()
                }
            );

            std::vector<std::byte> info;
            info.reserve(label_bytes.size() + context_hash.size());
            info.insert(info.end(), label_bytes.begin(), label_bytes.end());
            info.insert(info.end(), context_hash.begin(), context_hash.end());

            return info;
        }
    }

    SessionKeys DeriveSessionKeys(
        const crypto::DiffieHellman::BigInt& shared_secret,
        const SessionID& session_id,
        const KeyExchangeMsg& request,
        const KeyExchangeMsg& response,
        Role role
    ) {
        if (role != Role::Initiator && role != Role::Responder) {
            throw std::invalid_argument("invalid role");
        }

        if (request.type != KeyExchangeType::Request || response.type != KeyExchangeType::Response) {
            throw std::invalid_argument("invalid request-response order type");
        }

        ValidateSessionParameters(request.session_params);
        ValidateSessionParameters(response.session_params);

        if (!IsSameParams(request.session_params, response.session_params)) {
            throw std::invalid_argument("session params mismatch");
        }

        if (request.salt != response.salt) {
            throw std::invalid_argument("salt mismatch");
        }

        if (shared_secret < 2) {
            throw std::invalid_argument("invalid shared secret");
        }

        const auto secret_bytes = crypto::DiffieHellman::Encode(shared_secret);

        const auto request_bytes = EncodeKeyExchange(request);
        const auto response_bytes = EncodeKeyExchange(response);

        std::vector<std::byte> context;
        context.reserve(session_id.size() + request_bytes.size() + response_bytes.size());
        context.insert(context.end(), session_id.begin(), session_id.end());
        context.insert(context.end(), request_bytes.begin(), request_bytes.end());
        context.insert(context.end(), response_bytes.begin(), response_bytes.end());

        const auto context_hash = crypto::Sha256(context);

        const auto derive = [&](std::string_view label, std::size_t size) {
            const auto info = MakeInfo(label, context_hash);

            return crypto::DeriveKey(secret_bytes, request.salt, info, size);
        };

        const auto key_size = request.session_params.key_size;

        auto forward_encryption = derive(
            "CryptoChat/initiator-to-responder/encryption",
            key_size
        );
        auto backward_encryption = derive(
            "CryptoChat/responder-to-initiator/encryption",
            key_size
        );

        const auto forward_mac = derive(
            "CryptoChat/initiator-to-responder/mac",
            32
        );
        const auto backward_mac = derive(
            "CryptoChat/responder-to-initiator/mac",
            32
        );

        SessionKeys keys;

        if (role == Role::Initiator) {
            keys.send_encryption = std::move(forward_encryption);
            keys.receive_encryption = std::move(backward_encryption);

            std::ranges::copy(forward_mac, keys.send_mac.begin());
            std::ranges::copy(backward_mac, keys.receive_mac.begin());
        } else {
            keys.send_encryption = std::move(backward_encryption);
            keys.receive_encryption = std::move(forward_encryption);

            std::ranges::copy(backward_mac, keys.send_mac.begin());
            std::ranges::copy(forward_mac, keys.receive_mac.begin());
        }

        return keys;
    }
}
