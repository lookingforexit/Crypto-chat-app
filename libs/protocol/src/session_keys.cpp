#include "protocol/session_keys.hpp"

namespace protocol {
    namespace {
        bool IsSameParams(const SessionParams& lhs, const SessionParams& rhs) {
            return lhs.algorithm == rhs.algorithm &&
                lhs.key_size == rhs.key_size &&
                lhs.cipher_mode == rhs.cipher_mode &&
                lhs.padding_mode == rhs.padding_mode;
        }

    }

    SessionKeys DeriveSessionKeys(
        const crypto::DiffieHellman::BigInt& shared_secret,
        const SessionID&,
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

        SessionKeys keys;
        keys.encryption = crypto::DiffieHellman::GetKey(
            shared_secret, request.session_params.algorithm, request.session_params.key_size, {}
        );

        return keys;
    }
}
