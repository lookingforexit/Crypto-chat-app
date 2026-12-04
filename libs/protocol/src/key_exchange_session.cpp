#include "protocol/key_exchange_session.hpp"

#include "protocol/key_confirmation.hpp"

namespace protocol {
    KeyExchangeSession::KeyExchangeSession(
        Role role,
        SessionParams
        params,
        SessionID session_id
    )
    :
    role_(role),
    params_(params),
    session_id_(session_id) {
        if (role_ != Role::Initiator && role_ != Role::Responder) {
            throw std::invalid_argument("invalid role");
        }

        ValidateSessionParameters(params_);

        key_pair_ = crypto::DiffieHellman::GenerateKeyPair();
    }

    void KeyExchangeSession::Require(Role role, ExchangeState state) const {
        if (role_ != role || state_ != state) {
            throw std::logic_error("invalid key exchange operation");
        }
    }

    void KeyExchangeSession::ValidateParams(const SessionParams &received_params) const {
        if (received_params.algorithm != params_.algorithm ||
            received_params.key_size != params_.key_size ||
            received_params.cipher_mode != params_.cipher_mode ||
            received_params.padding_mode != params_.padding_mode) {
            throw std::invalid_argument("unexpected session params");
        }
    }

    std::vector<std::byte> KeyExchangeSession::CreateRequest() {
        Require(Role::Initiator, ExchangeState::Created);

        KeyExchangeMsg request{};
        request.type = KeyExchangeType::Request;
        request.session_params = params_;
        request.public_key = key_pair_.public_key;

        const auto salt = crypto::GenerateRandomBytes(request.salt.size());
        std::ranges::copy(salt, request.salt.begin());

        auto encoded = EncodeKeyExchange(request);

        request_ = encoded;
        salt_ = request.salt;
        state_ = ExchangeState::WaitingResponse;

        return encoded;
    }

    std::vector<std::byte> KeyExchangeSession::AcceptRequest(std::span<const std::byte> data) {
        Require(Role::Responder, ExchangeState::Created);

        const auto request = DecodeKeyExchange(data);
        if (request.type != KeyExchangeType::Request) {
            throw std::invalid_argument("unexpected request type");
        }

        ValidateParams(request.session_params);

        const auto secret = crypto::DiffieHellman::CalcSharedSecret(key_pair_.private_key, request.public_key);

        KeyExchangeMsg response{};
        response.type = KeyExchangeType::Response;
        response.session_params = params_;
        response.public_key = key_pair_.public_key;
        response.salt = request.salt;

        auto encoded = EncodeKeyExchange(response);

        auto keys = DeriveSessionKeys(secret, session_id_, request, response, role_);

        keys_ = std::move(keys);
        salt_ = request.salt;
        state_ = ExchangeState::KeysDerived;

        return encoded;
    }

    void KeyExchangeSession::AcceptResponse(std::span<const std::byte> data) {
        Require(Role::Initiator, ExchangeState::WaitingResponse);

        const auto response = DecodeKeyExchange(data);
        if (response.type != KeyExchangeType::Response) {
            throw std::invalid_argument("unexpected response type");
        }

        ValidateParams(response.session_params);

        if (response.salt != salt_) {
            throw std::invalid_argument("session salt mismatch");
        }

        const auto secret = crypto::DiffieHellman::CalcSharedSecret(key_pair_.private_key, response.public_key);

        const auto request = DecodeKeyExchange(request_);

        auto keys = DeriveSessionKeys(secret, session_id_, request, response, role_);

        keys_ = std::move(keys);
        state_ = ExchangeState::KeysDerived;
    }

    std::vector<std::byte> KeyExchangeSession::CreateConfirmation() {
        Require(role_, ExchangeState::KeysDerived);

        auto data = CreateKeyConfirmation(session_id_, role_, keys_.send_mac);

        state_ = ExchangeState::WaitingConfirmation;

        return data;
    }

    void KeyExchangeSession::AcceptConfirmation(std::span<const std::byte> data) {
        Require(role_, ExchangeState::WaitingConfirmation);

        const auto peer_role = role_ == Role::Initiator ? Role::Responder : Role::Initiator;

        VerifyKeyConfirmation(data, session_id_, peer_role, keys_.receive_mac);

        state_ = ExchangeState::Confirmed;
    }

    ExchangeState KeyExchangeSession::State() const noexcept {
        return state_;
    }

    const SessionKeys& KeyExchangeSession::Keys() const {
        if (state_ != ExchangeState::Confirmed) {
            throw std::logic_error("session wasnt confirmed");
        }

        return keys_;
    }
}
