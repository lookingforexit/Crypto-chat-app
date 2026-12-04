#ifndef CRYPTOCHAT_KEY_EXCHANGE_SESSION_HPP
#define CRYPTOCHAT_KEY_EXCHANGE_SESSION_HPP

#include "key_exchange.hpp"
#include "session_keys.hpp"

namespace protocol {
    enum class ExchangeState {
        Created = 0,
        WaitingResponse = 1,
        KeysDerived = 2,
        WaitingConfirmation = 3,
        Confirmed = 4,
    };

    class KeyExchangeSession final {
    public:
        KeyExchangeSession(Role role, SessionParams params, SessionID session_id);
        ~KeyExchangeSession() noexcept = default;

        KeyExchangeSession(const KeyExchangeSession& other) = delete;
        KeyExchangeSession& operator=(const KeyExchangeSession& other) = delete;
        KeyExchangeSession(KeyExchangeSession&& other) = delete;
        KeyExchangeSession& operator=(KeyExchangeSession&& other) = delete;

        [[nodiscard]]
        std::vector<std::byte> CreateRequest();
        [[nodiscard]]
        std::vector<std::byte> AcceptRequest(std::span<const std::byte> data);

        void AcceptResponse(std::span<const std::byte> data);

        [[nodiscard]]
        std::vector<std::byte> CreateConfirmation();

        void AcceptConfirmation(std::span<const std::byte> data);

        [[nodiscard]]
        ExchangeState State() const noexcept;
        [[nodiscard]]
        const SessionKeys& Keys() const;

    private:
        void Require(Role role, ExchangeState state) const;

        void ValidateParams(const SessionParams& received_params) const;

    private:
        Role role_;
        SessionParams params_;
        SessionID session_id_;

        ExchangeState state_{ExchangeState::Created};

        crypto::DiffieHellman::KeyPair key_pair_;

        std::array<std::byte, 32> salt_{};
        std::vector<std::byte> request_;

        SessionKeys keys_;
    };
}

#endif //CRYPTOCHAT_KEY_EXCHANGE_SESSION_HPP
