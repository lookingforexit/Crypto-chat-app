#ifndef CRYPTOCHAT_SESSION_KEYS_HPP
#define CRYPTOCHAT_SESSION_KEYS_HPP

#include <array>
#include <vector>
#include "protocol/key_exchange.hpp"

namespace protocol {
    enum class Role {
        Initiator = 0,
        Responder = 1,
    };

    using SessionID = std::array<std::byte, 16>;

    typedef struct {
        std::vector<std::byte> send_encryption;
        std::vector<std::byte> receive_encryption;

        std::array<std::byte, 32> send_mac{};
        std::array<std::byte, 32> receive_mac{};
    } SessionKeys;

    [[nodiscard]]
    SessionKeys DeriveSessionKeys(
        const crypto::DiffieHellman::BigInt& shared_secret,
        const SessionID& session_id,
        const KeyExchangeMsg& request,
        const KeyExchangeMsg& response,
        Role role
    );
}

#endif //CRYPTOCHAT_SESSION_KEYS_HPP
