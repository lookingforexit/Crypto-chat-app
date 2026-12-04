#ifndef CRYPTOCHAT_KEY_CONFIRMATION_HPP
#define CRYPTOCHAT_KEY_CONFIRMATION_HPP

#include "session_keys.hpp"

namespace protocol {
    [[nodiscard]]
    std::vector<std::byte> CreateKeyConfirmation(
        const SessionID& session_id,
        Role sender,
        std::span<const std::byte> mac_key
    );

    void VerifyKeyConfirmation(
        std::span<const std::byte> data,
        const SessionID& expected_session_id,
        Role expected_sender,
        std::span<const std::byte> mac_key
    );
}

#endif //CRYPTOCHAT_KEY_CONFIRMATION_HPP
