#ifndef CRYPTOCHAT_CONTROL_MESSAGE_HPP
#define CRYPTOCHAT_CONTROL_MESSAGE_HPP

#include <variant>
#include "protocol/secure_message.hpp"

namespace protocol {
    enum class ControlMessageType : std::uint8_t {
        TransferOffer = 0,
        TransferCancel = 1,
        ResendRequest = 2,
    };

    struct TransferOffer {
        SecureMessage message;
    };

    struct TransferCancel {
        TransferID transfer_id{};
    };

    inline constexpr std::size_t kMaxResendCount = 64;

    struct ResendRequest {
        std::uint64_t first_sequence{};
        std::uint64_t last_sequence{};
    };

    using ControlPayload = std::variant<TransferOffer, TransferCancel, ResendRequest>;

    struct ControlMessage {
        SessionID session_id{};
        std::uint64_t sequence{};
        ControlPayload payload;
    };

    [[nodiscard]]
    std::vector<std::byte> EncodeControlMessage(
        const ControlMessage& msg,
        std::span<const std::byte> mac_key
    );

    [[nodiscard]]
    ControlMessage DecodeControlMessage(
        std::span<const std::byte> data,
        const SessionID& expected_session_id,
        std::span<const std::byte> mac_key
    );
}

#endif
