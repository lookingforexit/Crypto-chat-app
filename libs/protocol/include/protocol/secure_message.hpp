#ifndef CRYPTOCHAT_SECURE_MESSAGE_HPP
#define CRYPTOCHAT_SECURE_MESSAGE_HPP

#include <array>
#include <cstddef>
#include <span>
#include <vector>
#include "protocol/session_keys.hpp"
#include "protocol/transfer.hpp"

namespace protocol {
    struct SecureMessageHeader {
        SessionID session_id{};
        TransferID transfer_id{};
        std::uint64_t sequence{};
        std::uint64_t ciphertext_size{};
        std::vector<std::byte> iv;
    };

    struct SecureMessage {
        SecureMessageHeader header;
        std::array<std::byte, 32> tag{};
    };

    [[nodiscard]]
    std::vector<std::byte> EncodeAuthenticatedHeader(const SecureMessageHeader& header);

    [[nodiscard]]
    std::vector<std::byte> EncodeSecureMessage(const SecureMessage& msg);
    [[nodiscard]]
    SecureMessage DecodeSecureMessage(std::span<const std::byte> data);
}

#endif // CRYPTOCHAT_SECURE_MESSAGE_HPP
