#include "protocol/key_confirmation.hpp"

#include "crypto/key_derivation.hpp"

namespace protocol {
    namespace {
        inline constexpr std::size_t kHeaderSize = sizeof(std::byte) + sizeof(std::array<std::byte, 16>);
        inline constexpr std::size_t kTagSize = 32;

        void Validate(Role role, std::span<const std::byte> key) {
            if (role != Role::Initiator && role != Role::Responder) {
                throw std::invalid_argument("invalid role");
            }

            if (key.size() != kTagSize) {
                throw std::invalid_argument(
                    "invalid confirmation MAC key size"
                );
            }
        }

        std::span<const std::byte> Bytes(std::string_view text) {
            return std::as_bytes(std::span{text.data(), text.size()});
        }

        std::array<std::byte, 32> MakeTag(std::span<const std::byte> key, std::span<const std::byte> header) {
            const auto confirmation_key = crypto::HmacSha256(
                key,
                Bytes("CryptoChat/key-confirmation/key")
            );

            const auto label = Bytes("CryptoChat/key-confirmation/msg");

            std::vector msg(label.begin(), label.end());
            msg.insert(msg.end(), header.begin(), header.end());

            return crypto::HmacSha256(confirmation_key, msg);
        }

        bool EqualTags(
            std::span<const std::byte> lhs,
            std::span<const std::byte> rhs
        ) {
            if (lhs.size() != kTagSize || rhs.size() != kTagSize) {
                return false;
            }

            unsigned diff = 0;

            for (std::size_t i = 0; i < kTagSize; ++i) {
                diff |= std::to_integer<unsigned>(lhs[i] ^ rhs[i]);
            }

            return diff == 0;
        }
    }

    std::vector<std::byte> CreateKeyConfirmation(
        const SessionID& session_id,
        Role sender,
        std::span<const std::byte> mac_key
    ) {
        Validate(sender, mac_key);

        std::vector<std::byte> data;
        data.reserve(kHeaderSize + kTagSize);
        data.push_back(static_cast<std::byte>(sender));
        data.insert(data.end(), session_id.begin(), session_id.end());

        const auto tag = MakeTag(mac_key, data);

        data.insert(data.end(), tag.begin(), tag.end());

        return data;
    }

    void VerifyKeyConfirmation(
        std::span<const std::byte> data,
        const SessionID& expected_session_id,
        Role expected_sender,
        std::span<const std::byte> mac_key
    ) {
        Validate(expected_sender, mac_key);

        if (data.size() != kHeaderSize + kTagSize) {
            throw std::invalid_argument("invalid confirmation size");
        }

        if (data[0] != static_cast<std::byte>(expected_sender)) {
            throw std::invalid_argument("unexpected confirmation header");
        }

        const auto received_id = data.subspan(1, expected_session_id.size());
        if (!std::equal(received_id.begin(), received_id.end(), expected_session_id.begin())) {
            throw std::invalid_argument("confirmation session mismatch");
        }

        const auto expected_tag = MakeTag(mac_key, data.first(kHeaderSize));
        const auto received_tag = data.subspan(kHeaderSize);
        if (!EqualTags(received_tag, expected_tag)) {
            throw std::invalid_argument("key confirmation failed");
        }
    }
}
