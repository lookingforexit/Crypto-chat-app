#include "protocol/control_message.hpp"

#include <algorithm>
#include <stdexcept>
#include <string_view>

#include "crypto/key_derivation.hpp"

namespace protocol {
    namespace {
        inline constexpr std::size_t kHeaderSize = sizeof(std::byte) + SessionID{}.size() + sizeof(std::uint64_t);
        inline constexpr std::size_t kTagSize = 32;
        inline constexpr std::size_t kMaxPayloadSize = sizeof(SessionID) + sizeof(TransferID) + 2 * sizeof(std::uint64_t) + sizeof(std::byte) + 16 * sizeof(std::byte) + kTagSize;

        void ValidateKey(std::span<const std::byte> key) {
            if (key.size() != kTagSize) {
                throw std::invalid_argument("invalid control MAC key size");
            }
        }

        void ValidateResend(const ResendRequest& request) {
            if (request.last_sequence < request.first_sequence ||
                request.last_sequence - request.first_sequence >= kMaxResendCount) {
                throw std::invalid_argument("invalid resend range");
            }
        }

        void AppendUint64(std::vector<std::byte>& output, std::uint64_t value) {
            for (std::size_t i = sizeof(value); i > 0; --i) {
                output.push_back(static_cast<std::byte>((value >> ((i - 1) << 3)) & 0xFF));
            }
        }

        std::uint64_t ReadUint64(std::span<const std::byte> bytes) {
            std::uint64_t value = 0;

            for (const auto byte : bytes) {
                value = (value << 8) | std::to_integer<std::uint64_t>(byte);
            }

            return value;
        }

        std::array<std::byte, 32> MakeTag(
            std::span<const std::byte> key,
            std::span<const std::byte> data
        ) {
            constexpr std::string_view label = "CryptoChat/control-msg";
            crypto::HmacSha256Context mac(key);
            mac.Update(std::as_bytes(std::span(label.data(), label.size())));
            mac.Update(data);

            return mac.Finalize();
        }

        bool EqualTags(
            std::span<const std::byte> lhs,
            std::span<const std::byte> rhs
        ) {
            std::uint32_t diff = 0;

            for (std::size_t i = 0; i < kTagSize; ++i) {
                diff |= std::to_integer<std::uint32_t>(lhs[i] ^ rhs[i]);
            }

            return diff == 0;
        }
    }

    std::vector<std::byte> EncodeControlMessage(
        const ControlMessage& msg,
        std::span<const std::byte> mac_key
    ) {
        ValidateKey(mac_key);

        ControlMessageType type;
        std::vector<std::byte> payload;

        if (const auto* offer = std::get_if<TransferOffer>(&msg.payload)) {
            if (offer->message.header.session_id != msg.session_id) {
                throw std::invalid_argument("control session mismatch");
            }

            type = ControlMessageType::TransferOffer;
            payload = EncodeSecureMessage(offer->message);
        } else if (const auto* cancel = std::get_if<TransferCancel>(&msg.payload)) {
            type = ControlMessageType::TransferCancel;
            payload.assign(cancel->transfer_id.begin(), cancel->transfer_id.end());
        } else if (const auto* request = std::get_if<ResendRequest>(&msg.payload)) {
            ValidateResend(*request);
            type = ControlMessageType::ResendRequest;
            AppendUint64(payload, request->first_sequence);
            AppendUint64(payload, request->last_sequence);
        } else {
            throw std::invalid_argument("invalid control payload");
        }

        std::vector<std::byte> data;
        data.reserve(kHeaderSize + payload.size() + kTagSize);
        data.push_back(static_cast<std::byte>(type));
        data.insert(data.end(), msg.session_id.begin(), msg.session_id.end());
        AppendUint64(data, msg.sequence);
        data.insert(data.end(), payload.begin(), payload.end());

        const auto tag = MakeTag(mac_key, data);
        data.insert(data.end(), tag.begin(), tag.end());

        return data;
    }

    ControlMessage DecodeControlMessage(
        std::span<const std::byte> data,
        const SessionID& expected_session_id,
        std::span<const std::byte> mac_key
    ) {
        ValidateKey(mac_key);

        if (data.size() < kHeaderSize + TransferID{}.size() + kTagSize ||
            data.size() > kHeaderSize + kMaxPayloadSize + kTagSize) {
            throw std::invalid_argument("invalid control msg size");
        }

        const auto body = data.first(data.size() - kTagSize);
        const auto expected_tag = MakeTag(mac_key, body);

        if (!EqualTags(data.last(kTagSize), expected_tag)) {
            throw std::invalid_argument("control authentication failed");
        }

        ControlMessage msg{};
        std::copy_n(data.begin() + 1, msg.session_id.size(), msg.session_id.begin());

        if (msg.session_id != expected_session_id) {
            throw std::invalid_argument("control session mismatch");
        }

        msg.sequence = ReadUint64(body.subspan(1 + msg.session_id.size(), sizeof(msg.sequence)));
        const auto payload = body.subspan(kHeaderSize);

        switch (static_cast<ControlMessageType>(data[0])) {
            case ControlMessageType::TransferOffer: {
                auto message = DecodeSecureMessage(payload);

                if (message.header.session_id != msg.session_id) {
                    throw std::invalid_argument("control session mismatch");
                }

                msg.payload = TransferOffer{std::move(message)};
                break;
            }
            case ControlMessageType::TransferCancel: {
                TransferCancel cancel{};

                if (payload.size() != cancel.transfer_id.size()) {
                    throw std::invalid_argument("invalid control cancel size");
                }

                std::ranges::copy(payload, cancel.transfer_id.begin());
                msg.payload = cancel;
                break;
            }
            case ControlMessageType::ResendRequest: {
                if (payload.size() != 2 * sizeof(std::uint64_t)) {
                    throw std::invalid_argument("invalid resend size");
                }

                ResendRequest request{
                    ReadUint64(payload.first(sizeof(std::uint64_t))),
                    ReadUint64(payload.subspan(sizeof(std::uint64_t)))
                };
                ValidateResend(request);
                msg.payload = request;
                break;
            }
            default:
                throw std::invalid_argument("invalid control msg type");
        }

        return msg;
    }
}
