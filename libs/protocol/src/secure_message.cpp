#include "protocol/secure_message.hpp"

#include <algorithm>
#include <stdexcept>

namespace protocol {
    namespace {
        inline constexpr std::size_t kHeaderSize = sizeof(SessionID) + sizeof(TransferID) + 2 * sizeof(std::uint64_t) + sizeof(std::byte);

        void ValidateIVSize(std::size_t size) {
            if (size != 0 && size != 16) {
                throw std::invalid_argument("invalid secure msg IV size");
            }
        }

        void AppendUint64(std::vector<std::byte>& output, std::uint64_t value) {
            for (std::size_t i = 8; i > 0; --i) {
                output.push_back(static_cast<std::byte>((value >> ((i - 1) << 3)) & 0xFFu));
            }
        }

        std::uint64_t ReadUint64(std::span<const std::byte> bytes) {
            std::uint64_t result = 0;
            for (const auto byte : bytes) {
                result = (result << 8) | std::to_integer<std::uint64_t>(byte);
            }

            return result;
        }

        std::vector<std::byte> EncodeHeader(const SecureMessageHeader& header) {
            ValidateIVSize(header.iv.size());
            std::vector<std::byte> result;
            result.reserve(kHeaderSize + header.iv.size());
            result.insert(result.end(), header.session_id.begin(), header.session_id.end());
            result.insert(result.end(), header.transfer_id.begin(), header.transfer_id.end());
            AppendUint64(result, header.sequence);
            AppendUint64(result, header.ciphertext_size);
            result.push_back(static_cast<std::byte>(header.iv.size()));
            result.insert(result.end(), header.iv.begin(), header.iv.end());

            return result;
        }
    }

    std::vector<std::byte> EncodeSecureMessage(const SecureMessage& msg) {
        auto result = EncodeHeader(msg.header);

        return result;
    }

    SecureMessage DecodeSecureMessage(std::span<const std::byte> data) {
        if (data.size() < kHeaderSize ||
            data.size() > kHeaderSize + 16) {
            throw std::invalid_argument("invalid secure msg size");
        }
        const auto iv_size = std::to_integer<std::size_t>(data[48]);
        ValidateIVSize(iv_size);
        if (data.size() != kHeaderSize + iv_size) {
            throw std::invalid_argument("secure msg size mismatch");
        }

        SecureMessage msg{};
        std::copy_n(data.begin(), 16, msg.header.session_id.begin());
        std::copy_n(data.begin() + 16, 16, msg.header.transfer_id.begin());
        msg.header.sequence = ReadUint64(data.subspan(32, 8));
        msg.header.ciphertext_size = ReadUint64(data.subspan(40, 8));
        const auto iv = data.subspan(kHeaderSize, iv_size);
        msg.header.iv.assign(iv.begin(), iv.end());

        return msg;
    }
}
