#include "protocol/key_exchange.hpp"

namespace protocol {
    namespace {
        inline constexpr std::size_t kHeaderSize = 5*  sizeof(std::byte);
        inline constexpr std::size_t kPublicKeySize = 256;
        inline constexpr std::size_t kSaltSize = 32;

        inline constexpr std::size_t kMsgSize = kHeaderSize + kPublicKeySize + kSaltSize;

        void ValidateMsgType(KeyExchangeType type) {
            switch (type) {
                case KeyExchangeType::Request:
                case KeyExchangeType::Response:
                    return;
                default:
                    throw std::invalid_argument("invalid msg type");
            }
        }
    }

    void ValidateSessionParameters(const SessionParams& params) {
        switch (params.algorithm) {
            case crypto::Algorithm::RC6:
            case crypto::Algorithm::Camellia:
                break;
            default:
                throw std::invalid_argument("invalid algorithm");
        }

        if (params.key_size != 16 && params.key_size != 24 && params.key_size != 32) {
            throw std::invalid_argument("invalid key size");
        }

        switch (params.cipher_mode) {
            case crypto::modes::CipherMode::ECB:
            case crypto::modes::CipherMode::CBC:
            case crypto::modes::CipherMode::PCBC:
            case crypto::modes::CipherMode::CFB:
            case crypto::modes::CipherMode::OFB:
            case crypto::modes::CipherMode::CTR:
            case crypto::modes::CipherMode::RandomDelta:
                break;
            default:
                throw std::invalid_argument("invalid cipher mode");
        }

        if (const auto padding_i = static_cast<std::uint32_t>(params.padding_mode); padding_i > 3) {
            throw std::invalid_argument("invalid padding mode");
        }
    }

    std::vector<std::byte> EncodeKeyExchange(const KeyExchangeMsg& msg) {
        ValidateSessionParameters(msg.session_params);
        ValidateMsgType(msg.type);

        const auto public_key = crypto::DiffieHellman::Encode(msg.public_key);

        std::vector<std::byte> result;
        result.reserve(kMsgSize);

        result.push_back(static_cast<std::byte>(msg.type));

        result.push_back(static_cast<std::byte>(msg.session_params.algorithm));
        result.push_back(static_cast<std::byte>(msg.session_params.key_size));
        result.push_back(static_cast<std::byte>(msg.session_params.cipher_mode));
        result.push_back(static_cast<std::byte>(msg.session_params.padding_mode));

        result.insert(result.end(), public_key.begin(), public_key.end());
        result.insert(result.end(), msg.salt.begin(), msg.salt.end());

        return result;
    }

    KeyExchangeMsg DecodeKeyExchange(std::span<const std::byte> data) {
        if (data.size() != kMsgSize) {
            throw std::invalid_argument("invalid msg size");
        }

        KeyExchangeMsg msg;

        msg.type = static_cast<KeyExchangeType>(data[0]);
        ValidateMsgType(msg.type);

        msg.session_params.algorithm = static_cast<crypto::Algorithm>(data[1]);
        msg.session_params.key_size = static_cast<std::size_t>(data[2]);
        msg.session_params.cipher_mode = static_cast<crypto::modes::CipherMode>(data[3]);
        msg.session_params.padding_mode = static_cast<crypto::padding::PaddingMode>(data[4]);
        ValidateSessionParameters(msg.session_params);

        const auto public_key_bytes = data.subspan(kHeaderSize, kPublicKeySize);
        msg.public_key = crypto::DiffieHellman::Decode(public_key_bytes);

        const auto salt_bytes = data.subspan(kHeaderSize + kPublicKeySize, kSaltSize);
        std::ranges::copy(salt_bytes, msg.salt.begin());

        return msg;
    }
}
