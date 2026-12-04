#ifndef CRYPTOCHAT_KEY_EXCHANGE_HPP
#define CRYPTOCHAT_KEY_EXCHANGE_HPP
#include <cstdint>

#include "crypto/diffie_hellman.hpp"
#include "crypto/modes.hpp"


namespace protocol {
    enum class KeyExchangeType : std::uint8_t {
        Request = 0,
        Response = 1,
    };

    typedef struct {
        crypto::Algorithm algorithm;
        std::size_t key_size;
        crypto::modes::CipherMode cipher_mode;
        crypto::padding::PaddingMode padding_mode;
    } SessionParams;

    typedef struct {
        KeyExchangeType type;
        SessionParams session_params;
        crypto::DiffieHellman::BigInt public_key;
        std::array<std::byte, 32> salt;
    } KeyExchangeMsg;

    void ValidateSessionParameters(const SessionParams& params);

    [[nodiscard]]
    std::vector<std::byte> EncodeKeyExchange(const KeyExchangeMsg& msg);

    [[nodiscard]]
    KeyExchangeMsg DecodeKeyExchange(std::span<const std::byte> data);
}

#endif //CRYPTOCHAT_KEY_EXCHANGE_HPP
