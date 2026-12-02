#include "crypto/diffie_hellman.hpp"

#include <stdexcept>
#include <boost/multiprecision/cpp_int.hpp>
#include <sys/random.h>
#include "crypto/key_derivation.hpp"

namespace crypto {
    namespace {
        using BigInt = boost::multiprecision::cpp_int;

        BigInt PowMod(BigInt base, BigInt exp, const BigInt &mod) {
            if (mod <= 0 || exp < 0) {
                throw std::invalid_argument("invalid mod or exp");
            }

            if (mod == 1) {
                return 0;
            }

            base %= mod;
            if (base < 0) {
                base += mod;
            }

            BigInt result = 1;
            while (exp > 0) {
                if ((exp & 1) != 0) {
                    result = result * base % mod;
                }

                exp >>= 1;
                base = base * base % mod;
            }

            return result;
        }
    }

    std::vector<std::byte> GenerateRandomBytes(std::size_t size) {
        std::vector<std::byte> bytes(size);

        std::size_t offset = 0;

        while (offset < bytes.size()) {
            const auto chunk_size = std::min<std::size_t>(bytes.size() - offset, 256);

            const auto received = getrandom(
                bytes.data() + offset,
                chunk_size,
                0
            );

            if (received < 0) {
                const int error = errno;

                if (error == EINTR) {
                    continue;
                }

                throw std::system_error(
                    error,
                    std::generic_category(),
                    "getrandom failed"
                );
            }

            if (received == 0) {
                throw std::runtime_error("getrandom returned no data");
            }

            offset += static_cast<std::size_t>(received);
        }

        return bytes;
    }

    const DiffieHellman::BigInt& DiffieHellman::Mod() {
        // RFC 3526
        static const BigInt mod{
            "0x"
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
            "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
            "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
            "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
        };

        return mod;
    }

    DiffieHellman::KeyPair DiffieHellman::GenerateKeyPair() {
        BigInt private_key;

        do {
            private_key = 0;

            for (const auto byte: GenerateRandomBytes(32)) {
                private_key <<= 8;
                private_key += std::to_integer<unsigned int>(byte);
            }
        } while (private_key < 2);

        // public_key = g^private_key mod mod = 2^private_key mod mod (gen group = 2)
        const BigInt public_key = PowMod(BigInt{2}, private_key, Mod());

        return {.public_key = public_key, .private_key = private_key};
    }

    DiffieHellman::BigInt DiffieHellman::CalcSharedSecret(const BigInt &private_key, const BigInt &peer_public_key) {
        // in RFC 3526 swapping complete in subgroup with order (mod - 1) >> 1
        const auto& mod = Mod();
        const BigInt order = (mod - 1) >> 1;

        if (private_key < 2 || private_key >= order) {
            throw std::invalid_argument("invalid private_key");
        }

        if (peer_public_key < 2 || peer_public_key > mod - 2) {
            throw std::invalid_argument("invalid peer_public_key");
        }

        if (PowMod(peer_public_key, order, mod) != 1) {
            throw std::invalid_argument("peer_public_key isnt belong to subgroup");
        }

        return PowMod(peer_public_key, private_key, mod);
    }

    std::vector<std::byte> DiffieHellman::Encode(const BigInt &number) {
        if (number < 0 || number >= Mod()) {
            throw std::invalid_argument("number isnt belong to field");
        }

        BigInt remainder = number;
        std::vector<std::byte> result(kModSizeInBytes);

        for (std::size_t i = kModSizeInBytes; i != 0; --i) {
            const BigInt byte = remainder & 0xFF;

            result[i - 1] = static_cast<std::byte>(byte.convert_to<unsigned int>());

            remainder >>= 8;
        }

        return result;
    }

    DiffieHellman::BigInt DiffieHellman::Decode(std::span<const std::byte> data) {
        if (data.size() != kModSizeInBytes) {
            throw std::invalid_argument("invalid number size");
        }

        BigInt result{0};

        for (const auto byte: data) {
            result <<= 8;
            result += std::to_integer<unsigned int>(byte);
        }

        if (result >= Mod()) {
            throw std::invalid_argument("number isnt belong to field");
        }

        return result;
    }

    std::vector<std::byte> DiffieHellman::GetKey(
        const BigInt &shared_secret,
        Algorithm algorithm,
        std::size_t key_size,
        std::span<const std::byte> salt
    ) {
        if (shared_secret < 2 || shared_secret >= Mod()) {
            throw std::invalid_argument("invalid shared_secret");
        }
        if (key_size != 16 && key_size != 24 && key_size != 32) {
            throw std::invalid_argument("invalid key_size");
        }

        std::string info{"CryptoChat/"};

        switch (algorithm) {
            case Algorithm::RC6:
                info += "RC6";
                break;
            case Algorithm::Camellia:
                info += "Camellia";
                break;
            default:
                throw std::invalid_argument("invalid algorithm");
        }

        info += std::to_string(key_size << 3);

        const auto secret_bytes = Encode(shared_secret);
        const auto info_bytes = std::as_bytes(std::span<const char>{info.data(), info.size()});

        return DeriveKey(secret_bytes, salt, info_bytes, key_size);
    }
}
