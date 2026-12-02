#ifndef CRYPTOGRAPHY_DIFFIE_HELLMAN_HPP
#define CRYPTOGRAPHY_DIFFIE_HELLMAN_HPP

#include <span>
#include <cstddef>
#include <vector>
#include <boost/multiprecision/cpp_int.hpp>

namespace crypto {
    enum class Algorithm {
        RC6 = 0,
        Camellia = 1,
    };

    class DiffieHellman final {
    public:
        using BigInt = boost::multiprecision::cpp_int;

        struct KeyPair {
            BigInt public_key;
            BigInt private_key;
        };

        DiffieHellman() = delete;

        [[nodiscard]]
        static KeyPair GenerateKeyPair();

        [[nodiscard]]
        static BigInt CalcSharedSecret(const BigInt& private_key, const BigInt& peer_public_key);

        [[nodiscard]]
        static std::vector<std::byte> Encode(const BigInt& number);
        [[nodiscard]]
        static BigInt Decode(std::span<const std::byte> data);

        [[nodiscard]]
        static std::vector<std::byte> GetKey(
            const BigInt& shared_secret,
            Algorithm algorithm,
            std::size_t key_size,
            std::span<const std::byte> salt
        );

    private:
        static constexpr std::size_t kModSizeInBytes = 256;

        [[nodiscard]]
        static const BigInt& Mod();
    };

    [[nodiscard]]
    std::vector<std::byte> GenerateRandomBytes(std::size_t size);
}

#endif //CRYPTOGRAPHY_DIFFIE_HELLMAN_HPP
