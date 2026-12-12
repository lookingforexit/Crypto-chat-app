#include <gtest/gtest.h>
#include "crypto/diffie_hellman.hpp"
#include "dh_vectors.hpp"
#include "crypto/rc6.hpp"
#include "crypto/camellia.hpp"
#include "crypto/context.hpp"
#include <algorithm>
#include <array>
#include <future>
#include <limits>
#include <memory>
#include <stdexcept>
#include <tuple>

namespace {
using DH = crypto::DiffieHellman;
using BigInt = DH::BigInt;
using Bytes = std::vector<std::byte>;
const BigInt& Modulus() { static const BigInt p(dh_vectors::modulus); return p; }
TEST(DiffieHellman, IndependentLargeKnownAnswer) {
    EXPECT_EQ(DH::CalcSharedSecret(BigInt(dh_vectors::private_a), BigInt(dh_vectors::public_b)), BigInt(dh_vectors::secret));
    EXPECT_EQ(DH::CalcSharedSecret(BigInt(dh_vectors::private_b), BigInt(dh_vectors::public_a)), BigInt(dh_vectors::secret));
}
TEST(DiffieHellman, SmallKnownAnswer) {
    EXPECT_EQ(DH::CalcSharedSecret(2, 8), 64);
    EXPECT_EQ(DH::CalcSharedSecret(3, 4), 64);
}
TEST(DiffieHellman, RejectsInvalidPrivateKeys) {
    const BigInt q = (Modulus() - 1) >> 1;
    for (const BigInt& x : std::vector<BigInt>{-1, 0, 1, q, q + 1, Modulus()}) {
        SCOPED_TRACE(x.str());
        EXPECT_THROW((void)DH::CalcSharedSecret(x, 4), std::invalid_argument);
    }
    // Largest allowed private exponent remains valid.
    EXPECT_EQ(DH::CalcSharedSecret(q - 1, 4), DH::CalcSharedSecret(2, (Modulus() + 1) / 2));
}
TEST(DiffieHellman, RejectsPublicBoundsAndNonSubgroupElement) {
    for (const BigInt& y : std::vector<BigInt>{-1, 0, 1, Modulus() - 1, Modulus(), Modulus() + 1}) {
        SCOPED_TRACE(y.str());
        EXPECT_THROW((void)DH::CalcSharedSecret(2, y), std::invalid_argument);
    }
    // For this safe-prime group -2 is in range but outside the order-q subgroup.
    EXPECT_THROW((void)DH::CalcSharedSecret(2, Modulus() - 2), std::invalid_argument);
}
class DhEncoding : public testing::TestWithParam<unsigned> {};
TEST_P(DhEncoding, EveryBytePositionPreservesBigEndianValue) {
    const unsigned index = GetParam();
    Bytes expected(256);
    expected[index] = std::byte{0x81};
    const BigInt value = BigInt{0x81} << ((255 - index) * 8);
    EXPECT_EQ(DH::Encode(value), expected);
    EXPECT_EQ(DH::Decode(expected), value);
}
INSTANTIATE_TEST_SUITE_P(BytePositions, DhEncoding, testing::Range(0u, 256u));
TEST(DhEncoding, ZeroAndFieldBoundary) {
    EXPECT_EQ(DH::Encode(0), Bytes(256));
    EXPECT_EQ(DH::Decode(Bytes(256)), 0);
    EXPECT_EQ(DH::Decode(DH::Encode(Modulus() - 1)), Modulus() - 1);
    EXPECT_THROW((void)DH::Encode(-1), std::invalid_argument);
    EXPECT_THROW((void)DH::Encode(Modulus()), std::invalid_argument);
    EXPECT_THROW((void)DH::Encode(BigInt{1} << 2048), std::invalid_argument);
    auto encoded_mod = DH::Encode(Modulus() - 1);
    encoded_mod.back() |= std::byte{1};
    EXPECT_THROW((void)DH::Decode(encoded_mod), std::invalid_argument);
    EXPECT_THROW((void)DH::Decode(Bytes(256, std::byte{0xff})), std::invalid_argument);
}
class DhDecodeSize : public testing::TestWithParam<std::size_t> {};
TEST_P(DhDecodeSize, RejectsWrongLength) {
    EXPECT_THROW((void)DH::Decode(Bytes(GetParam())), std::invalid_argument);
}
INSTANTIATE_TEST_SUITE_P(Invalid, DhDecodeSize, testing::Values(
    std::size_t{0}, std::size_t{1}, std::size_t{32}, std::size_t{255}, std::size_t{257}, std::size_t{512}));
TEST(DhEncoding, UnalignedInputAndCallerOwnership) {
    const auto encoded = DH::Encode(BigInt(dh_vectors::public_a));
    auto storage = encoded;
    storage.insert(storage.begin(), std::byte{0xff}); storage.push_back(std::byte{0xff});
    const auto before = storage;
    EXPECT_EQ(DH::Decode(std::span(storage).subspan(1, 256)), BigInt(dh_vectors::public_a));
    EXPECT_EQ(storage, before);
}
TEST(DiffieHellman, GeneratedPairsHaveValidPublicValuesAndSharedSecrets) {
    for (int i = 0; i < 3; ++i) {
        const auto a = DH::GenerateKeyPair(), b = DH::GenerateKeyPair();
        EXPECT_GE(a.private_key, 2); EXPECT_LT(a.private_key, (Modulus() - 1) >> 1);
        EXPECT_GE(a.public_key, 2); EXPECT_LE(a.public_key, Modulus() - 2);
        // Independent Boost arithmetic verifies the generator's public value.
        const BigInt expected = boost::multiprecision::powm(BigInt{2}, a.private_key, Modulus());
        EXPECT_EQ(a.public_key, expected);
        EXPECT_EQ(DH::CalcSharedSecret(a.private_key, DH::Decode(DH::Encode(b.public_key))),
                  DH::CalcSharedSecret(b.private_key, DH::Decode(DH::Encode(a.public_key))));
    }
}
TEST(DhKeyDerivation, RejectsInvalidArguments) {
    for (const BigInt& secret : std::vector<BigInt>{-1, 0, 1, Modulus(), Modulus() + 1})
        EXPECT_THROW((void)DH::GetKey(secret, crypto::Algorithm::RC6, 32, {}), std::invalid_argument);
    for (auto size : {0u, 1u, 15u, 17u, 23u, 25u, 31u, 33u})
        EXPECT_THROW((void)DH::GetKey(64, crypto::Algorithm::RC6, size, {}), std::invalid_argument);
    for (int algorithm : {-1, 2, 99})
        EXPECT_THROW((void)DH::GetKey(64, static_cast<crypto::Algorithm>(algorithm), 32, {}), std::invalid_argument);
}
TEST(DhKeyDerivation, TruncatesDigestAndDependsOnSecretAndSalt) {
    const Bytes salt(32, std::byte{3});
    std::vector<Bytes> keys;
    for (auto alg : {crypto::Algorithm::RC6, crypto::Algorithm::Camellia}) {
        for (auto size : {16u, 24u, 32u}) {
            auto key = DH::GetKey(64, alg, size, salt);
            EXPECT_EQ(key.size(), size);
            EXPECT_EQ(key, DH::GetKey(64, alg, size, salt));
            EXPECT_NE(key, DH::GetKey(64, alg, size, {}));
            EXPECT_NE(key, DH::GetKey(65, alg, size, salt));
            for (const auto& previous : keys) {
                const auto n = std::min(previous.size(), key.size());
                EXPECT_TRUE(std::equal(previous.begin(), previous.begin() + static_cast<std::ptrdiff_t>(n), key.begin()));
            }
            keys.push_back(std::move(key));
        }
    }
}
class RandomBytes : public testing::TestWithParam<std::size_t> {};
TEST_P(RandomBytes, ReturnsRequestedSizeAcrossSystemCallChunks) {
    EXPECT_EQ(crypto::GenerateRandomBytes(GetParam()).size(), GetParam());
}
INSTANTIATE_TEST_SUITE_P(Sizes, RandomBytes, testing::Values(
    std::size_t{0}, std::size_t{1}, std::size_t{16}, std::size_t{24}, std::size_t{32},
    std::size_t{255}, std::size_t{256}, std::size_t{257}, std::size_t{512}, std::size_t{4097}));
// No probabilistic assertions about entropy or uniqueness: these are not RNG quality tests.
class DhCipherIntegration : public testing::TestWithParam<std::tuple<int, unsigned, int>> {};
TEST_P(DhCipherIntegration, ExchangeDeriveEncryptAndDecrypt) {
    const auto [algorithm, key_size, mode_id] = GetParam();
    const auto alg = static_cast<crypto::Algorithm>(algorithm);
    const auto mode = static_cast<crypto::modes::CipherMode>(mode_id);
    const auto secret_a = DH::CalcSharedSecret(BigInt(dh_vectors::private_a), BigInt(dh_vectors::public_b));
    const auto secret_b = DH::CalcSharedSecret(BigInt(dh_vectors::private_b), BigInt(dh_vectors::public_a));
    const Bytes salt(32, std::byte{7});
    const auto key_a = DH::GetKey(secret_a, alg, key_size, salt);
    const auto key_b = DH::GetKey(secret_b, alg, key_size, salt);
    ASSERT_EQ(key_a, key_b);
    auto make_cipher = [algorithm]() -> std::unique_ptr<crypto::cipher::SymmetricCipher> {
        if (algorithm == 0) return std::make_unique<crypto::cipher::RC6>();
        return std::make_unique<crypto::cipher::Camellia>();
    };
    const Bytes iv(mode == crypto::modes::CipherMode::ECB ? 0 : 16, std::byte{5});
    crypto::context::SymmetricCipherContext sender(make_cipher(), key_a, mode, crypto::padding::PaddingMode::PKCS7, iv);
    crypto::context::SymmetricCipherContext receiver(make_cipher(), key_b, mode, crypto::padding::PaddingMode::PKCS7, iv);
    for (auto size : {0u, 1u, 15u, 16u, 17u, 63u, 64u, 65u, 1025u}) {
        SCOPED_TRACE(size);
        Bytes message(size);
        for (std::size_t i = 0; i < size; ++i) message[i] = static_cast<std::byte>(i & 255);
        const auto encrypted = sender.EncryptAsync(message).get();
        EXPECT_EQ(receiver.DecryptAsync(encrypted).get(), message);
    }
}
INSTANTIATE_TEST_SUITE_P(AlgorithmsKeysModes, DhCipherIntegration,
    testing::Combine(testing::Values(0, 1), testing::Values(16u, 24u, 32u), testing::Range(0, 7)));
}
