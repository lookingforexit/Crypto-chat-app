#include <gtest/gtest.h>
#include "crypto/sha256.hpp"
#include "crypto/key_derivation.hpp"
#include "hash_kdf_vectors.hpp"
#include <algorithm>
#include <future>
#include <limits>
#include <string>
#include <string_view>
#include <stdexcept>
#include <tuple>
#include <vector>

namespace {
using Bytes = std::vector<std::byte>;
Bytes Pattern(std::size_t size) {
    Bytes result(size);
    for (std::size_t i = 0; i < size; ++i)
        result[i] = static_cast<std::byte>((i * 37 + 11) & 255);
    return result;
}
std::string Hex(std::span<const std::byte> bytes) {
    std::string result;
    for (auto b : bytes) {
        auto v = std::to_integer<unsigned>(b);
        result += "0123456789abcdef"[v >> 4];
        result += "0123456789abcdef"[v & 15];
    }
    return result;
}
std::span<const std::byte> AsBytes(std::string_view s) {
    return std::as_bytes(std::span(s.data(), s.size()));
}
class Sha256Vectors : public testing::TestWithParam<std::size_t> {};
TEST_P(Sha256Vectors, IndependentAnswerAndUnalignedInput) {
    const auto& v = crypto_test_vectors::hashes.at(GetParam());
    auto input = Pattern(v.size);
    const auto original = input;
    EXPECT_EQ(Hex(crypto::Sha256(input)), v.expected);
    EXPECT_EQ(input, original);
    input.insert(input.begin(), std::byte{0xff});
    input.push_back(std::byte{0xff});
    EXPECT_EQ(Hex(crypto::Sha256(std::span(input).subspan(1, v.size))), v.expected);
}
INSTANTIATE_TEST_SUITE_P(Boundaries, Sha256Vectors,
    testing::Range(std::size_t{0}, crypto_test_vectors::hashes.size()));
TEST(Sha256, StandardMessages) {
    EXPECT_EQ(Hex(crypto::Sha256({})), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_EQ(Hex(crypto::Sha256(AsBytes("abc"))), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_EQ(Hex(crypto::Sha256(AsBytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    const std::string million(1'000'000, 'a');
    EXPECT_EQ(Hex(crypto::Sha256(AsBytes(million))), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}
class HmacSha256Vectors : public testing::TestWithParam<std::size_t> {};
TEST_P(HmacSha256Vectors, IndependentAnswerAndInputOwnership) {
    const auto& v = crypto_test_vectors::hmacs.at(GetParam());
    const auto key = Pattern(v.key_size), msg = Pattern(v.message_size);
    auto key_copy = key, msg_copy = msg;
    EXPECT_EQ(Hex(crypto::HmacSha256(key_copy, msg_copy)), v.expected);
    EXPECT_EQ(key_copy, key);
    EXPECT_EQ(msg_copy, msg);
}
INSTANTIATE_TEST_SUITE_P(Boundaries, HmacSha256Vectors,
    testing::Range(std::size_t{0}, crypto_test_vectors::hmacs.size()));
// RFC 4231 sections 4.2 and 4.6.
TEST(HmacSha256, Rfc4231ShortAndLongKeys) {
    EXPECT_EQ(Hex(crypto::HmacSha256(Bytes(20, std::byte{0x0b}), AsBytes("Hi There"))),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    EXPECT_EQ(Hex(crypto::HmacSha256(Bytes(131, std::byte{0xaa}), AsBytes("Test Using Larger Than Block-Size Key - Hash Key First"))),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
}
class HkdfVectors : public testing::TestWithParam<std::tuple<std::size_t, std::size_t>> {};
TEST_P(HkdfVectors, IndependentAnswerAndInputOwnership) {
    const auto [index, size] = GetParam();
    const auto& v = crypto_test_vectors::kdfs.at(index);
    auto secret = Pattern(v.secret_size), salt = Pattern(v.salt_size), info = Pattern(v.info_size);
    const auto original_secret = secret, original_salt = salt, original_info = info;
    const auto key = crypto::DeriveKey(secret, salt, info, size);
    EXPECT_EQ(key.size(), size);
    EXPECT_EQ(Hex(key), v.expected.substr(0, size * 2));
    EXPECT_EQ(secret, original_secret);
    EXPECT_EQ(salt, original_salt);
    EXPECT_EQ(info, original_info);
}
INSTANTIATE_TEST_SUITE_P(Boundaries, HkdfVectors, testing::Combine(
    testing::Range(std::size_t{0}, crypto_test_vectors::kdfs.size()),
    testing::Values(std::size_t{16}, std::size_t{24}, std::size_t{32})));
// RFC 5869 A.1 and A.3: this API returns at most the first 32 bytes.
TEST(Hkdf, Rfc5869AnswersIncludingEmptySalt) {
    const Bytes secret(22, std::byte{0x0b});
    Bytes salt(13), info(10);
    for (unsigned i = 0; i < salt.size(); ++i) salt[i] = static_cast<std::byte>(i);
    for (unsigned i = 0; i < info.size(); ++i) info[i] = static_cast<std::byte>(0xf0u + i);
    EXPECT_EQ(Hex(crypto::DeriveKey(secret, salt, info, 32)),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf");
    EXPECT_EQ(Hex(crypto::DeriveKey(secret, {}, {}, 32)),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d");
}
class HkdfInvalidSize : public testing::TestWithParam<std::size_t> {};
TEST_P(HkdfInvalidSize, RejectsUnsupportedSize) {
    EXPECT_THROW((void)crypto::DeriveKey(Pattern(32), {}, {}, GetParam()), std::invalid_argument);
}
INSTANTIATE_TEST_SUITE_P(Invalid, HkdfInvalidSize, testing::Values(
    std::size_t{0}, std::size_t{1}, std::size_t{15}, std::size_t{17}, std::size_t{23},
    std::size_t{25}, std::size_t{31}, std::size_t{33}, std::size_t{8160},
    std::numeric_limits<std::size_t>::max()));
TEST(Hkdf, RejectsEmptySecret) {
    for (auto size : {16u, 24u, 32u})
        EXPECT_THROW((void)crypto::DeriveKey({}, Pattern(32), Pattern(8), size), std::invalid_argument);
}
TEST(Hkdf, EmptySaltEqualsExplicitZeros) {
    for (auto size : {16u, 24u, 32u})
        EXPECT_EQ(crypto::DeriveKey(Pattern(256), {}, Pattern(64), size),
                  crypto::DeriveKey(Pattern(256), Bytes(32), Pattern(64), size));
}
TEST(Hkdf, SecretSaltAndInfoAffectOutput) {
    auto secret = Pattern(256), salt = Pattern(32), info = Pattern(12);
    const auto original = crypto::DeriveKey(secret, salt, info, 32);
    secret[0] ^= std::byte{1};
    EXPECT_NE(crypto::DeriveKey(secret, salt, info, 32), original);
    secret[0] ^= std::byte{1}; salt[0] ^= std::byte{1};
    EXPECT_NE(crypto::DeriveKey(secret, salt, info, 32), original);
    salt[0] ^= std::byte{1}; info[0] ^= std::byte{1};
    EXPECT_NE(crypto::DeriveKey(secret, salt, info, 32), original);
}
TEST(HashAndKdf, ConcurrentCallsHaveNoSharedMutableState) {
    std::vector<std::future<bool>> jobs;
    for (std::size_t i = 0; i < 8; ++i) {
        jobs.push_back(std::async(std::launch::async, [i] {
            const auto data = Pattern(55 + i), salt = Pattern(i);
            const auto hash = crypto::Sha256(data);
            const auto mac = crypto::HmacSha256(salt, data);
            const auto key = crypto::DeriveKey(data, salt, {}, 32);
            for (int j = 0; j < 25; ++j)
                if (hash != crypto::Sha256(data) || mac != crypto::HmacSha256(salt, data) ||
                    key != crypto::DeriveKey(data, salt, {}, 32)) return false;
            return true;
        }));
    }
    for (auto& job : jobs) EXPECT_TRUE(job.get());
}
}

// Chunk boundaries must not affect SHA-256 or HMAC. Expected values are
// independent fixtures, rather than results from our one-shot wrappers.
TEST(StreamingSha256, IndependentVectorsAcrossChunkBoundaries) {
    for (const auto& v : crypto_test_vectors::hashes) {
        const auto input = Pattern(v.size);
        for (const std::size_t step : {1u, 7u, 55u, 56u, 63u, 64u, 65u, 4096u}) {
            SCOPED_TRACE(testing::Message() << "size=" << v.size << " step=" << step);
            crypto::Sha256Context context;
            context.Update({});
            for (std::size_t offset = 0; offset < input.size();) {
                const auto count = std::min(step, input.size() - offset);
                context.Update(std::span(input).subspan(offset, count));
                context.Update({});
                offset += count;
            }
            EXPECT_EQ(Hex(context.Finalize()), v.expected);
            EXPECT_EQ(Hex(context.Finalize()), v.expected);
        }
    }
}

TEST(StreamingHmacSha256,IndependentVectorsAcrossChunkBoundaries) {
    for (const auto& v : crypto_test_vectors::hmacs) {
        auto key = Pattern(v.key_size);
        const auto input = Pattern(v.message_size);
        for (const std::size_t step : {1u, 7u, 55u, 64u, 65u, 4096u}) {
            SCOPED_TRACE(testing::Message() << "key=" << v.key_size
                << " size=" << v.message_size << " step=" << step);
            crypto::HmacSha256Context context(key);
            context.Update({});
            for (std::size_t offset = 0; offset < input.size();) {
                const auto count = std::min(step, input.size() - offset);
                context.Update(std::span(input).subspan(offset, count));
                context.Update({});
                offset += count;
            }
            EXPECT_EQ(Hex(context.Finalize()), v.expected);
            EXPECT_EQ(Hex(context.Finalize()), v.expected);
        }
    }
}

TEST(StreamingSha256, FinalizeDoesNotConsumeState) {
    crypto::Sha256Context context;
    context.Update(AsBytes("a"));
    EXPECT_EQ(context.Finalize(), crypto::Sha256(AsBytes("a")));
    context.Update(AsBytes("bc"));
    EXPECT_EQ(Hex(context.Finalize()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST(StreamingHmacSha256, OwnsKeyAndFinalizeDoesNotConsumeState) {
    auto key = Pattern(131);
    const auto original = key;
    crypto::HmacSha256Context context(key);
    std::fill(key.begin(), key.end(), std::byte{});
    context.Update(AsBytes("a"));
    EXPECT_EQ(context.Finalize(), crypto::HmacSha256(original, AsBytes("a")));
    context.Update(AsBytes("bc"));
    EXPECT_EQ(context.Finalize(), crypto::HmacSha256(original, AsBytes("abc")));
}

TEST(StreamingSha256, MillionBytesWithReusedBuffer) {
    std::array<std::byte, 1000> buffer;
    buffer.fill(std::byte{'a'});
    crypto::Sha256Context context;
    for (int i = 0; i < 1000; ++i) {
        context.Update(buffer);
    }
    EXPECT_EQ(Hex(context.Finalize()),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}
