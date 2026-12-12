#include <gtest/gtest.h>
#include "crypto/sha256.hpp"
#include "sha256_vectors.hpp"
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
TEST(Sha256, ConcurrentCallsHaveNoSharedMutableState) {
    std::vector<std::future<bool>> jobs;
    for (std::size_t i = 0; i < 8; ++i) {
        jobs.push_back(std::async(std::launch::async, [i] {
            const auto data = Pattern(55 + i);
            const auto hash = crypto::Sha256(data);
            for (int j = 0; j < 25; ++j)
                if (hash != crypto::Sha256(data)) return false;
            return true;
        }));
    }
    for (auto& job : jobs) EXPECT_TRUE(job.get());
}
}

// Chunk boundaries must not affect SHA-256. Expected values are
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

TEST(StreamingSha256, FinalizeDoesNotConsumeState) {
    crypto::Sha256Context context;
    context.Update(AsBytes("a"));
    EXPECT_EQ(context.Finalize(), crypto::Sha256(AsBytes("a")));
    context.Update(AsBytes("bc"));
    EXPECT_EQ(Hex(context.Finalize()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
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
