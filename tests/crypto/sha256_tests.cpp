#include <gtest/gtest.h>
#include <QCryptographicHash>
#include <algorithm>
#include <future>
#include <limits>
#include <string>
#include <string_view>
#include <stdexcept>
#include <tuple>
#include <vector>
#include "sha256_vectors.hpp"

namespace {
using Bytes = QByteArray;
Bytes Pattern(std::size_t size) {
    Bytes result(static_cast<qsizetype>(size), '\0');
    for (std::size_t i = 0; i < size; ++i)
        result[i] = static_cast<char>((i * 37 + 11) & 255);
    return result;
}
std::string Hex(QByteArrayView bytes) {
    std::string result;
    for (auto b : bytes) {
        auto v = static_cast<unsigned char>(b);
        result += "0123456789abcdef"[v >> 4];
        result += "0123456789abcdef"[v & 15];
    }
    return result;
}
QByteArrayView AsBytes(std::string_view s) {
    return {s.data(), static_cast<qsizetype>(s.size())};
}
class Sha256Vectors : public testing::TestWithParam<std::size_t> {};
TEST_P(Sha256Vectors, IndependentAnswerAndUnalignedInput) {
    const auto& v = crypto_test_vectors::hashes.at(GetParam());
    auto input = Pattern(v.size);
    const auto original = input;
    EXPECT_EQ(Hex(QCryptographicHash::hash(input, QCryptographicHash::Sha256)), v.expected);
    EXPECT_EQ(input, original);
    input.prepend(static_cast<char>(0xff));
    input.append(static_cast<char>(0xff));
    EXPECT_EQ(Hex(QCryptographicHash::hash(QByteArrayView(input).sliced(1, static_cast<qsizetype>(v.size)), QCryptographicHash::Sha256)), v.expected);
}
INSTANTIATE_TEST_SUITE_P(Boundaries, Sha256Vectors,
    testing::Range(std::size_t{0}, crypto_test_vectors::hashes.size()));
TEST(Sha256, StandardMessages) {
    EXPECT_EQ(Hex(QCryptographicHash::hash({}, QCryptographicHash::Sha256)), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_EQ(Hex(QCryptographicHash::hash(AsBytes("abc"), QCryptographicHash::Sha256)), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_EQ(Hex(QCryptographicHash::hash(AsBytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), QCryptographicHash::Sha256)), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    const std::string million(1'000'000, 'a');
    EXPECT_EQ(Hex(QCryptographicHash::hash(AsBytes(million), QCryptographicHash::Sha256)), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}
TEST(Sha256, ConcurrentCallsHaveNoSharedMutableState) {
    std::vector<std::future<bool>> jobs;
    for (std::size_t i = 0; i < 8; ++i) {
        jobs.push_back(std::async(std::launch::async, [i] {
            const auto data = Pattern(55 + i);
            const auto hash = QCryptographicHash::hash(data, QCryptographicHash::Sha256);
            for (int j = 0; j < 25; ++j)
                if (hash != QCryptographicHash::hash(data, QCryptographicHash::Sha256)) return false;
            return true;
        }));
    }
    for (auto& job : jobs) EXPECT_TRUE(job.get());
}
}

TEST(StreamingSha256, IndependentVectorsAcrossChunkBoundaries) {
    for (const auto& v : crypto_test_vectors::hashes) {
        const auto input = Pattern(v.size);
        for (const std::size_t step : {1u, 7u, 55u, 56u, 63u, 64u, 65u, 4096u}) {
            SCOPED_TRACE(testing::Message() << "size=" << v.size << " step=" << step);
            QCryptographicHash context(QCryptographicHash::Sha256);
            context.addData(QByteArrayView{});
            for (std::size_t offset = 0; offset < input.size();) {
                const auto count = std::min(step, static_cast<std::size_t>(input.size()) - offset);
                context.addData(QByteArrayView(input).sliced(static_cast<qsizetype>(offset), static_cast<qsizetype>(count)));
                context.addData(QByteArrayView{});
                offset += count;
            }
            EXPECT_EQ(Hex(context.result()), v.expected);
            EXPECT_EQ(Hex(context.result()), v.expected);
        }
    }
}

TEST(StreamingSha256, ResultDoesNotConsumeState) {
    QCryptographicHash context(QCryptographicHash::Sha256);
    context.addData(AsBytes("a"));
    EXPECT_EQ(context.result(), QCryptographicHash::hash(AsBytes("a"), QCryptographicHash::Sha256));
    context.addData(AsBytes("bc"));
    EXPECT_EQ(Hex(context.result()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST(StreamingSha256, MillionBytesWithReusedBuffer) {
    const QByteArray buffer(1000, 'a');
    QCryptographicHash context(QCryptographicHash::Sha256);
    for (int i = 0; i < 1000; ++i) {
        context.addData(buffer);
    }
    EXPECT_EQ(Hex(context.result()),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}
