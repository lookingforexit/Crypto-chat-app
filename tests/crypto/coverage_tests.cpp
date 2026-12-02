#include <gtest/gtest.h>
#include <tuple>
#include "crypto/rc6.hpp"
#include "crypto/camellia.hpp"
#include "crypto/modes.hpp"
#include "crypto/padding.hpp"
#include "crypto/context.hpp"
#include <algorithm>
#include <array>
#include <future>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

namespace {

using Bytes = std::vector<std::byte>;
using PM = crypto::padding::PaddingMode;
using CM = crypto::modes::CipherMode;
using Context = crypto::context::SymmetricCipherContext;
void Check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}
template<class E, class F> void Throws(F f) {
    try { f(); } catch (const E&) { return; }
    throw std::runtime_error("expected exception missing");
}
Bytes Data(std::size_t size, unsigned seed = 13) {
    Bytes result(size);
    for (std::size_t i = 0; i < size; ++i)
        result[i] = static_cast<std::byte>((i * 73 + seed) & 255U);
    return result;
}
Bytes Xor(Bytes a, const Bytes& b) {
    Check(a.size() == b.size(), "reference xor length");
    for (std::size_t i = 0; i < a.size(); ++i) a[i] ^= b[i];
    return a;
}
// Independent sequential reference: advance the counter by repeated
// big-endian addition, unlike production's index-based calculation.
void Add(Bytes& value, const Bytes& increment) {
    unsigned carry = 0;
    for (std::size_t i = value.size(); i > 0; --i) {
        const unsigned sum = std::to_integer<unsigned>(value[i-1])
                           + std::to_integer<unsigned>(increment[i-1]) + carry;
        value[i-1] = static_cast<std::byte>(sum & 255U);
        carry = sum >> 8;
    }
}
Bytes Reference(crypto::cipher::SymmetricCipher& cipher, const Bytes& plain, CM mode, Bytes iv) {
    Bytes padded = plain;
    const auto n = 16 - padded.size() % 16;
    padded.insert(padded.end(), n, static_cast<std::byte>(n));
    Bytes output, feedback = iv, counter = iv, step(16);
    step.back() = std::byte{1};
    if (mode == CM::RandomDelta) {
        std::fill(step.begin(), step.end(), std::byte{0});
        std::copy(iv.begin() + 8, iv.end(), step.begin() + 8);
    }
    for (std::size_t pos = 0; pos < padded.size(); pos += 16) {
        Bytes block(padded.begin()+pos, padded.begin()+pos+16), encrypted;
        switch (mode) {
            case CM::ECB: encrypted = cipher.EncryptBlock(block); break;
            case CM::CBC:
                encrypted = cipher.EncryptBlock(Xor(block, feedback)); feedback = encrypted; break;
            case CM::PCBC:
                encrypted = cipher.EncryptBlock(Xor(block, feedback)); feedback = Xor(block, encrypted); break;
            case CM::CFB:
                encrypted = Xor(block, cipher.EncryptBlock(feedback)); feedback = encrypted; break;
            case CM::OFB:
                feedback = cipher.EncryptBlock(feedback); encrypted = Xor(block, feedback); break;
            case CM::CTR:
            case CM::RandomDelta:
                encrypted = Xor(block, cipher.EncryptBlock(counter)); Add(counter, step); break;
        }
        output.insert(output.end(), encrypted.begin(), encrypted.end());
    }
    return output;
}
void Padding(int id, std::size_t size, std::size_t block) {
    const auto mode = static_cast<PM>(id);
    auto original = Data(size);
    if (!original.empty()) original.back() = std::byte{0};
    const auto padded = crypto::padding::AddPadding(original, block, mode);
    const auto count = block - size % block;
    Check(padded.size() == size + count, "padding size");
    Check(std::equal(original.begin(), original.end(), padded.begin()), "padding changed prefix");
    Check(padded.back() == static_cast<std::byte>(count), "padding count byte");
    if (mode != PM::ISO10126) {
        const auto expected = mode == PM::PKCS7 ? static_cast<std::byte>(count) : std::byte{0};
        for (std::size_t i = size; i + 1 < padded.size(); ++i) Check(padded[i] == expected, "padding bytes");
    }
    Check(crypto::padding::RemovePadding(padded, block, mode) == original, "padding restore");
    for (auto bad : {0U, 256U}) {
        Throws<std::invalid_argument>([&]{ (void)crypto::padding::AddPadding(original, bad, mode); });
        Throws<std::invalid_argument>([&]{ (void)crypto::padding::RemovePadding(padded, bad, mode); });
    }
    Throws<std::invalid_argument>([&]{ (void)crypto::padding::RemovePadding({}, block, mode); });
    auto invalid = padded; invalid.back() = std::byte{0};
    Throws<std::invalid_argument>([&]{ (void)crypto::padding::RemovePadding(invalid, block, mode); });
    if (count > 1 && mode != PM::ISO10126) {
        invalid = padded; invalid[size] ^= std::byte{1};
        Throws<std::invalid_argument>([&]{ (void)crypto::padding::RemovePadding(invalid, block, mode); });
    }
}
template<class Cipher = crypto::cipher::RC6>
void Modes(int id, std::size_t size, int padding_id, std::size_t key_size) {
    const auto mode = static_cast<CM>(id);
    const auto padding = static_cast<PM>(padding_id);
    Cipher cipher; cipher.SetKey(Data(key_size));
    Bytes iv = mode == CM::ECB ? Bytes{} : Bytes(16, std::byte{255});
    auto strategy = crypto::modes::MakeCipherModeStrategy(mode, iv);
    const auto original = Data(size);
    const auto encrypted = strategy->Encrypt(cipher, original, padding);
    Check(strategy->Decrypt(cipher, encrypted, padding) == original, "mode restore");
    if (padding == PM::PKCS7) {
        const auto expected = Reference(cipher, original, mode, iv);
        Check(encrypted == expected, "reference encryption mismatch");
        Check(strategy->Decrypt(cipher, expected, padding) == original, "reference decryption mismatch");
        Check(strategy->Encrypt(cipher, original, padding) == encrypted, "strategy retained state");
    }
    Throws<std::invalid_argument>([&]{ (void)strategy->Decrypt(cipher, Bytes(15), padding); });
    Throws<std::invalid_argument>([&]{ (void)strategy->Decrypt(cipher, {}, padding); });
    if (mode != CM::ECB) {
        for (auto n : {0, 15, 17}) {
            auto invalid = crypto::modes::MakeCipherModeStrategy(mode, Bytes(n));
            Throws<std::invalid_argument>([&]{ (void)invalid->Encrypt(cipher, original, padding); });
        }
    }
}
template<class Cipher = crypto::cipher::RC6>
Context MakeContext(CM mode = CM::CBC) {
    return Context(std::make_unique<Cipher>(), Data(16), mode, PM::PKCS7,
                   mode == CM::ECB ? Bytes{} : Data(16, 7));
}
template<class Cipher = crypto::cipher::RC6>
void ContextTests() {
    const auto original = Data(8193);
    std::future<Bytes> task;
    {
        auto context = MakeContext<Cipher>();
        auto input = original;
        task = context.EncryptAsync(input);
        std::fill(input.begin(), input.end(), std::byte{0});
    }
    auto encrypted = task.get();
    auto context = MakeContext<Cipher>();
    Check(context.DecryptAsync(encrypted).get() == original, "lifetime or input ownership");
    auto running = context.EncryptAsync(original);
    auto moved = std::move(context);
    Check(running.get() == encrypted, "move while running");
    Throws<std::logic_error>([&]{ (void)context.EncryptAsync(original); });
    Throws<std::logic_error>([&]{ (void)context.DecryptAsync(encrypted); });
    auto target = MakeContext<Cipher>(CM::CTR);
    auto old_task = target.EncryptAsync(original);
    target = std::move(moved);
    Check(target.DecryptAsync(encrypted).get() == original, "move assignment");
    auto ctr = MakeContext<Cipher>(CM::CTR);
    Check(ctr.DecryptAsync(old_task.get()).get() == original, "assignment destroyed running impl");
    auto failure = target.DecryptAsync(Bytes(15));
    Throws<std::invalid_argument>([&]{ (void)failure.get(); });
    std::vector<std::future<Bytes>> futures;
    for (int i = 0; i < 8; ++i) futures.push_back(target.EncryptAsync(original));
    for (auto& f : futures) Check(f.get() == encrypted, "concurrent operation mismatch");
    Throws<std::invalid_argument>([]{ Context c(nullptr, Data(16), CM::ECB, PM::PKCS7); });
    Throws<std::invalid_argument>([]{ Context c(std::make_unique<crypto::cipher::RC6>(), Data(3), CM::ECB, PM::PKCS7); });
}
void Rc6Stress() {
    crypto::cipher::RC6 cipher;
    for (auto size : {16,24,32}) {
        for (unsigned seed = 0; seed < 100; ++seed) {
            cipher.SetKey(Data(size, seed));
            auto block = Data(16, seed * 19);
            auto copy = block;
            Check(cipher.DecryptBlock(cipher.EncryptBlock(block)) == block, "RC6 roundtrip");
            Check(block == copy, "input mutated");
        }
    }
    cipher.SetKey(Data(32));
    std::vector<std::future<Bytes>> tasks;
    for (int i = 0; i < 8; ++i) tasks.push_back(std::async(std::launch::async, [&]{ return cipher.EncryptBlock(Data(16)); }));
    const auto expected = cipher.EncryptBlock(Data(16));
    for (auto& t : tasks) Check(t.get() == expected, "RC6 concurrent reads");
}
void InvalidEnums() {
    Throws<std::invalid_argument>([]{ (void)crypto::padding::AddPadding({},16,static_cast<PM>(99)); });
    Throws<std::invalid_argument>([]{ (void)crypto::padding::RemovePadding(Bytes(16),16,static_cast<PM>(99)); });
    Throws<std::invalid_argument>([]{ (void)crypto::modes::MakeCipherModeStrategy(static_cast<CM>(99)); });
    Throws<std::invalid_argument>([]{ (void)crypto::modes::MakeCipherModeStrategy(CM::ECB, Data(16)); });
    Throws<std::invalid_argument>([]{ (void)crypto::modes::MakeCipherModeStrategy(CM::CBC, Data(16), {Data(16)}); });
}

class PaddingCoverage : public testing::TestWithParam<std::tuple<int, int, int>> {};
TEST_P(PaddingCoverage, LayoutRestoreAndValidation) {
    const auto [padding, block, size] = GetParam();
    Padding(padding, size, block);
}
INSTANTIATE_TEST_SUITE_P(AllParameters, PaddingCoverage, testing::Combine(
    testing::Values(1, 2, 3),
    testing::Values(1, 8, 16, 32, 255),
    testing::Values(0, 1, 7, 15, 16, 17, 31, 32, 33, 255, 256)
));
class ModeCoverage : public testing::TestWithParam<std::tuple<int, int, int, int>> {};
TEST_P(ModeCoverage, ReferenceRestoreAndValidation) {
    const auto [mode, padding, size, key] = GetParam();
    Modes(mode, size, padding, key);
}
INSTANTIATE_TEST_SUITE_P(AllParameters, ModeCoverage, testing::Combine(
    testing::Range(0, 7),
    testing::Values(1, 2, 3),
    testing::Values(0, 1, 15, 16, 17, 31, 32, 33, 4096, 4112, 65537),
    testing::Values(16, 24, 32)
));
class CamelliaModeCoverage : public testing::TestWithParam<std::tuple<int, int, int, int>> {};
TEST_P(CamelliaModeCoverage, ReferenceRestoreAndValidation) {
    const auto [mode, padding, size, key] = GetParam();
    Modes<crypto::cipher::Camellia>(mode, size, padding, key);
}
INSTANTIATE_TEST_SUITE_P(AllParameters, CamelliaModeCoverage, testing::Combine(
    testing::Range(0, 7), testing::Values(1, 2, 3),
    testing::Values(0, 1, 15, 16, 17, 31, 32, 33, 4096, 4112, 65537),
    testing::Values(16, 24, 32)
));
TEST(CamelliaContext, LifetimeMovesConcurrencyAndExceptions) {
    ContextTests<crypto::cipher::Camellia>();
}
TEST(Context, LifetimeMovesConcurrencyAndExceptions) { ContextTests(); }
TEST(RC6Coverage, RoundTripsAndConcurrency) { Rc6Stress(); }
TEST(CryptoValidation, InvalidEnumsAndParameters) { InvalidEnums(); }

} // namespace
