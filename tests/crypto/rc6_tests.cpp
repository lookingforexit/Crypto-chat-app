#include <gtest/gtest.h>
#include "crypto/rc6.hpp"
#include <array>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Bytes = std::vector<std::byte>;
Bytes Hex(std::string_view s) {
    auto digit = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        throw std::invalid_argument("invalid hex");
    };
    if (s.size() % 2) throw std::invalid_argument("odd hex length");
    Bytes out;
    for (std::size_t i = 0; i < s.size(); i += 2)
        out.push_back(static_cast<std::byte>((digit(s[i]) << 4) | digit(s[i+1])));
    return out;
}
void Check(bool value, std::string_view message) {
    if (!value) throw std::runtime_error(std::string(message));
}
template<class E, class F> void Throws(F f) {
    try { f(); } catch (const E&) { return; }
    throw std::runtime_error("expected exception missing");
}
struct Vector { std::string_view key, plain, encrypted; };
// RC6 specification v1.1, appendix, p.20:
// https://www.princeton.edu/~rblee/ELE572Papers/Fall04Readings/rc6v11.pdf
constexpr std::array<Vector, 6> vectors{{
    {"00000000000000000000000000000000", "00000000000000000000000000000000", "8fc3a53656b1f778c129df4e9848a41e"},
    {"0123456789abcdef0112233445566778", "02132435465768798a9bacbdcedfe0f1", "524e192f4715c6231f51f6367ea43f18"},
    {"000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "6cd61bcb190b30384e8a3f168690ae82"},
    {"0123456789abcdef0112233445566778899aabbccddeeff0", "02132435465768798a9bacbdcedfe0f1", "688329d019e505041e52e92af95291d4"},
    {"0000000000000000000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "8f5fbd0510d15fa893fa3fda6e857ec2"},
    {"0123456789abcdef0112233445566778899aabbccddeeff01032547698badcfe", "02132435465768798a9bacbdcedfe0f1", "c8241816f0d7e48920ad16a1674e5d48"}
}};

class RC6KnownAnswer : public testing::TestWithParam<int> {};
TEST_P(RC6KnownAnswer, Encrypt) {
    const auto& v = vectors.at(GetParam());
    crypto::cipher::RC6 cipher;
    cipher.SetKey(Hex(v.key));
    EXPECT_EQ(cipher.EncryptBlock(Hex(v.plain)), Hex(v.encrypted));
}
TEST_P(RC6KnownAnswer, Decrypt) {
    const auto& v = vectors.at(GetParam());
    crypto::cipher::RC6 cipher;
    cipher.SetKey(Hex(v.key));
    EXPECT_EQ(cipher.DecryptBlock(Hex(v.encrypted)), Hex(v.plain));
}
INSTANTIATE_TEST_SUITE_P(Specification, RC6KnownAnswer, testing::Range(0, 6));
TEST(RC6, Validation) {
    crypto::cipher::RC6 cipher;

            Check(cipher.BlockSize() == 16, "block size");
            Throws<std::logic_error>([&] { (void)cipher.EncryptBlock(Bytes(16)); });
            Throws<std::logic_error>([&] { (void)cipher.DecryptBlock(Bytes(16)); });
            for (std::size_t n = 0; n <= 40; ++n) {
                if (n == 16 || n == 24 || n == 32) continue;
                Throws<std::invalid_argument>([&] { cipher.SetKey(Bytes(n)); });
            }
            cipher.SetKey(Bytes(16));
            for (auto n : {0, 1, 15, 17, 32}) {
                Throws<std::invalid_argument>([&] { (void)cipher.EncryptBlock(Bytes(n)); });
                Throws<std::invalid_argument>([&] { (void)cipher.DecryptBlock(Bytes(n)); });
            }
        
}
TEST(RC6, Rekey) {
    crypto::cipher::RC6 cipher;

            for (const auto& v : vectors) {
                cipher.SetKey(Hex(v.key));
                const auto before = cipher.EncryptBlock(Hex(v.plain));
                Check(before == Hex(v.encrypted), "rekey vector mismatch");
                Throws<std::invalid_argument>([&] { cipher.SetKey(Bytes(7)); });
                Check(cipher.EncryptBlock(Hex(v.plain)) == before, "failed SetKey changed key");
            }
        
}

} // namespace
