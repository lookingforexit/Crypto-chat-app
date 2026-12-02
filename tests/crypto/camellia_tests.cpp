#include "crypto/camellia.hpp"
#include <gtest/gtest.h>
#include <array>
#include <algorithm>
#include <future>
#include <random>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using Bytes = std::vector<std::byte>;
using crypto::cipher::Camellia;
Bytes Hex(std::string_view s) {
    auto digit = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        throw std::invalid_argument("invalid hex");
    };
    if (s.size() % 2) throw std::invalid_argument("odd hex length");
    Bytes result;
    for (std::size_t i = 0; i < s.size(); i += 2)
        result.push_back(static_cast<std::byte>((digit(s[i]) << 4) | digit(s[i+1])));
    return result;
}
struct Vector { std::string_view key, plain, encrypted; };
// RFC 3713 Appendix A. Encryption and decryption are tested independently.
constexpr std::array<Vector, 3> rfc{{
    {"0123456789abcdeffedcba9876543210", "0123456789abcdeffedcba9876543210", "67673138549669730857065648eabe43"},
    {"0123456789abcdeffedcba98765432100011223344556677", "0123456789abcdeffedcba9876543210", "b4993401b3e996f84ee5cee7d79b09b9"},
    {"0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff", "0123456789abcdeffedcba9876543210", "9acc237dff16d76c20ef7c919e3a7509"}
}};
class CamelliaRFC : public testing::TestWithParam<int> {};
TEST_P(CamelliaRFC, Encrypt) {
    const auto& v = rfc.at(GetParam()); Camellia c; c.SetKey(Hex(v.key));
    EXPECT_EQ(c.EncryptBlock(Hex(v.plain)), Hex(v.encrypted));
}
TEST_P(CamelliaRFC, Decrypt) {
    const auto& v = rfc.at(GetParam()); Camellia c; c.SetKey(Hex(v.key));
    EXPECT_EQ(c.DecryptBlock(Hex(v.encrypted)), Hex(v.plain));
}
INSTANTIATE_TEST_SUITE_P(Standard, CamelliaRFC, testing::Range(0, 3));
TEST(CamelliaValidation, UnkeyedInvalidLengthsAndRejectedRekey) {
    Camellia c;
    EXPECT_EQ(c.BlockSize(), 16);
    EXPECT_THROW((void)c.EncryptBlock(Bytes(16)), std::logic_error);
    EXPECT_THROW((void)c.DecryptBlock(Bytes(16)), std::logic_error);
    c.SetKey(Bytes(16)); const auto before = c.EncryptBlock(Bytes(16));
    for (std::size_t n = 0; n <= 64; ++n) {
        SCOPED_TRACE(n);
        if (n != 16 && n != 24 && n != 32) {
            EXPECT_THROW(c.SetKey(Bytes(n)), std::invalid_argument);
            EXPECT_EQ(c.EncryptBlock(Bytes(16)), before);
        }
        if (n != 16) {
            EXPECT_THROW((void)c.EncryptBlock(Bytes(n)), std::invalid_argument);
            EXPECT_THROW((void)c.DecryptBlock(Bytes(n)), std::invalid_argument);
        }
    }
}
TEST(CamelliaValidation, RekeyAndInputOwnership) {
    Camellia c;
    for (int pass = 0; pass < 3; ++pass) for (const auto& v : rfc) {
        auto key = Hex(v.key), block = Hex(v.plain);
        const auto saved_key = key, saved_block = block;
        c.SetKey(key);
        EXPECT_EQ(key, saved_key);
        std::fill(key.begin(), key.end(), std::byte{0});
        EXPECT_EQ(c.EncryptBlock(block), Hex(v.encrypted));
        EXPECT_EQ(block, saved_block);
    }
}
class CamelliaStress : public testing::TestWithParam<int> {};
TEST_P(CamelliaStress, EveryInputBitAndEveryKeyBit) {
    const int key_size = GetParam(); Camellia c; c.SetKey(Bytes(key_size));
    for (unsigned bit = 0; bit < 128; ++bit) {
        Bytes block(16); block[bit / 8] = static_cast<std::byte>(1U << (bit % 8));
        EXPECT_EQ(c.DecryptBlock(c.EncryptBlock(block)), block) << bit;
    }
    for (int bit = 0; bit < key_size * 8; ++bit) {
        Bytes key(key_size); key[bit / 8] = static_cast<std::byte>(1U << (bit % 8));
        c.SetKey(key); const Bytes block(16, std::byte{255});
        EXPECT_EQ(c.DecryptBlock(c.EncryptBlock(block)), block) << bit;
    }
}
TEST_P(CamelliaStress, DeterministicRandomInputsAndUnalignedSpans) {
    std::mt19937 generator(0x3713);
    for (int i = 0; i < 200; ++i) {
        Bytes key(GetParam()), storage(18);
        for (auto& b : key) b = static_cast<std::byte>(generator() & 255);
        for (auto& b : storage) b = static_cast<std::byte>(generator() & 255);
        Camellia c; c.SetKey(key);
        auto block = std::span<const std::byte>(storage).subspan(1, 16);
        const Bytes expected(block.begin(), block.end());
        EXPECT_EQ(c.DecryptBlock(c.EncryptBlock(block)), expected);
    }
}
TEST_P(CamelliaStress, ConcurrentReads) {
    Camellia c; c.SetKey(Bytes(GetParam(),std::byte{73}));
    const Bytes block(16,std::byte{201}); const auto encrypted = c.EncryptBlock(block);
    std::vector<std::future<Bytes>> tasks;
    for (int i = 0; i < 16; ++i) tasks.push_back(std::async(std::launch::async,[&] {
        return c.DecryptBlock(c.EncryptBlock(block));
    }));
    for (auto& task : tasks) EXPECT_EQ(task.get(), block);
    EXPECT_EQ(c.EncryptBlock(block), encrypted);
}
INSTANTIATE_TEST_SUITE_P(KeySizes, CamelliaStress, testing::Values(16,24,32));
// Independent frozen fixtures: OpenSSL 3.0.13, Camellia ECB, no padding.
constexpr std::array<Vector, 36> independent{{
    {"00000000000000000000000000000000", "00000000000000000000000000000000", "3d028025b156327c17f762c1f2cbca71"},
    {"ffffffffffffffffffffffffffffffff", "ffffffffffffffffffffffffffffffff", "25dd9eb9dd67fbc6e8431f56f4fbe651"},
    {"1817aa7b4b2fca54acdb9108d4ef3bbb", "7c02e6ec962bb53ac3e7d068cb20259b", "834a5aa853040f61b7f9db219b58e5f3"},
    {"e07b622737599146f59330087ec51537", "786042835793093ce1c96aa5a0e5eb88", "27aed50f1d58798bd53c8f8b41fba323"},
    {"9642f427651c72d709d95330b77927f8", "09665078e1b6ed0015c94a772e583a6d", "c05d4be51b6c3a2415c8def6e11ccc57"},
    {"3a4eaf82dcded39ca9e37d441c2f3c00", "9717163f5cac7d3dd6d15c692b316734", "2f384d04733ec1dca34a51c08dcc176c"},
    {"ab4712dc1df3218a9941d752314277f6", "8a7cd0a846c08f24a1fadd8d3247c655", "2c1a14431fb34e12edfc5253f6f63a39"},
    {"7aa4b04aef54ed2e5fb7a0119cc3a6de", "68f2a66e046bc898b54f1e56c8845a41", "3b62260fe1fb2f4825d9ac53e0f8bbf6"},
    {"a23468001b5cfd7e70a0de11ffe1478d", "962102882fcc74ad319d7afa15ae5be7", "24c393aa20f292e4bf05ad4ce8d41d15"},
    {"2c3cfe92118bbb25db407433ce9a7361", "9457ed877c21bf815ad69a51c5f73db7", "04010f57e382637e41aac38d177ef252"},
    {"f7089b0849025b352461d3543fda8533", "d0abcb363137b871a7b93403917c3ccf", "d920eb620a6840455a2f50df1704347b"},
    {"606da95f41a6f956347ffdf3503c4c97", "8cf0da55fb64b0d37d9b436a83726692", "d05d06163eee7265ab5a5596ccbad988"},
    {"000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "56e1e129ca5c02c7f9ac6afdef86adc3"},
    {"ffffffffffffffffffffffffffffffffffffffffffffffff", "ffffffffffffffffffffffffffffffff", "3f8d5676f51ce23dc3bdb627f8b3883e"},
    {"2863678b522e2e7413a32d93f154f22007818217a29bb74b", "ffb7894b66ac93d638c1b8efe77067f4", "d2b967842f449d4b874c3f4d83f708c4"},
    {"edb0fa7251ac76fa735908b5fdba33e7b4f687355f783b26", "0bdb46f4df5a6cd14696e4ed73a6afb5", "9f6153d1bd82cab2509c3dd035f8d4e9"},
    {"d4b7fc9a88cd1ac9583cfe018c89d13eb79a116350745d37", "bd8dd2b2995f8823076aed0ed29874f2", "539d6b1e64505f1c263a47bc0936a378"},
    {"603c9d523d9a400731589b9097ce85bc8db47c80a8f889dd", "e5991a6ef4d29a217adfc6de25e287ad", "4c17f9f37114e4605362e7c4294b5978"},
    {"84dceb9de881f150704f0a0877cf4d55bd15d3a3d122c829", "2ab4e44ab586c60f7319441f014d07cf", "f0b9251a5a329fb2823201ce6ec936a4"},
    {"17917e37b484677b9cc0502ae85711680833d333f10ed592", "651823888a0982195cb2d7a8b0db17cf", "b61ce3d76af31100b1ce482cde312598"},
    {"13787c7aa463b2a7a4b3b250304798c59b457006771625b9", "d0e38735ca62ef45fc11a21bc2b3272c", "0cf217aef12e4fd314b543833eb31403"},
    {"ce29c7a1162493230fadc34126a43ac9dabc9f33db43fd36", "124fc398b07cf353a20d8f96e1fe1abd", "eb5d3b1923a14aa7514e9842faf5f97c"},
    {"23c94b0f99a8e965796a3eff1343c2e67c5afd2c8d0774e4", "5917344c1b44480e1f954c6d7ef666f6", "dd50c21eba25451f5ca35c5913cbc0a5"},
    {"fb37825a4087a53f4113001ac454f10b453179443e5aa728", "3c3fb145574ffb19526877729fd0138c", "8d2c53f887f9ce81384f1b397bbe822b"},
    {"0000000000000000000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "396154111adefc500cf6e5c99038bc17"},
    {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "ffffffffffffffffffffffffffffffff", "4f05f28ca23eeae205b67b1c95cd5280"},
    {"b73a6f42bf779d293bddd621115d3f4933eb7d026ed251749452f116d9a54657", "05a36078edf9798fe484d43948e4a4aa", "5144d1a967308e96d93803f9e606bf2c"},
    {"0945b236636cf6f15d0dc92d83f008b4137160e2a0615969008c3fa3cd1e149c", "7f83c33e37095c66c41661ba63b9a442", "100330858b5affdce42f68e6cba752b8"},
    {"5e9f3abcdc9f5e54e06351bd07100dfa23f4751a0d3bfe94a3b19cc0d06a2c64", "961972ab3b22adb8cf5ea8f233fb8f7e", "1ef4940ed2941f2aa237e21c069f2676"},
    {"c958c2d7472c0d1611187ba8509218023a26f9833db7d4e6da43eace864a9be5", "6607180f567df357ee4bc81661420b67", "baa727909b05829dac04afdc0ba21b2e"},
    {"6c418b0cd619db11a08eedf7b35cfeaae022a399ee75cb9ecfa189903c1a0925", "5b52961740554d09d96b28d5e8c87a3e", "53d74fc19928313913d84f14fd525ae6"},
    {"89f2c3bfa33cfb8ebd4f5e64d0e7ee299da913e307dcc66a16734bd7100f2785", "e9cb789dc2668b1931688a60a82dd869", "82c16b78b3ffad6d395030043a9ac9b9"},
    {"1088fa075ed97d0892c662193c76201dfe33262dfe9ff6210754432c2d39592d", "7de739c2daa45bb5766fdd81d5db6491", "664766ae02e6f2ce9bffe8d891221b2b"},
    {"bd8d0f00f8ea35e1f49a61a73d4031c00c73fff8bf26b945df096bd8d83feeea", "ae36b7f160d731c6ab10788dcdcbbeac", "07caa87eb2d0c60f641c42a5ae91a7d8"},
    {"3bf41589e9284660dee5315803c914d7d3593cd2ec3ba419cd912bd18957b52d", "322fcdd2781a16d547db793ee0080217", "9e4dafdff5bbe564d4d650048825285c"},
    {"4ca8424eb5ec853e73711a400de1904860f97a0ea7fa2fbdb05b1c22c54a5499", "8fe483daf77f585290f12efdf5d184bf", "c77ee8fb92affc4deb0d940f28e8f857"}
}};
class CamelliaIndependent : public testing::TestWithParam<int> {};
TEST_P(CamelliaIndependent, Encrypt) {
    const auto& v=independent.at(GetParam()); Camellia c; c.SetKey(Hex(v.key));
    EXPECT_EQ(c.EncryptBlock(Hex(v.plain)),Hex(v.encrypted));
}
TEST_P(CamelliaIndependent, Decrypt) {
    const auto& v=independent.at(GetParam()); Camellia c; c.SetKey(Hex(v.key));
    EXPECT_EQ(c.DecryptBlock(Hex(v.encrypted)),Hex(v.plain));
}
INSTANTIATE_TEST_SUITE_P(OpenSSLFixtures, CamelliaIndependent, testing::Range(0,36));
} // namespace
