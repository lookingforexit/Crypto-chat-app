#include <gtest/gtest.h>
#include "protocol/key_exchange.hpp"
#include <algorithm>
#include <array>
#include <future>
#include <limits>
#include <stdexcept>
#include <tuple>
#include <vector>

namespace {
using Bytes = std::vector<std::byte>;
using DH = crypto::DiffieHellman;
using BigInt = DH::BigInt;
using protocol::KeyExchangeMsg;
using protocol::KeyExchangeType;
using protocol::SessionParams;
KeyExchangeMsg Message() {
    KeyExchangeMsg msg{};
    msg.type = KeyExchangeType::Request;
    msg.session_params = {crypto::Algorithm::RC6, 32,
        crypto::modes::CipherMode::CBC, crypto::padding::PaddingMode::PKCS7};
    msg.public_key = 258;
    for (std::size_t i = 0; i < msg.salt.size(); ++i)
        msg.salt[i] = static_cast<std::byte>(i);
    return msg;
}
void ExpectSame(const KeyExchangeMsg& a, const KeyExchangeMsg& b) {
    EXPECT_EQ(a.type, b.type);
    EXPECT_EQ(a.session_params.algorithm, b.session_params.algorithm);
    EXPECT_EQ(a.session_params.key_size, b.session_params.key_size);
    EXPECT_EQ(a.session_params.cipher_mode, b.session_params.cipher_mode);
    EXPECT_EQ(a.session_params.padding_mode, b.session_params.padding_mode);
    EXPECT_EQ(a.public_key, b.public_key);
    EXPECT_EQ(a.salt, b.salt);
}
// Independent byte construction: never use the encoder to build decoder fixtures.
Bytes Wire() {
    Bytes data(293);
    data[0] = std::byte{0}; data[1] = std::byte{0}; data[2] = std::byte{32};
    data[3] = std::byte{1}; data[4] = std::byte{2};
    data[259] = std::byte{1}; data[260] = std::byte{2};
    for (std::size_t i = 0; i < 32; ++i) data[261 + i] = static_cast<std::byte>(i);
    return data;
}
TEST(ProtocolWire, EncoderMatchesExactLayout) {
    EXPECT_EQ(protocol::EncodeKeyExchange(Message()), Wire());
}
TEST(ProtocolWire, DecoderReadsIndependentFixture) {
    ExpectSame(protocol::DecodeKeyExchange(Wire()), Message());
}
class ProtocolCombinations : public testing::TestWithParam<std::tuple<int,int,unsigned,int,int>> {};
TEST_P(ProtocolCombinations, BothDirectionsPreserveAllFields) {
    const auto [type, algorithm, size, mode, padding] = GetParam();
    auto msg = Message();
    msg.type = static_cast<KeyExchangeType>(type);
    msg.session_params = {static_cast<crypto::Algorithm>(algorithm), size,
        static_cast<crypto::modes::CipherMode>(mode), static_cast<crypto::padding::PaddingMode>(padding)};
    auto expected = Wire();
    expected[0] = static_cast<std::byte>(type); expected[1] = static_cast<std::byte>(algorithm);
    expected[2] = static_cast<std::byte>(size); expected[3] = static_cast<std::byte>(mode);
    expected[4] = static_cast<std::byte>(padding);
    EXPECT_EQ(protocol::EncodeKeyExchange(msg), expected);
    ExpectSame(protocol::DecodeKeyExchange(expected), msg);
    EXPECT_EQ(protocol::EncodeKeyExchange(protocol::DecodeKeyExchange(expected)), expected);
}
INSTANTIATE_TEST_SUITE_P(All, ProtocolCombinations, testing::Combine(
    testing::Values(0,1), testing::Values(0,1), testing::Values(16u,24u,32u),
    testing::Range(0,7), testing::Range(0,4)));
class ProtocolInvalidHeader : public testing::TestWithParam<std::tuple<unsigned,unsigned>> {};
TEST_P(ProtocolInvalidHeader, RejectsEveryUnsupportedByteValue) {
    const auto [field, value] = GetParam();
    auto wire = Wire(); wire[field] = static_cast<std::byte>(value);
    EXPECT_THROW((void)protocol::DecodeKeyExchange(wire), std::invalid_argument);
}
std::vector<std::tuple<unsigned,unsigned>> InvalidHeaders() {
    std::vector<std::tuple<unsigned,unsigned>> result;
    for (unsigned f = 0; f < 5; ++f) for (unsigned v = 0; v < 256; ++v) {
        const bool valid = (f < 2 && v <= 1) || (f == 2 && (v == 16 || v == 24 || v == 32)) ||
                           (f == 3 && v <= 6) || (f == 4 && v <= 3);
        if (!valid) result.emplace_back(f,v);
    }
    return result;
}
INSTANTIATE_TEST_SUITE_P(Bytes, ProtocolInvalidHeader, testing::ValuesIn(InvalidHeaders()));
class ProtocolTruncation : public testing::TestWithParam<std::size_t> {};
TEST_P(ProtocolTruncation, RejectsEveryTruncatedPrefix) {
    const auto wire = Wire();
    EXPECT_THROW((void)protocol::DecodeKeyExchange(std::span(wire).first(GetParam())), std::invalid_argument);
}
INSTANTIATE_TEST_SUITE_P(Lengths, ProtocolTruncation, testing::Range(std::size_t{0}, std::size_t{293}));
TEST(ProtocolWire, RejectsTrailingBytesAndConcatenatedMessages) {
    for (auto size : {294u, 295u, 512u, 586u, 1024u}) {
        auto wire = Wire(); wire.resize(size);
        EXPECT_THROW((void)protocol::DecodeKeyExchange(wire), std::invalid_argument);
    }
}
class ProtocolPublicKeyPosition : public testing::TestWithParam<unsigned> {};
TEST_P(ProtocolPublicKeyPosition, PreservesEveryBigEndianBytePosition) {
    const auto index = GetParam();
    auto wire = Wire(); std::fill(wire.begin()+5, wire.begin()+261, std::byte{0});
    wire[5+index] = std::byte{0x81};
    const BigInt value = BigInt{0x81} << ((255-index)*8);
    auto msg = Message(); msg.public_key = value;
    EXPECT_EQ(protocol::EncodeKeyExchange(msg), wire);
    EXPECT_EQ(protocol::DecodeKeyExchange(wire).public_key, value);
}
INSTANTIATE_TEST_SUITE_P(Positions, ProtocolPublicKeyPosition, testing::Range(0u,256u));
class ProtocolSaltPosition : public testing::TestWithParam<unsigned> {};
TEST_P(ProtocolSaltPosition, PreservesEverySaltBitIncludingHighBit) {
    auto msg = Message(); msg.salt.fill(std::byte{0});
    const auto index = GetParam(); msg.salt[index/8] = static_cast<std::byte>(1u << (index%8));
    auto expected = Wire(); std::fill(expected.begin()+261, expected.end(), std::byte{0});
    expected[261+index/8] = msg.salt[index/8];
    EXPECT_EQ(protocol::EncodeKeyExchange(msg), expected);
    ExpectSame(protocol::DecodeKeyExchange(expected), msg);
}
INSTANTIATE_TEST_SUITE_P(Bits, ProtocolSaltPosition, testing::Range(0u,256u));
class ProtocolInvalidEnum : public testing::TestWithParam<int> {};
TEST_P(ProtocolInvalidEnum, RejectsWithoutByteTruncation) {
    const auto value = GetParam();
    auto msg = Message(); msg.session_params.algorithm = static_cast<crypto::Algorithm>(value);
    EXPECT_THROW(protocol::ValidateSessionParameters(msg.session_params), std::invalid_argument);
    EXPECT_THROW((void)protocol::EncodeKeyExchange(msg), std::invalid_argument);
    msg = Message(); msg.session_params.cipher_mode = static_cast<crypto::modes::CipherMode>(value);
    EXPECT_THROW(protocol::ValidateSessionParameters(msg.session_params), std::invalid_argument);
    EXPECT_THROW((void)protocol::EncodeKeyExchange(msg), std::invalid_argument);
    msg = Message(); msg.session_params.padding_mode = static_cast<crypto::padding::PaddingMode>(value);
    EXPECT_THROW(protocol::ValidateSessionParameters(msg.session_params), std::invalid_argument);
    EXPECT_THROW((void)protocol::EncodeKeyExchange(msg), std::invalid_argument);
}
INSTANTIATE_TEST_SUITE_P(Values, ProtocolInvalidEnum,
    testing::Values(-1,-256,7,255,256,257,259,65536,std::numeric_limits<int>::max()));
TEST(ProtocolValidation, InvalidKeySizesAndMessageType) {
    for (auto size : {std::size_t{0},std::size_t{15},std::size_t{17},std::size_t{23},std::size_t{25},
                     std::size_t{31},std::size_t{33},std::size_t{272},std::numeric_limits<std::size_t>::max()}) {
        auto msg = Message(); msg.session_params.key_size = size;
        EXPECT_THROW((void)protocol::EncodeKeyExchange(msg), std::invalid_argument);
    }
    for (unsigned value = 2; value < 256; ++value) {
        auto msg = Message(); msg.type = static_cast<KeyExchangeType>(value);
        EXPECT_THROW((void)protocol::EncodeKeyExchange(msg), std::invalid_argument);
    }
}
TEST(ProtocolValidation, RejectsOutOfFieldPublicEncoding) {
    auto msg = Message(); msg.public_key = -1;
    EXPECT_THROW((void)protocol::EncodeKeyExchange(msg), std::invalid_argument);
    msg.public_key = BigInt{1} << 2048;
    EXPECT_THROW((void)protocol::EncodeKeyExchange(msg), std::invalid_argument);
    auto wire = Wire(); std::fill(wire.begin()+5, wire.begin()+261, std::byte{0xff});
    EXPECT_THROW((void)protocol::DecodeKeyExchange(wire), std::invalid_argument);
}
TEST(ProtocolValidation, NumericDecodingDoesNotReplaceDhPeerValidation) {
    for (int value : {0,1}) {
        auto msg = Message(); msg.public_key = value;
        const auto decoded = protocol::DecodeKeyExchange(protocol::EncodeKeyExchange(msg));
        EXPECT_EQ(decoded.public_key, value);
        EXPECT_THROW((void)DH::CalcSharedSecret(2, decoded.public_key), std::invalid_argument);
    }
}
TEST(ProtocolOwnership, UnalignedInputUnchangedAndDecodedDataOwned) {
    auto storage = Wire(); storage.insert(storage.begin(), std::byte{0xff}); storage.push_back(std::byte{0xff});
    const auto before = storage;
    const auto decoded = protocol::DecodeKeyExchange(std::span(storage).subspan(1,293));
    EXPECT_EQ(storage, before);
    storage.assign(storage.size(), std::byte{0});
    ExpectSame(decoded, Message());
    auto msg = Message(); const auto original = msg;
    auto bytes = protocol::EncodeKeyExchange(msg); ExpectSame(msg, original);
    msg.public_key = 7; msg.salt.fill(std::byte{0});
    EXPECT_EQ(bytes, Wire());
}
TEST(ProtocolConcurrency, IndependentCalls) {
    std::vector<std::future<bool>> jobs;
    for (int i = 0; i < 8; ++i) jobs.push_back(std::async(std::launch::async, [] {
        for (int j = 0; j < 50; ++j) {
            const auto bytes = protocol::EncodeKeyExchange(Message());
            if (bytes != Wire() || protocol::DecodeKeyExchange(bytes).public_key != 258) return false;
        }
        return true;
    }));
    for (auto& job : jobs) EXPECT_TRUE(job.get());
}
class ProtocolDhExchange : public testing::TestWithParam<std::tuple<int,unsigned>> {};
TEST_P(ProtocolDhExchange, GeneratedPeersDeriveSameKeyAfterSerialization) {
    const auto [alg, size] = GetParam();
    const auto alice = DH::GenerateKeyPair(), bob = DH::GenerateKeyPair();
    auto request = Message(); request.public_key = alice.public_key;
    request.session_params.algorithm = static_cast<crypto::Algorithm>(alg);
    request.session_params.key_size = size;
    const auto salt = crypto::GenerateRandomBytes(32); std::copy(salt.begin(),salt.end(),request.salt.begin());
    const auto received_request = protocol::DecodeKeyExchange(protocol::EncodeKeyExchange(request));
    auto response = received_request; response.type = KeyExchangeType::Response; response.public_key = bob.public_key;
    const auto received_response = protocol::DecodeKeyExchange(protocol::EncodeKeyExchange(response));
    EXPECT_EQ(received_response.type, KeyExchangeType::Response);
    EXPECT_EQ(received_response.salt, request.salt);
    const auto sa = DH::CalcSharedSecret(alice.private_key,received_response.public_key);
    const auto sb = DH::CalcSharedSecret(bob.private_key,received_request.public_key);
    EXPECT_EQ(sa,sb);
    EXPECT_EQ(DH::GetKey(sa,request.session_params.algorithm,size,request.salt),
              DH::GetKey(sb,received_request.session_params.algorithm,size,received_request.salt));
}
INSTANTIATE_TEST_SUITE_P(AlgorithmsAndSizes, ProtocolDhExchange,
    testing::Combine(testing::Values(0,1),testing::Values(16u,24u,32u)));
}
