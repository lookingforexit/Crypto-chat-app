#include <gtest/gtest.h>
#include "protocol/key_exchange_session.hpp"
#include "crypto/rc6.hpp"
#include "crypto/camellia.hpp"
#include "../crypto/dh_vectors.hpp"
#include <algorithm>
#include <future>
#include <limits>
#include <memory>
#include <stdexcept>
#include <tuple>
#include <type_traits>

namespace {
using protocol::KeyExchangeSession;
using protocol::Role;
using protocol::ExchangeState;
using protocol::SessionParams;
using protocol::KeyExchangeType;
using DH = crypto::DiffieHellman;
using Bytes = std::vector<std::byte>;
SessionParams Params() {
    return {crypto::Algorithm::RC6, 32, crypto::modes::CipherMode::CBC,
        crypto::padding::PaddingMode::PKCS7};
}
bool DirectionsMatch(const protocol::SessionKeys& a, const protocol::SessionKeys& b) {
    return a.send_encryption == b.receive_encryption && a.receive_encryption == b.send_encryption &&
           a.send_mac == b.receive_mac && a.receive_mac == b.send_mac;
}
void ExpectDirections(const protocol::SessionKeys& a, const protocol::SessionKeys& b) {
    EXPECT_EQ(a.send_encryption,b.receive_encryption);
    EXPECT_EQ(a.receive_encryption,b.send_encryption);
    EXPECT_EQ(a.send_mac,b.receive_mac);
    EXPECT_EQ(a.receive_mac,b.send_mac);
}
void ExpectSameKeys(const protocol::SessionKeys& a, const protocol::SessionKeys& b) {
    EXPECT_EQ(a.send_encryption,b.send_encryption);
    EXPECT_EQ(a.receive_encryption,b.receive_encryption);
    EXPECT_EQ(a.send_mac,b.send_mac);
    EXPECT_EQ(a.receive_mac,b.receive_mac);
}
void ExpectUnavailable(const KeyExchangeSession& session, ExchangeState state) {
    EXPECT_EQ(session.State(), state);
    EXPECT_THROW((void)session.Keys(), std::logic_error);
}
void Confirm(KeyExchangeSession& a, KeyExchangeSession& b) {
    ExpectUnavailable(a, ExchangeState::KeysDerived);
    ExpectUnavailable(b, ExchangeState::KeysDerived);
    const auto ca = a.CreateConfirmation();
    const auto cb = b.CreateConfirmation();
    ExpectUnavailable(a, ExchangeState::WaitingConfirmation);
    ExpectUnavailable(b, ExchangeState::WaitingConfirmation);
    a.AcceptConfirmation(cb);
    EXPECT_EQ(a.State(), ExchangeState::Confirmed);
    ExpectUnavailable(b, ExchangeState::WaitingConfirmation);
    b.AcceptConfirmation(ca);
    EXPECT_EQ(b.State(), ExchangeState::Confirmed);
}
void Finish(KeyExchangeSession& a, KeyExchangeSession& b, const Bytes& request) {
    const auto response = b.AcceptRequest(request);
    a.AcceptResponse(response); Confirm(a,b);
    EXPECT_EQ(a.State(), ExchangeState::Confirmed);
    EXPECT_EQ(b.State(), ExchangeState::Confirmed);
    ExpectDirections(a.Keys(), b.Keys());
}
static_assert(!std::is_copy_constructible_v<KeyExchangeSession>);
static_assert(!std::is_copy_assignable_v<KeyExchangeSession>);
static_assert(!std::is_move_constructible_v<KeyExchangeSession>);
static_assert(!std::is_move_assignable_v<KeyExchangeSession>);

class SessionConstructor : public testing::TestWithParam<std::tuple<int,int,int>> {};
TEST_P(SessionConstructor, RejectsInvalidParametersImmediately) {
    const auto [role, field, value] = GetParam();
    auto params = Params();
    switch (field) {
        case 0: params.algorithm = static_cast<crypto::Algorithm>(value); break;
        case 1: params.key_size = static_cast<std::size_t>(value); break;
        case 2: params.cipher_mode = static_cast<crypto::modes::CipherMode>(value); break;
        case 3: params.padding_mode = static_cast<crypto::padding::PaddingMode>(value); break;
    }
    EXPECT_THROW((void)KeyExchangeSession(static_cast<Role>(role), params, protocol::SessionID{}), std::invalid_argument);
}
INSTANTIATE_TEST_SUITE_P(Invalid, SessionConstructor, testing::Combine(
    testing::Values(0,1), testing::Range(0,4), testing::Values(-1,7,255,256,257,259,65536)));
TEST(SessionConstructor, InvalidRoleAndExtremeKeySize) {
    for (int role : {-1,2,255,256})
        EXPECT_THROW((void)KeyExchangeSession(static_cast<Role>(role), Params(), protocol::SessionID{}), std::invalid_argument);
    auto params = Params(); params.key_size = std::numeric_limits<std::size_t>::max();
    EXPECT_THROW((void)KeyExchangeSession(Role::Initiator, params, protocol::SessionID{}), std::invalid_argument);
}
class SessionExchange : public testing::TestWithParam<std::tuple<int,unsigned,int,int>> {};
TEST_P(SessionExchange, AllSettingsAndStateTransitions) {
    const auto [algorithm,size,mode,padding] = GetParam();
    const SessionParams params{static_cast<crypto::Algorithm>(algorithm),size,
        static_cast<crypto::modes::CipherMode>(mode),static_cast<crypto::padding::PaddingMode>(padding)};
    KeyExchangeSession a(Role::Initiator, params, protocol::SessionID{}), b(Role::Responder, params, protocol::SessionID{});
    ExpectUnavailable(a,ExchangeState::Created); ExpectUnavailable(b,ExchangeState::Created);
    const auto request = a.CreateRequest();
    ExpectUnavailable(a,ExchangeState::WaitingResponse);
    const auto req = protocol::DecodeKeyExchange(request);
    EXPECT_EQ(req.type,KeyExchangeType::Request);
    EXPECT_EQ(req.session_params.algorithm,params.algorithm);
    EXPECT_EQ(req.session_params.key_size,params.key_size);
    EXPECT_EQ(req.session_params.cipher_mode,params.cipher_mode);
    EXPECT_EQ(req.session_params.padding_mode,params.padding_mode);
    const auto response = b.AcceptRequest(request);
    EXPECT_EQ(b.State(),ExchangeState::KeysDerived);
    ExpectUnavailable(a,ExchangeState::WaitingResponse);
    const auto res = protocol::DecodeKeyExchange(response);
    EXPECT_EQ(res.type,KeyExchangeType::Response); EXPECT_EQ(res.salt,req.salt);
    a.AcceptResponse(response); Confirm(a,b);
    EXPECT_EQ(a.State(),ExchangeState::Confirmed);
    EXPECT_EQ(a.Keys().send_encryption.size(),size); EXPECT_EQ(a.Keys().receive_encryption.size(),size); ExpectDirections(a.Keys(), b.Keys());
}
INSTANTIATE_TEST_SUITE_P(AllParameters, SessionExchange, testing::Combine(
    testing::Values(0,1),testing::Values(16u,24u,32u),testing::Range(0,7),testing::Range(0,4)));
TEST(SessionState, RejectsAllWrongOperationsWithoutChangingKeys) {
    KeyExchangeSession a(Role::Initiator,Params(),protocol::SessionID{}),b(Role::Responder,Params(),protocol::SessionID{});
    EXPECT_THROW((void)a.AcceptRequest({}),std::logic_error);
    EXPECT_THROW(a.AcceptResponse({}),std::logic_error);
    EXPECT_THROW((void)b.CreateRequest(),std::logic_error);
    EXPECT_THROW(b.AcceptResponse({}),std::logic_error);
    ExpectUnavailable(a,ExchangeState::Created);ExpectUnavailable(b,ExchangeState::Created);
    const auto request=a.CreateRequest();
    EXPECT_THROW((void)a.CreateRequest(),std::logic_error);
    EXPECT_THROW((void)a.AcceptRequest(request),std::logic_error);
    const auto response=b.AcceptRequest(request);
    EXPECT_THROW((void)b.AcceptRequest(request),std::logic_error);
    EXPECT_THROW((void)b.CreateRequest(),std::logic_error);
    EXPECT_THROW(b.AcceptResponse(response),std::logic_error);
    ExpectUnavailable(b,ExchangeState::KeysDerived);
    a.AcceptResponse(response);
    EXPECT_THROW(a.AcceptResponse(response),std::logic_error);
    Confirm(a,b);
    const auto ak=a.Keys(),bk=b.Keys();
    EXPECT_THROW((void)a.CreateRequest(),std::logic_error);
    EXPECT_THROW((void)a.AcceptRequest(request),std::logic_error);
    EXPECT_THROW(a.AcceptResponse(response),std::logic_error);
    EXPECT_THROW((void)b.AcceptRequest(request),std::logic_error);
    ExpectSameKeys(a.Keys(),ak);ExpectSameKeys(b.Keys(),bk);
    EXPECT_EQ(a.State(),ExchangeState::Confirmed);EXPECT_EQ(b.State(),ExchangeState::Confirmed);
}
class SessionMismatch : public testing::TestWithParam<std::tuple<bool,unsigned>> {};
TEST_P(SessionMismatch, RejectsValidButUnexpectedParametersAndAllowsRetry) {
    const auto [response_side, field] = GetParam();
    KeyExchangeSession a(Role::Initiator, Params(), protocol::SessionID{}),b(Role::Responder, Params(), protocol::SessionID{});
    const auto request = a.CreateRequest();
    const auto valid = response_side ? b.AcceptRequest(request) : request;
    auto decoded = protocol::DecodeKeyExchange(valid);
    switch (field) {
        case 0: decoded.session_params.algorithm = crypto::Algorithm::Camellia; break;
        case 1: decoded.session_params.key_size = 16; break;
        case 2: decoded.session_params.cipher_mode = crypto::modes::CipherMode::CTR; break;
        case 3: decoded.session_params.padding_mode = crypto::padding::PaddingMode::ANSIX923; break;
    }
    const auto bad = protocol::EncodeKeyExchange(decoded);
    if (response_side) {
        EXPECT_THROW(a.AcceptResponse(bad),std::invalid_argument);
        ExpectUnavailable(a,ExchangeState::WaitingResponse);
        a.AcceptResponse(valid); Confirm(a,b); ExpectDirections(a.Keys(), b.Keys());
    } else {
        EXPECT_THROW((void)b.AcceptRequest(bad),std::invalid_argument);
        ExpectUnavailable(b,ExchangeState::Created); Finish(a,b,request);
    }
}
INSTANTIATE_TEST_SUITE_P(BothDirections, SessionMismatch,
    testing::Combine(testing::Bool(),testing::Range(0u,4u)));
TEST(SessionValidation, WrongMessageTypeAndEveryInvalidHeaderField) {
    KeyExchangeSession a(Role::Initiator, Params(), protocol::SessionID{}),b(Role::Responder, Params(), protocol::SessionID{});
    const auto request = a.CreateRequest();
    auto wrong = request; wrong[0] = std::byte{1};
    EXPECT_THROW((void)b.AcceptRequest(wrong),std::invalid_argument);
    for (unsigned i=0;i<5;++i) {
        auto bad=request;bad[i]=std::byte{255};
        EXPECT_THROW((void)b.AcceptRequest(bad),std::invalid_argument);
        ExpectUnavailable(b,ExchangeState::Created);
    }
    const auto response=b.AcceptRequest(request);
    wrong=response;wrong[0]=std::byte{0};
    EXPECT_THROW(a.AcceptResponse(wrong),std::invalid_argument);
    for (unsigned i=0;i<5;++i) {
        auto bad=response;bad[i]=std::byte{255};
        EXPECT_THROW(a.AcceptResponse(bad),std::invalid_argument);
        ExpectUnavailable(a,ExchangeState::WaitingResponse);
    }
    a.AcceptResponse(response); Confirm(a,b);ExpectDirections(a.Keys(), b.Keys());
}
TEST(SessionValidation, EveryTruncatedLengthAndTrailingBytesPreserveState) {
    KeyExchangeSession a(Role::Initiator, Params(), protocol::SessionID{}),b(Role::Responder, Params(), protocol::SessionID{});
    const auto request=a.CreateRequest();
    for(std::size_t n=0;n<request.size();++n) {
        SCOPED_TRACE(n);
        EXPECT_THROW((void)b.AcceptRequest(std::span(request).first(n)),std::invalid_argument);
        ExpectUnavailable(b,ExchangeState::Created);
    }
    auto extended=request;extended.push_back(std::byte{0});
    EXPECT_THROW((void)b.AcceptRequest(extended),std::invalid_argument);
    const auto response=b.AcceptRequest(request);
    for(std::size_t n=0;n<response.size();++n) {
        SCOPED_TRACE(n);
        EXPECT_THROW(a.AcceptResponse(std::span(response).first(n)),std::invalid_argument);
        ExpectUnavailable(a,ExchangeState::WaitingResponse);
    }
    extended=response;extended.insert(extended.end(),response.begin(),response.end());
    EXPECT_THROW(a.AcceptResponse(extended),std::invalid_argument);
    a.AcceptResponse(response); Confirm(a,b);ExpectDirections(a.Keys(), b.Keys());
}
TEST(SessionValidation, EverySaltBitIsCheckedAndRetryRemainsPossible) {
    KeyExchangeSession a(Role::Initiator, Params(), protocol::SessionID{}),b(Role::Responder, Params(), protocol::SessionID{});
    const auto response=b.AcceptRequest(a.CreateRequest());
    for(unsigned bit=0;bit<256;++bit) {
        SCOPED_TRACE(bit);
        auto msg=protocol::DecodeKeyExchange(response);
        msg.salt[bit/8]^=static_cast<std::byte>(1u<<(bit%8));
        EXPECT_THROW(a.AcceptResponse(protocol::EncodeKeyExchange(msg)),std::invalid_argument);
        ExpectUnavailable(a,ExchangeState::WaitingResponse);
    }
    a.AcceptResponse(response); Confirm(a,b);ExpectDirections(a.Keys(), b.Keys());
}
class SessionPublicKey : public testing::TestWithParam<std::tuple<bool,int>> {};
TEST_P(SessionPublicKey, RejectsInvalidPeerKeyAndPreservesState) {
    const auto [response_side,which]=GetParam();
    KeyExchangeSession a(Role::Initiator, Params(), protocol::SessionID{}),b(Role::Responder, Params(), protocol::SessionID{});
    const auto request=a.CreateRequest();
    const auto valid=response_side?b.AcceptRequest(request):request;
    auto msg=protocol::DecodeKeyExchange(valid);
    const DH::BigInt p(dh_vectors::modulus);
    const std::array<DH::BigInt,4> invalid{DH::BigInt{0},DH::BigInt{1},p-1,p-2};
    auto bad=valid;
    if(which<4) {
        msg.public_key=invalid[static_cast<std::size_t>(which)];bad=protocol::EncodeKeyExchange(msg);
    } else std::fill(bad.begin()+5,bad.begin()+261,std::byte{255});
    if(response_side) {
        EXPECT_THROW(a.AcceptResponse(bad),std::invalid_argument);
        ExpectUnavailable(a,ExchangeState::WaitingResponse);
        a.AcceptResponse(valid); Confirm(a,b);ExpectDirections(a.Keys(), b.Keys());
    } else {
        EXPECT_THROW((void)b.AcceptRequest(bad),std::invalid_argument);
        ExpectUnavailable(b,ExchangeState::Created);Finish(a,b,request);
    }
}
INSTANTIATE_TEST_SUITE_P(BothDirections,SessionPublicKey,testing::Combine(testing::Bool(),testing::Range(0,5)));
TEST(SessionOwnership, ConstructorCopiesParametersAndInputsAreNotModified) {
    auto params=Params();
    KeyExchangeSession a(Role::Initiator, params, protocol::SessionID{}),b(Role::Responder, params, protocol::SessionID{});
    params.key_size=7;
    auto request=a.CreateRequest();const auto original=request;
    auto storage=request;storage.insert(storage.begin(),std::byte{255});storage.push_back(std::byte{255});
    const auto before=storage;
    auto response=b.AcceptRequest(std::span(storage).subspan(1,request.size()));
    EXPECT_EQ(storage,before);EXPECT_EQ(request,original);
    const auto saved_response=response;
    a.AcceptResponse(response); Confirm(a,b);EXPECT_EQ(response,saved_response);
    const auto key=a.Keys();
    request.assign(request.size(),std::byte{0});response.assign(response.size(),std::byte{0});
    ExpectSameKeys(a.Keys(), key);ExpectDirections(a.Keys(), b.Keys());
}
TEST(SessionIsolation, AResponseFromAnotherExchangeIsRejected) {
    KeyExchangeSession a(Role::Initiator, Params(), protocol::SessionID{}),b(Role::Responder, Params(), protocol::SessionID{});
    const auto request=a.CreateRequest();
    // A deterministic different salt avoids probabilistic uniqueness assertions.
    auto other_request=protocol::DecodeKeyExchange(request);other_request.salt[0]^=std::byte{1};
    KeyExchangeSession other_b(Role::Responder, Params(), protocol::SessionID{});
    const auto unrelated=other_b.AcceptRequest(protocol::EncodeKeyExchange(other_request));
    EXPECT_THROW(a.AcceptResponse(unrelated),std::invalid_argument);
    ExpectUnavailable(a,ExchangeState::WaitingResponse);Finish(a,b,request);
}
class SessionCipher : public testing::TestWithParam<std::tuple<int,unsigned>> {};
TEST_P(SessionCipher, DerivedKeyEncryptsAndDecryptsBlocks) {
    const auto [alg,size]=GetParam();auto params=Params();
    params.algorithm=static_cast<crypto::Algorithm>(alg);params.key_size=size;
    KeyExchangeSession a(Role::Initiator, params, protocol::SessionID{}),b(Role::Responder, params, protocol::SessionID{});
    Finish(a,b,a.CreateRequest());
    auto make_cipher=[alg]() -> std::unique_ptr<crypto::cipher::SymmetricCipher> {
        if(alg==0)return std::make_unique<crypto::cipher::RC6>();
        return std::make_unique<crypto::cipher::Camellia>();
    };
    auto sender=make_cipher(),receiver=make_cipher();sender->SetKey(a.Keys().send_encryption);receiver->SetKey(b.Keys().receive_encryption);
    for(unsigned n=0;n<16;++n) {
        Bytes block(16);for(unsigned i=0;i<16;++i)block[i]=static_cast<std::byte>((n*31+i)&255);
        EXPECT_EQ(receiver->DecryptBlock(sender->EncryptBlock(block)),block);
    }
}
INSTANTIATE_TEST_SUITE_P(AlgorithmsAndSizes,SessionCipher,testing::Combine(testing::Values(0,1),testing::Values(16u,24u,32u)));
TEST(SessionConcurrency, SeparateSessionsCanExchangeInParallel) {
    std::vector<std::future<bool>> jobs;
    for(int i=0;i<4;++i)jobs.push_back(std::async(std::launch::async,[] {
        KeyExchangeSession a(Role::Initiator, Params(), protocol::SessionID{}),b(Role::Responder, Params(), protocol::SessionID{});
        a.AcceptResponse(b.AcceptRequest(a.CreateRequest())); Confirm(a,b);
        return a.State()==ExchangeState::Confirmed&&DirectionsMatch(a.Keys(),b.Keys());
    }));
    for(auto& job:jobs)EXPECT_TRUE(job.get());
}
}
