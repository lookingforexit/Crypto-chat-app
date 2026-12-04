#include <gtest/gtest.h>
#include "protocol/session_keys.hpp"
#include "protocol/key_exchange_session.hpp"
#include "crypto/key_derivation.hpp"
#include "session_keys_vectors.hpp"
#include "../crypto/dh_vectors.hpp"
#include <algorithm>
#include <future>
#include <limits>
#include <stdexcept>
#include <tuple>

namespace {
using namespace protocol;
using DH = crypto::DiffieHellman;
struct Input {
    DH::BigInt secret{64};
    SessionID id{};
    KeyExchangeMsg request{}, response{};
    Input() {
        for(unsigned i=0;i<id.size();++i)id[i]=static_cast<std::byte>(i);
        request.type=KeyExchangeType::Request;
        request.session_params={crypto::Algorithm::RC6,32,crypto::modes::CipherMode::CBC,crypto::padding::PaddingMode::PKCS7};
        request.public_key=4;
        for(unsigned i=0;i<request.salt.size();++i)request.salt[i]=static_cast<std::byte>(i);
        response=request;response.type=KeyExchangeType::Response;response.public_key=8;
    }
    SessionKeys Derive(Role role=Role::Initiator) const {
        return DeriveSessionKeys(secret,id,request,response,role);
    }
};
std::string Hex(std::span<const std::byte> bytes) {
    std::string result;
    for(auto b:bytes){const auto v=std::to_integer<unsigned>(b);result+="0123456789abcdef"[v>>4];result+="0123456789abcdef"[v&15];}
    return result;
}
void Same(const SessionKeys& a,const SessionKeys& b) {
    EXPECT_EQ(a.send_encryption,b.send_encryption);EXPECT_EQ(a.receive_encryption,b.receive_encryption);
    EXPECT_EQ(a.send_mac,b.send_mac);EXPECT_EQ(a.receive_mac,b.receive_mac);
}
void Different(const SessionKeys& a,const SessionKeys& b) {
    EXPECT_NE(a.send_encryption,b.send_encryption);EXPECT_NE(a.receive_encryption,b.receive_encryption);
    EXPECT_NE(a.send_mac,b.send_mac);EXPECT_NE(a.receive_mac,b.receive_mac);
}
class SessionKeysKnownAnswer:public testing::TestWithParam<std::size_t>{};
TEST_P(SessionKeysKnownAnswer, IndependentTranscriptAndHkdfAnswers) {
    const auto& v=session_vectors::values.at(GetParam());Input in;
    in.request.session_params.algorithm=static_cast<crypto::Algorithm>(v.algorithm);
    in.request.session_params.key_size=v.size;in.response.session_params=in.request.session_params;
    const auto a=in.Derive(),b=in.Derive(Role::Responder);
    EXPECT_EQ(Hex(a.send_encryption),v.keys[0]);EXPECT_EQ(Hex(a.receive_encryption),v.keys[1]);
    EXPECT_EQ(Hex(a.send_mac),v.keys[2]);EXPECT_EQ(Hex(a.receive_mac),v.keys[3]);
    EXPECT_EQ(Hex(b.receive_encryption),v.keys[0]);EXPECT_EQ(Hex(b.send_encryption),v.keys[1]);
    EXPECT_EQ(Hex(b.receive_mac),v.keys[2]);EXPECT_EQ(Hex(b.send_mac),v.keys[3]);
}
INSTANTIATE_TEST_SUITE_P(Independent,SessionKeysKnownAnswer,testing::Range(std::size_t{0},session_vectors::values.size()));
class SessionKeysParameters:public testing::TestWithParam<std::tuple<int,unsigned,int,int>>{};
TEST_P(SessionKeysParameters, LengthsDirectionsAndPurposeSeparation) {
    const auto [alg,size,mode,pad]=GetParam();Input in;
    in.request.session_params={static_cast<crypto::Algorithm>(alg),size,static_cast<crypto::modes::CipherMode>(mode),static_cast<crypto::padding::PaddingMode>(pad)};
    in.response.session_params=in.request.session_params;
    const auto a=in.Derive(),b=in.Derive(Role::Responder);
    EXPECT_EQ(a.send_encryption.size(),size);EXPECT_EQ(a.receive_encryption.size(),size);
    EXPECT_EQ(a.send_encryption,b.receive_encryption);EXPECT_EQ(a.receive_encryption,b.send_encryption);
    EXPECT_EQ(a.send_mac,b.receive_mac);EXPECT_EQ(a.receive_mac,b.send_mac);
    const std::array<std::span<const std::byte>,4> keys{a.send_encryption,a.receive_encryption,a.send_mac,a.receive_mac};
    for(unsigned i=0;i<keys.size();++i)for(unsigned j=i+1;j<keys.size();++j) {
        const auto n=std::min(keys[i].size(),keys[j].size());
        EXPECT_FALSE(std::equal(keys[i].begin(),keys[i].begin()+static_cast<std::ptrdiff_t>(n),keys[j].begin()));
    }
    Same(a,in.Derive());
}
INSTANTIATE_TEST_SUITE_P(All,SessionKeysParameters,testing::Combine(testing::Values(0,1),testing::Values(16u,24u,32u),testing::Range(0,7),testing::Range(0,4)));
class SessionKeysContext:public testing::TestWithParam<std::tuple<int,unsigned>>{};
TEST_P(SessionKeysContext, EveryContextPositionAffectsAllFourKeys) {
    const auto [field,index]=GetParam();Input in;const auto before=in.Derive();
    if(field==0)in.id[index/8]^=static_cast<std::byte>(1u<<(index%8));
    else if(field==1){in.request.salt[index/8]^=static_cast<std::byte>(1u<<(index%8));in.response.salt=in.request.salt;}
    else {
        auto& key=field==2?in.request.public_key:in.response.public_key;
        key^=DH::BigInt{0x80}<<((255-index)*8);
    }
    Different(before,in.Derive());
}
std::vector<std::tuple<int,unsigned>> ContextCases(){
    std::vector<std::tuple<int,unsigned>> values;
    for(int f=0;f<4;++f)for(unsigned i=0;i<(f==0?128u:256u);++i)values.emplace_back(f,i);
    return values;
}
INSTANTIATE_TEST_SUITE_P(Positions,SessionKeysContext,testing::ValuesIn(ContextCases()));
class SessionKeysChangedParams:public testing::TestWithParam<int>{};
TEST_P(SessionKeysChangedParams, AcceptedParameterChangesAreBoundToKeys) {
    Input in;const auto before=in.Derive();
    switch(GetParam()){
        case 0:in.request.session_params.algorithm=crypto::Algorithm::Camellia;break;
        case 1:in.request.session_params.key_size=16;break;
        case 2:in.request.session_params.cipher_mode=crypto::modes::CipherMode::CTR;break;
        case 3:in.request.session_params.padding_mode=crypto::padding::PaddingMode::ANSIX923;break;
    }
    in.response.session_params=in.request.session_params;
    const auto after=in.Derive();Different(before,after);
    if(GetParam()==1)EXPECT_FALSE(std::equal(after.send_encryption.begin(),after.send_encryption.end(),before.send_encryption.begin()));
}
INSTANTIATE_TEST_SUITE_P(Fields,SessionKeysChangedParams,testing::Range(0,4));
class SessionKeysTypes:public testing::TestWithParam<std::tuple<unsigned,unsigned>>{};
TEST_P(SessionKeysTypes, RejectsWrongTypeEvenWhenOtherTypeIsCorrect) {
    const auto [req,res]=GetParam();Input in;
    in.request.type=static_cast<KeyExchangeType>(req);in.response.type=static_cast<KeyExchangeType>(res);
    EXPECT_THROW((void)in.Derive(),std::invalid_argument);
}
INSTANTIATE_TEST_SUITE_P(Invalid,SessionKeysTypes,testing::Values(
    std::tuple{0u,0u},std::tuple{1u,1u},std::tuple{1u,0u},std::tuple{255u,1u},std::tuple{0u,255u},std::tuple{255u,255u}));
class SessionKeysMismatch:public testing::TestWithParam<std::tuple<bool,int>>{};
TEST_P(SessionKeysMismatch, RejectsDifferentValidParamsAndSalt) {
    const auto [request_side,field]=GetParam();Input in;
    auto& msg=request_side?in.request:in.response;
    switch(field){
        case 0:msg.session_params.algorithm=crypto::Algorithm::Camellia;break;
        case 1:msg.session_params.key_size=16;break;
        case 2:msg.session_params.cipher_mode=crypto::modes::CipherMode::CTR;break;
        case 3:msg.session_params.padding_mode=crypto::padding::PaddingMode::ANSIX923;break;
        case 4:msg.salt[0]^=std::byte{1};break;
    }
    EXPECT_THROW((void)in.Derive(),std::invalid_argument);
}
INSTANTIATE_TEST_SUITE_P(BothSides,SessionKeysMismatch,testing::Combine(testing::Bool(),testing::Range(0,5)));
TEST(SessionKeysValidation, InvalidRoleSecretAndPublicEncoding) {
    Input in;
    for(int role:{-1,2,255})EXPECT_THROW((void)in.Derive(static_cast<Role>(role)),std::invalid_argument);
    const DH::BigInt p(dh_vectors::modulus);
    for(const auto& secret:std::vector<DH::BigInt>{-1,0,1,p,p+1}){
        in.secret=secret;EXPECT_THROW((void)in.Derive(),std::invalid_argument);
    }
    in=Input{};
    for(bool request_side:{false,true})for(const auto& key:std::vector<DH::BigInt>{-1,p,p+1}){
        Input bad; (request_side?bad.request:bad.response).public_key=key;
        EXPECT_THROW((void)bad.Derive(),std::invalid_argument);
    }
}
TEST(SessionKeysValidation, InvalidParametersInEitherMessage) {
    for(bool req:{false,true})for(int field=0;field<4;++field){
        Input in;auto& params=(req?in.request:in.response).session_params;
        switch(field){
            case 0:params.algorithm=static_cast<crypto::Algorithm>(255);break;
            case 1:params.key_size=std::numeric_limits<std::size_t>::max();break;
            case 2:params.cipher_mode=static_cast<crypto::modes::CipherMode>(255);break;
            case 3:params.padding_mode=static_cast<crypto::padding::PaddingMode>(256);break;
        }
        EXPECT_THROW((void)in.Derive(),std::invalid_argument);
    }
}
TEST(SessionKeysContext, SecretAndPublicKeyOrderAffectKeys) {
    Input in;const auto before=in.Derive();in.secret=65;Different(before,in.Derive());
    in=Input{};std::swap(in.request.public_key,in.response.public_key);Different(before,in.Derive());
}
TEST(SessionKeysOwnership, DoesNotModifyInputsAndReturnsOwnedKeys) {
    Input in;const auto req=EncodeKeyExchange(in.request),res=EncodeKeyExchange(in.response);
    const auto id=in.id;const auto secret=in.secret;const auto keys=in.Derive();
    EXPECT_EQ(EncodeKeyExchange(in.request),req);EXPECT_EQ(EncodeKeyExchange(in.response),res);
    EXPECT_EQ(in.id,id);EXPECT_EQ(in.secret,secret);
    in.id.fill(std::byte{255});in.secret=2;
    Same(keys,Input{}.Derive());
}
TEST(SessionKeysConcurrency, IndependentDerivations) {
    std::vector<std::future<SessionKeys>> jobs;
    for(int i=0;i<8;++i)jobs.push_back(std::async(std::launch::async,[]{return Input{}.Derive();}));
    const auto expected=Input{}.Derive();for(auto& job:jobs)Same(expected,job.get());
}
TEST(SessionKeysIntegration, DifferentSessionIdsRejectConfirmationAndKeepKeysUnavailable) {
    Input input;SessionID other=input.id;other[0]^=std::byte{1};
    KeyExchangeSession a(Role::Initiator,input.request.session_params,input.id);
    KeyExchangeSession b(Role::Responder,input.request.session_params,other);
    a.AcceptResponse(b.AcceptRequest(a.CreateRequest()));
    EXPECT_EQ(a.State(),ExchangeState::KeysDerived);EXPECT_EQ(b.State(),ExchangeState::KeysDerived);
    const auto ca=a.CreateConfirmation(),cb=b.CreateConfirmation();
    EXPECT_THROW(a.AcceptConfirmation(cb),std::invalid_argument);
    EXPECT_THROW(b.AcceptConfirmation(ca),std::invalid_argument);
    EXPECT_EQ(a.State(),ExchangeState::WaitingConfirmation);
    EXPECT_EQ(b.State(),ExchangeState::WaitingConfirmation);
    EXPECT_THROW((void)a.Keys(),std::logic_error);
    EXPECT_THROW((void)b.Keys(),std::logic_error);
}
TEST(SessionKeysIntegration, ConstructorOwnsSessionIdAndDirectionalMacsAgree) {
    Input input;auto id=input.id;
    KeyExchangeSession a(Role::Initiator,input.request.session_params,id);
    KeyExchangeSession b(Role::Responder,input.request.session_params,id);
    id.fill(std::byte{255});
    a.AcceptResponse(b.AcceptRequest(a.CreateRequest()));
    const auto ca=a.CreateConfirmation(),cb=b.CreateConfirmation();
    a.AcceptConfirmation(cb);b.AcceptConfirmation(ca);
    EXPECT_EQ(a.State(),ExchangeState::Confirmed);EXPECT_EQ(b.State(),ExchangeState::Confirmed);
    const std::array<std::byte,3> message{std::byte{1},std::byte{0},std::byte{255}};
    EXPECT_EQ(crypto::HmacSha256(a.Keys().send_mac,message),crypto::HmacSha256(b.Keys().receive_mac,message));
    EXPECT_EQ(crypto::HmacSha256(b.Keys().send_mac,message),crypto::HmacSha256(a.Keys().receive_mac,message));
    EXPECT_NE(crypto::HmacSha256(a.Keys().send_mac,message),crypto::HmacSha256(a.Keys().receive_mac,message));
}
}
