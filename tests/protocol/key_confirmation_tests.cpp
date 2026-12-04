#include <gtest/gtest.h>
#include "protocol/key_confirmation.hpp"
#include "protocol/key_exchange_session.hpp"
#include "key_confirmation_vectors.hpp"
#include <algorithm>
#include <future>
#include <stdexcept>
#include <tuple>

namespace {
using namespace protocol;
using Bytes=std::vector<std::byte>;
SessionID Id(){SessionID id{};for(unsigned i=0;i<id.size();++i)id[i]=static_cast<std::byte>(i);return id;}
std::array<std::byte,32> Key(){std::array<std::byte,32> key{};for(unsigned i=0;i<key.size();++i)key[i]=static_cast<std::byte>(i);return key;}
Bytes Unhex(std::string_view hex){
    auto digit=[](char c)->unsigned {if(c>='0'&&c<='9')return static_cast<unsigned>(c-'0');if(c>='a'&&c<='f')return static_cast<unsigned>(c-'a'+10);throw std::invalid_argument("invalid hex");};
    if(hex.size()%2)throw std::invalid_argument("odd hex size");
    Bytes bytes;for(std::size_t i=0;i<hex.size();i+=2)bytes.push_back(static_cast<std::byte>((digit(hex[i])<<4)|digit(hex[i+1])));return bytes;
}
class ConfirmationVector:public testing::TestWithParam<unsigned>{};
TEST_P(ConfirmationVector, IndependentWireAndHmacAnswer){
    const auto role=static_cast<Role>(GetParam());const auto expected=Unhex(confirmation_vectors.at(GetParam()));
    const auto actual=CreateKeyConfirmation(Id(),role,Key());
    ASSERT_EQ(actual.size(),49u);
    EXPECT_EQ(actual,expected);
    EXPECT_NO_THROW(VerifyKeyConfirmation(expected,Id(),role,Key()));
}
INSTANTIATE_TEST_SUITE_P(Roles,ConfirmationVector,testing::Values(0u,1u));
class ConfirmationMutation:public testing::TestWithParam<std::tuple<unsigned,unsigned>>{};
TEST_P(ConfirmationMutation, RejectsEveryChangedWireBit){
    const auto [role,bit]=GetParam();auto wire=Unhex(confirmation_vectors[role]);
    wire[bit/8]^=static_cast<std::byte>(1u<<(bit%8));
    EXPECT_THROW(VerifyKeyConfirmation(wire,Id(),static_cast<Role>(role),Key()),std::invalid_argument);
}
INSTANTIATE_TEST_SUITE_P(AllBits,ConfirmationMutation,testing::Combine(testing::Values(0u,1u),testing::Range(0u,49u*8)));
class ConfirmationExpectedInput:public testing::TestWithParam<std::tuple<int,unsigned>>{};
TEST_P(ConfirmationExpectedInput, RejectsWrongExpectedIdOrMacKey){
    const auto [field,bit]=GetParam();auto id=Id();auto key=Key();const auto wire=Unhex(confirmation_vectors[0]);
    if(field==0)id[bit/8]^=static_cast<std::byte>(1u<<(bit%8));else key[bit/8]^=static_cast<std::byte>(1u<<(bit%8));
    EXPECT_THROW(VerifyKeyConfirmation(wire,id,Role::Initiator,key),std::invalid_argument);
}
std::vector<std::tuple<int,unsigned>> InputBits(){std::vector<std::tuple<int,unsigned>> values;for(int f=0;f<2;++f)for(unsigned b=0;b<(f==0?128u:256u);++b)values.emplace_back(f,b);return values;}
INSTANTIATE_TEST_SUITE_P(Bits,ConfirmationExpectedInput,testing::ValuesIn(InputBits()));
class ConfirmationLength:public testing::TestWithParam<unsigned>{};
TEST_P(ConfirmationLength, RejectsEveryTruncatedLength){
    const auto wire=Unhex(confirmation_vectors[0]);
    EXPECT_THROW(VerifyKeyConfirmation(std::span(wire).first(GetParam()),Id(),Role::Initiator,Key()),std::invalid_argument);
}
INSTANTIATE_TEST_SUITE_P(Prefixes,ConfirmationLength,testing::Range(0u,49u));
TEST(ConfirmationValidation, TrailingDataAndInvalidRoles){
    const auto original=Unhex(confirmation_vectors[0]);
    for(auto size:{50u,51u,98u,4096u}){auto wire=original;wire.resize(size);
    EXPECT_THROW(VerifyKeyConfirmation(wire,Id(),Role::Initiator,Key()),std::invalid_argument);}
    for(int role:{-1,2,255,256}){
        EXPECT_THROW((void)CreateKeyConfirmation(Id(),static_cast<Role>(role),Key()),std::invalid_argument);
        EXPECT_THROW(VerifyKeyConfirmation(original,Id(),static_cast<Role>(role),Key()),std::invalid_argument);
    }
    EXPECT_THROW(VerifyKeyConfirmation(original,Id(),Role::Responder,Key()),std::invalid_argument);
}
TEST(ConfirmationValidation, RejectsAllWrongMacKeyLengthsAroundBoundary){
    for(std::size_t n=0;n<=65;++n){if(n==32)continue;SCOPED_TRACE(n);
        EXPECT_THROW((void)CreateKeyConfirmation(Id(),Role::Initiator,Bytes(n)),std::invalid_argument);
        EXPECT_THROW(VerifyKeyConfirmation(Unhex(confirmation_vectors[0]),Id(),Role::Initiator,Bytes(n)),std::invalid_argument);
    }
}
TEST(ConfirmationOwnership, UnalignedInputIsUnchangedAndOutputOwnsItsBytes){
    auto id=Id();auto key=Key();const auto wire=CreateKeyConfirmation(id,Role::Initiator,key);
    EXPECT_EQ(id,Id());
    EXPECT_EQ(key,Key());auto buffer=wire;buffer.insert(buffer.begin(),std::byte{255});buffer.push_back(std::byte{255});const auto saved=buffer;
    EXPECT_NO_THROW(VerifyKeyConfirmation(std::span(buffer).subspan(1,49),id,Role::Initiator,key));
    EXPECT_EQ(buffer,saved);
    id.fill(std::byte{255});key.fill(std::byte{255});
    EXPECT_EQ(wire,Unhex(confirmation_vectors[0]));
}
TEST(ConfirmationConcurrency, IndependentCalls){
    std::vector<std::future<bool>> jobs;
    for(unsigned i=0;i<8;++i)jobs.push_back(std::async(std::launch::async,[i]{
        const auto role=static_cast<Role>(i%2);const auto expected=Unhex(confirmation_vectors[i%2]);
        for(int n=0;n<20;++n){const auto wire=CreateKeyConfirmation(Id(),role,Key());if(wire!=expected)return false;VerifyKeyConfirmation(wire,Id(),role,Key());}return true;
    }));for(auto& job:jobs)EXPECT_TRUE(job.get());
}
SessionParams Params(){return {crypto::Algorithm::RC6,32,crypto::modes::CipherMode::CBC,crypto::padding::PaddingMode::PKCS7};}
void Unavailable(const KeyExchangeSession& s,ExchangeState state){EXPECT_EQ(s.State(),state);
    EXPECT_THROW((void)s.Keys(),std::logic_error);}
TEST(ConfirmationState, WrongOrderReflectionReplayAndLocalConfirmation){
    KeyExchangeSession a(Role::Initiator,Params(),Id()),b(Role::Responder,Params(),Id());
    EXPECT_THROW((void)a.CreateConfirmation(),std::logic_error);
    EXPECT_THROW(a.AcceptConfirmation({}),std::logic_error);
    EXPECT_THROW((void)b.CreateConfirmation(),std::logic_error);
    EXPECT_THROW(b.AcceptConfirmation({}),std::logic_error);
    const auto request=a.CreateRequest();
    EXPECT_THROW((void)a.CreateConfirmation(),std::logic_error);
    const auto response=b.AcceptRequest(request);
    EXPECT_THROW(b.AcceptConfirmation({}),std::logic_error);
    a.AcceptResponse(response);
    EXPECT_THROW(a.AcceptConfirmation({}),std::logic_error);
    const auto ca=a.CreateConfirmation(),cb=b.CreateConfirmation();
    EXPECT_THROW((void)a.CreateConfirmation(),std::logic_error);
    EXPECT_THROW((void)b.CreateConfirmation(),std::logic_error);
    EXPECT_THROW(a.AcceptConfirmation(ca),std::invalid_argument);
    EXPECT_THROW(b.AcceptConfirmation(cb),std::invalid_argument);
    Unavailable(a,ExchangeState::WaitingConfirmation);Unavailable(b,ExchangeState::WaitingConfirmation);
    a.AcceptConfirmation(cb);
    EXPECT_EQ(a.State(),ExchangeState::Confirmed);Unavailable(b,ExchangeState::WaitingConfirmation);
    b.AcceptConfirmation(ca);const auto ak=a.Keys(),bk=b.Keys();
    EXPECT_THROW(a.AcceptConfirmation(cb),std::logic_error);
    EXPECT_THROW(b.AcceptConfirmation(ca),std::logic_error);
    EXPECT_THROW((void)a.CreateConfirmation(),std::logic_error);
    EXPECT_EQ(a.Keys().send_encryption,ak.send_encryption);
    EXPECT_EQ(a.Keys().receive_encryption,ak.receive_encryption);
    EXPECT_EQ(a.Keys().send_mac,ak.send_mac);
    EXPECT_EQ(a.Keys().receive_mac,ak.receive_mac);
    EXPECT_EQ(b.Keys().send_mac,bk.send_mac);
    EXPECT_EQ(b.State(),ExchangeState::Confirmed);
}
class ConfirmationRecovery:public testing::TestWithParam<bool>{};
TEST_P(ConfirmationRecovery, AllMalformedMessagesPreserveStateAndValidRetryWorks){
    KeyExchangeSession a(Role::Initiator,Params(),Id()),b(Role::Responder,Params(),Id());
    a.AcceptResponse(b.AcceptRequest(a.CreateRequest()));const auto ca=a.CreateConfirmation(),cb=b.CreateConfirmation();
    auto& receiver=GetParam()?a:b;const auto& valid=GetParam()?cb:ca;
    for(unsigned bit=0;bit<valid.size()*8;++bit){auto bad=valid;bad[bit/8]^=static_cast<std::byte>(1u<<(bit%8));
        EXPECT_THROW(receiver.AcceptConfirmation(bad),std::invalid_argument);Unavailable(receiver,ExchangeState::WaitingConfirmation);}
    for(std::size_t n=0;n<valid.size();++n){EXPECT_THROW(receiver.AcceptConfirmation(std::span(valid).first(n)),std::invalid_argument);Unavailable(receiver,ExchangeState::WaitingConfirmation);}
    auto long_message=valid;long_message.push_back(std::byte{0});
    EXPECT_THROW(receiver.AcceptConfirmation(long_message),std::invalid_argument);
    receiver.AcceptConfirmation(valid);
    EXPECT_EQ(receiver.State(),ExchangeState::Confirmed);
    if(GetParam())b.AcceptConfirmation(ca);else a.AcceptConfirmation(cb);
    EXPECT_EQ(a.Keys().send_encryption,b.Keys().receive_encryption);
    EXPECT_EQ(a.Keys().receive_mac,b.Keys().send_mac);
}
INSTANTIATE_TEST_SUITE_P(BothPeers,ConfirmationRecovery,testing::Bool());
TEST(ConfirmationIsolation, SameIdButDifferentExchangeCannotConfirm){
    KeyExchangeSession a(Role::Initiator,Params(),Id()),b(Role::Responder,Params(),Id()),other_b(Role::Responder,Params(),Id());
    const auto request=a.CreateRequest();auto changed=protocol::DecodeKeyExchange(request);changed.salt[0]^=std::byte{1};
    const auto unused_response=other_b.AcceptRequest(protocol::EncodeKeyExchange(changed));(void)unused_response;
    a.AcceptResponse(b.AcceptRequest(request));const auto ca=a.CreateConfirmation(),cb=b.CreateConfirmation();
    const auto unrelated=other_b.CreateConfirmation();
    EXPECT_THROW(a.AcceptConfirmation(unrelated),std::invalid_argument);Unavailable(a,ExchangeState::WaitingConfirmation);
    a.AcceptConfirmation(cb);b.AcceptConfirmation(ca);
    EXPECT_EQ(a.Keys().send_mac,b.Keys().receive_mac);
}
}
