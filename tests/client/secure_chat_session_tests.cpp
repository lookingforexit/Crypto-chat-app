#include "client/secure_chat_session.hpp"

#include <gtest/gtest.h>
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <tuple>

namespace {
    protocol::SessionParams Params(
        crypto::Algorithm algorithm = crypto::Algorithm::RC6,
        crypto::modes::CipherMode mode = crypto::modes::CipherMode::CBC,
        std::size_t key_size = 16
    ) {
        return {algorithm, key_size, mode, crypto::padding::PaddingMode::PKCS7};
    }

    void Exchange(client::SecureChatSession& alice, client::SecureChatSession& bob) {
        const auto request = alice.CreateRequest();
        const auto response = bob.AcceptRequest(request);
        alice.AcceptResponse(response);
    }

    std::string Data(std::size_t size) {
        std::string data(size, '\0');

        for (std::size_t i = 0; i < size; ++i) {
            data[i] = static_cast<char>(i % 251);
        }

        return data;
    }

    protocol::TransferID OfferID(const std::vector<protocol::ControlMessage>& controls) {
        return std::get<protocol::TransferOffer>(controls.at(0).payload).message.header.transfer_id;
    }

    class SecureChatTest : public testing::Test {
    protected:
        std::filesystem::path dir;

        void SetUp() override {
            auto pattern = (std::filesystem::temp_directory_path() / "chat-session-XXXXXX").string();
            const auto path = mkdtemp(pattern.data());
            ASSERT_NE(path, nullptr);
            dir = path;
        }

        void TearDown() override {
            std::error_code error;
            std::filesystem::remove_all(dir, error);
        }

        std::fstream File(const char* name) {
            return std::fstream(dir / name, std::ios::binary | std::ios::in | std::ios::out | std::ios::trunc);
        }

        void Deliver(client::SecureChatSession& sender, client::SecureChatSession& receiver,
                     const protocol::TransferID& id, bool reverse = false) {
            std::vector<protocol::TransferChunk> chunks;

            while (auto chunk = sender.NextChunk(id)) {
                chunks.push_back(std::move(*chunk));
            }

            if (reverse) {
                std::reverse(chunks.begin(), chunks.end());
            }

            for (const auto& chunk : chunks) {
                EXPECT_TRUE(receiver.AcceptChunk(chunk));
                EXPECT_FALSE(receiver.AcceptChunk(chunk));
            }
        }
    };

    using CipherParam = std::tuple<crypto::Algorithm, crypto::modes::CipherMode, std::size_t>;

    class SecureChatCiphers : public SecureChatTest, public testing::WithParamInterface<CipherParam> {};
}

TEST_P(SecureChatCiphers, BidirectionalFileTransfer) {
    const auto [algorithm, mode, key_size] = GetParam();
    const auto params = Params(algorithm, mode, key_size);
    client::SecureChatSession alice(protocol::Role::Initiator, params, {});
    client::SecureChatSession bob(protocol::Role::Responder, params, {});
    Exchange(alice, bob);

    for (const bool reverse : {false, true}) {
        auto& sender = reverse ? bob : alice;
        auto& receiver = reverse ? alice : bob;
        const auto plain = Data(reverse ? 0 : 4097);
        std::istringstream input(plain);
        auto encrypted = File("encrypted");
        auto received = File("received");
        const auto offer = sender.PrepareTransfer(input, encrypted);
        const auto events = receiver.AcceptControl(offer);
        ASSERT_EQ(events.size(), 1u);
        const auto id = OfferID(events);
        const auto& header = std::get<protocol::TransferOffer>(events[0].payload).message.header;
        EXPECT_EQ(header.iv.size(), mode == crypto::modes::CipherMode::ECB ? 0u : 16u);

        if (mode == crypto::modes::CipherMode::RandomDelta) {
            EXPECT_EQ(std::to_integer<unsigned>(header.iv.back()) & 1, 1u);
        }

        receiver.StartReceive(id, received);
        Deliver(sender, receiver, id, true);
        EXPECT_EQ(receiver.ReceivedBytes(id), header.ciphertext_size);
        std::ostringstream output;
        receiver.DecryptTransfer(id, output);
        receiver.FinishReceiving(id);
        EXPECT_EQ(output.str(), plain);
        EXPECT_TRUE(receiver.AcceptControl(offer).empty());
        EXPECT_THROW(receiver.DecryptTransfer(id, output), std::invalid_argument);
        sender.FinishSending(id);
        EXPECT_THROW((void)sender.NextChunk(id), std::invalid_argument);
    }
}

INSTANTIATE_TEST_SUITE_P(AllParameters, SecureChatCiphers,
    testing::Combine(
        testing::Values(crypto::Algorithm::RC6, crypto::Algorithm::Camellia),
        testing::Values(crypto::modes::CipherMode::ECB, crypto::modes::CipherMode::CBC,
            crypto::modes::CipherMode::PCBC, crypto::modes::CipherMode::CFB,
            crypto::modes::CipherMode::OFB, crypto::modes::CipherMode::CTR,
            crypto::modes::CipherMode::RandomDelta),
        testing::Values(std::size_t{16}, std::size_t{24}, std::size_t{32})));

TEST_F(SecureChatTest, RequiresCompletedExchange) {
    client::SecureChatSession alice(protocol::Role::Initiator, Params(), {});
    client::SecureChatSession bob(protocol::Role::Responder, Params(), {});
    std::istringstream input("hello");
    auto encrypted = File("encrypted");
    EXPECT_THROW((void)alice.PrepareTransfer(input, encrypted), std::logic_error);
    alice.AcceptResponse(bob.AcceptRequest(alice.CreateRequest()));
    EXPECT_EQ(alice.State(), protocol::ExchangeState::Ready);
    EXPECT_NO_THROW((void)alice.PrepareTransfer(input, encrypted));
}

TEST_F(SecureChatTest, QueuesGapsAndProcessesCancelInOrder) {
    client::SecureChatSession alice(protocol::Role::Initiator, Params(), {});
    client::SecureChatSession bob(protocol::Role::Responder, Params(), {});
    Exchange(alice, bob);
    std::istringstream first("first");
    std::istringstream second("second");
    auto file1 = File("first");
    auto file2 = File("second");
    const auto offer1 = alice.PrepareTransfer(first, file1);
    const auto offer2 = alice.PrepareTransfer(second, file2);
    EXPECT_TRUE(bob.AcceptControl(offer2).empty());
    EXPECT_TRUE(bob.AcceptControl(offer2).empty());
    ASSERT_EQ(bob.MissingControlSequence(), 0u);
    EXPECT_EQ(alice.ResendControl(0), offer1);
    EXPECT_EQ(alice.ResendControl(1), offer2);
    EXPECT_THROW((void)alice.ResendControl(2), std::out_of_range);
    const auto events = bob.AcceptControl(alice.ResendControl(0));
    ASSERT_EQ(events.size(), 2u);
    EXPECT_EQ(events[0].sequence, 0u);
    EXPECT_EQ(events[1].sequence, 1u);
    EXPECT_FALSE(bob.MissingControlSequence());
    const auto id = OfferID(events);
    auto receive = File("receive");
    bob.StartReceive(id, receive);
    auto chunk = alice.NextChunk(id);
    ASSERT_TRUE(chunk);
    bob.AcceptChunk(*chunk);
    const auto cancel = alice.CancelTransfer(id);
    ASSERT_EQ(bob.AcceptControl(cancel).size(), 1u);
    EXPECT_THROW((void)alice.NextChunk(id), std::invalid_argument);
    EXPECT_THROW(bob.AcceptChunk(*chunk), std::invalid_argument);
    EXPECT_TRUE(bob.AcceptControl(offer1).empty());
    EXPECT_TRUE(bob.AcceptControl(cancel).empty());
    EXPECT_THROW(bob.StartReceive(id, receive), std::invalid_argument);
}

TEST_F(SecureChatTest, ReceiverCanCancelTransfer) {
    client::SecureChatSession alice(protocol::Role::Initiator, Params(), {});
    client::SecureChatSession bob(protocol::Role::Responder, Params(), {});
    Exchange(alice, bob);
    std::istringstream input("hello");
    auto encrypted = File("encrypted");
    const auto id = OfferID(bob.AcceptControl(alice.PrepareTransfer(input, encrypted)));
    const auto cancel = bob.CancelTransfer(id);
    ASSERT_EQ(alice.AcceptControl(cancel).size(), 1u);
    EXPECT_THROW((void)alice.NextChunk(id), std::invalid_argument);
    EXPECT_TRUE(alice.AcceptControl(cancel).empty());
}

TEST_F(SecureChatTest, CancelledPreparationDoesNotLeaveControlGap) {
    client::SecureChatSession alice(protocol::Role::Initiator, Params(), {});
    client::SecureChatSession bob(protocol::Role::Responder, Params(), {});
    Exchange(alice, bob);
    std::istringstream input("hello");
    auto encrypted = File("encrypted");
    std::atomic_bool cancel{true};
    EXPECT_THROW((void)alice.PrepareTransfer(input, encrypted, &cancel), client::OperationCancelled);
    cancel = false;
    const auto events = bob.AcceptControl(alice.PrepareTransfer(input, encrypted, &cancel));
    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events.front().sequence, 0u);
    const auto id = OfferID(events);
    cancel = true;
    EXPECT_THROW((void)alice.NextChunk(id, &cancel), client::OperationCancelled);
    auto received = File("received");
    bob.StartReceive(id, received);
    Deliver(alice, bob, id);
    std::ostringstream output;
    EXPECT_THROW(bob.DecryptTransfer(id, output, &cancel), client::OperationCancelled);
    EXPECT_TRUE(output.str().empty());
    cancel = false;
    bob.DecryptTransfer(id, output, &cancel);
    bob.FinishReceiving(id);
    EXPECT_EQ(output.str(), "hello");
}

TEST_F(SecureChatTest, LimitsAndInvalidStreamsDoNotCreateOffers) {
    client::SecureChatSession alice(protocol::Role::Initiator, Params(), {}, 32);
    client::SecureChatSession bob(protocol::Role::Responder, Params(), {}, 32);
    Exchange(alice, bob);
    std::istringstream input(Data(33));
    auto encrypted = File("encrypted");
    EXPECT_THROW((void)alice.PrepareTransfer(input, encrypted), std::length_error);
    EXPECT_THROW((void)alice.ResendControl(0), std::out_of_range);
    EXPECT_THROW((void)alice.PrepareTransfer(encrypted, encrypted), std::invalid_argument);
    input.str("hello");
    const auto events = bob.AcceptControl(alice.PrepareTransfer(input, encrypted));
    const auto id = OfferID(events);
    EXPECT_THROW(bob.StartReceive(id, encrypted), std::invalid_argument);
    auto received = File("received");
    bob.StartReceive(id, received);
    EXPECT_THROW(bob.StartReceive(id, received), std::logic_error);
    Deliver(alice, bob, id);
    EXPECT_THROW(bob.DecryptTransfer(id, received), std::invalid_argument);
    std::ostringstream output;
    bob.DecryptTransfer(id, output);
    bob.FinishReceiving(id);
    EXPECT_EQ(output.str(), "hello");
}

namespace {
    std::unique_ptr<protocol::KeyExchangeSession> ExchangePeer(
        client::SecureChatSession& receiver,
        protocol::SessionParams params
    ) {
        auto peer = std::make_unique<protocol::KeyExchangeSession>(protocol::Role::Initiator, params);
        peer->AcceptResponse(receiver.AcceptRequest(peer->CreateRequest()));

        return peer;
    }

    protocol::ControlMessage PeerOffer(std::uint64_t sequence, std::size_t iv_size = 16) {
        protocol::SecureMessage secure{};
        secure.header.sequence = sequence;
        secure.header.ciphertext_size = 16;
        secure.header.iv.resize(iv_size, std::byte{1});
        secure.header.transfer_id[0] = static_cast<std::byte>(sequence + 1);

        return {{}, sequence, protocol::TransferOffer{secure}};
    }

    class CancellingBuffer final : public std::stringbuf {
    public:
        CancellingBuffer(std::string data, std::atomic_bool& cancel)
            : std::stringbuf(std::move(data)), cancel_(cancel) {}

    protected:
        std::streamsize xsgetn(char* output, std::streamsize count) override {
            const auto read = std::stringbuf::xsgetn(output, count);
            cancel_.store(true);
            return read;
        }

    private:
        std::atomic_bool& cancel_;
    };
}

TEST_F(SecureChatTest, RejectsInvalidIVSizeSequenceAndLimits) {
    for (int change = 0; change < 5; ++change) {
        client::SecureChatSession receiver(protocol::Role::Responder, Params(), {}, 1024);
        const auto peer = ExchangePeer(receiver, Params());
        auto msg = PeerOffer(0);
        auto& offer = std::get<protocol::TransferOffer>(msg.payload).message;

        switch (change) {
            case 0: offer.header.iv.clear(); break;
            case 1: offer.header.ciphertext_size = 1025; break;
            case 2: offer.header.ciphertext_size = 17; break;
            case 3: msg.sequence = 64; break;
            case 4: msg.sequence = std::numeric_limits<std::uint64_t>::max(); break;
        }

        const auto data = protocol::EncodeControlMessage(msg);
        EXPECT_THROW((void)receiver.AcceptControl(data), std::invalid_argument);
    }
}

TEST_F(SecureChatTest, RejectsMessageSequenceReuse) {
    client::SecureChatSession receiver(protocol::Role::Responder, Params(), {});
    const auto peer = ExchangePeer(receiver, Params());
    const auto first = protocol::EncodeControlMessage(PeerOffer(0));
    ASSERT_EQ(receiver.AcceptControl(first).size(), 1u);
    auto repeated = PeerOffer(1);
    std::get<protocol::TransferOffer>(repeated.payload).message.header.sequence = 0;
    EXPECT_THROW((void)receiver.AcceptControl(protocol::EncodeControlMessage(repeated)),
                 std::invalid_argument);
}

TEST_F(SecureChatTest, RejectsConflictingQueuedControl) {
    client::SecureChatSession receiver(protocol::Role::Responder, Params(), {});
    const auto peer = ExchangePeer(receiver, Params());
    auto msg = PeerOffer(1);
    EXPECT_TRUE(receiver.AcceptControl(protocol::EncodeControlMessage(msg)).empty());
    std::get<protocol::TransferOffer>(msg.payload).message.header.iv[0] ^= std::byte{1};
    EXPECT_THROW((void)receiver.AcceptControl(protocol::EncodeControlMessage(msg)),
                 std::invalid_argument);
    EXPECT_EQ(receiver.MissingControlSequence(), 0u);
    EXPECT_EQ(receiver.AcceptControl(protocol::EncodeControlMessage(PeerOffer(0))).size(), 2u);
}

TEST_F(SecureChatTest, MidPreparationCancelBurnsMessageNumberButNotControlNumber) {
    client::SecureChatSession alice(protocol::Role::Initiator, Params(), {});
    client::SecureChatSession bob(protocol::Role::Responder, Params(), {});
    Exchange(alice, bob);
    std::atomic_bool cancel{false};
    CancellingBuffer buffer(Data(200000), cancel);
    std::istream source(&buffer);
    auto partial = File("partial");
    EXPECT_THROW((void)alice.PrepareTransfer(source, partial, &cancel), client::OperationCancelled);
    EXPECT_THROW((void)alice.ResendControl(0), std::out_of_range);
    std::istringstream input("next");
    auto encrypted = File("encrypted");
    const auto events = bob.AcceptControl(alice.PrepareTransfer(input, encrypted));
    ASSERT_EQ(events.size(), 1u);
    EXPECT_EQ(events[0].sequence, 0u);
    EXPECT_EQ(std::get<protocol::TransferOffer>(events[0].payload).message.header.sequence, 1u);
}

TEST_F(SecureChatTest, InvalidQueuedOfferDoesNotPartiallyApplyBatch) {
    client::SecureChatSession receiver(protocol::Role::Responder, Params(), {});
    const auto peer = ExchangePeer(receiver, Params());
    const auto first = PeerOffer(0);
    auto invalid = PeerOffer(1, 0);
    EXPECT_TRUE(receiver.AcceptControl(protocol::EncodeControlMessage(invalid)).empty());
    const auto first_bytes = protocol::EncodeControlMessage(first);
    EXPECT_THROW((void)receiver.AcceptControl(first_bytes), std::invalid_argument);
    auto output = File("output");
    const auto id = std::get<protocol::TransferOffer>(first.payload).message.header.transfer_id;
    EXPECT_THROW(receiver.StartReceive(id, output), std::invalid_argument);
    const auto events = receiver.AcceptControl(first_bytes);
    ASSERT_EQ(events.size(), 1u);
    EXPECT_NO_THROW(receiver.StartReceive(id, output));
}

TEST_F(SecureChatTest, ActiveTransfersAreBoundedAndCancelReleasesSlot) {
    client::SecureChatSession alice(protocol::Role::Initiator, Params(), {});
    client::SecureChatSession bob(protocol::Role::Responder, Params(), {});
    Exchange(alice, bob);
    std::array<std::fstream, 8> files;
    std::array<protocol::TransferID, 8> ids{};

    for (std::size_t i = 0; i < files.size(); ++i) {
        files[i] = File(std::to_string(i).c_str());
        std::istringstream input("hello");
        ids[i] = OfferID(bob.AcceptControl(alice.PrepareTransfer(input, files[i])));
    }

    std::istringstream input("next");
    auto extra = File("extra");
    EXPECT_THROW((void)alice.PrepareTransfer(input, extra), std::length_error);
    EXPECT_EQ(bob.AcceptControl(alice.CancelTransfer(ids[0])).size(), 1u);
    EXPECT_EQ(bob.AcceptControl(alice.PrepareTransfer(input, extra)).size(), 1u);
}

TEST_F(SecureChatTest, ResendHistoryIsBounded) {
    client::SecureChatSession alice(protocol::Role::Initiator, Params(), {});
    client::SecureChatSession bob(protocol::Role::Responder, Params(), {});
    Exchange(alice, bob);
    std::vector<std::byte> last;

    for (std::size_t i = 0; i < 33; ++i) {
        std::istringstream input("hello");
        auto encrypted = File("encrypted");
        const auto id = OfferID(bob.AcceptControl(alice.PrepareTransfer(input, encrypted)));
        last = alice.CancelTransfer(id);
        EXPECT_EQ(bob.AcceptControl(last).size(), 1u);
    }

    EXPECT_THROW((void)alice.ResendControl(0), std::out_of_range);
    EXPECT_EQ(alice.ResendControl(65), last);
}

TEST_F(SecureChatTest, SimultaneousGapsAreRecoveredWithoutWaitingForNormalQueue) {
    client::SecureChatSession alice(protocol::Role::Initiator, Params(), {});
    client::SecureChatSession bob(protocol::Role::Responder, Params(), {});
    Exchange(alice, bob);
    EXPECT_FALSE(alice.CreateResendRequest());
    std::array<std::fstream, 4> files;
    std::array<std::vector<std::byte>, 4> offers;

    for (std::size_t i = 0; i < files.size(); ++i) {
        files[i] = File(std::to_string(i).c_str());
        std::istringstream input("hello");
        offers[i] = (i < 2 ? alice : bob).PrepareTransfer(input, files[i]);
    }

    EXPECT_TRUE(bob.AcceptControl(offers[1]).empty());
    EXPECT_TRUE(alice.AcceptControl(offers[3]).empty());
    const auto alice_request = alice.CreateResendRequest();
    const auto bob_request = bob.CreateResendRequest();
    ASSERT_TRUE(alice_request);
    ASSERT_TRUE(bob_request);
    EXPECT_TRUE(bob.AcceptControl(*alice_request).empty());
    EXPECT_TRUE(alice.AcceptControl(*bob_request).empty());
    EXPECT_EQ(alice.MissingControlSequence(), 0u);
    EXPECT_EQ(bob.MissingControlSequence(), 0u);
    const auto alice_replies = alice.TakeResentControls();
    const auto bob_replies = bob.TakeResentControls();
    ASSERT_EQ(alice_replies.size(), 1u);
    ASSERT_EQ(bob_replies.size(), 1u);
    EXPECT_EQ(alice_replies[0], offers[0]);
    EXPECT_EQ(bob_replies[0], offers[2]);
    const auto alice_events = alice.AcceptControl(bob_replies[0]);
    const auto bob_events = bob.AcceptControl(alice_replies[0]);
    ASSERT_EQ(alice_events.size(), 2u);
    ASSERT_EQ(bob_events.size(), 2u);
    EXPECT_FALSE(alice.CreateResendRequest());
    EXPECT_FALSE(bob.CreateResendRequest());
    const auto id = OfferID(bob_events);
    auto received = File("received");
    bob.StartReceive(id, received);
    Deliver(alice, bob, id);
    std::ostringstream output;
    bob.DecryptTransfer(id, output);
    bob.FinishReceiving(id);
    EXPECT_EQ(output.str(), "hello");
}

TEST_F(SecureChatTest, DuplicateRequestsAreIgnoredAndLostRepliesCanBeRequestedAgain) {
    client::SecureChatSession alice(protocol::Role::Initiator, Params(), {});
    client::SecureChatSession bob(protocol::Role::Responder, Params(), {});
    Exchange(alice, bob);
    std::array<std::fstream, 3> files;
    std::array<std::vector<std::byte>, 3> offers;

    for (std::size_t i = 0; i < files.size(); ++i) {
        files[i] = File(std::to_string(i).c_str());
        std::istringstream input("hello");
        offers[i] = alice.PrepareTransfer(input, files[i]);
    }

    EXPECT_TRUE(bob.AcceptControl(offers[2]).empty());
    auto request = bob.CreateResendRequest();
    ASSERT_TRUE(request);
    auto corrupt = *request;
    corrupt.pop_back();
    EXPECT_THROW((void)alice.AcceptControl(corrupt), std::invalid_argument);
    EXPECT_FALSE(alice.IsClosed());
    EXPECT_TRUE(alice.TakeResentControls().empty());
    EXPECT_TRUE(alice.AcceptControl(*request).empty());
    EXPECT_EQ(alice.TakeResentControls().size(), 2u);
    EXPECT_TRUE(alice.AcceptControl(*request).empty());
    EXPECT_TRUE(alice.TakeResentControls().empty());
    const auto retry = bob.CreateResendRequest();
    ASSERT_TRUE(retry);
    EXPECT_NE(*retry, *request);
    EXPECT_TRUE(alice.AcceptControl(*retry).empty());
    const auto replies = alice.TakeResentControls();
    ASSERT_EQ(replies.size(), 2u);
    EXPECT_EQ(replies[0], offers[0]);
    EXPECT_EQ(replies[1], offers[1]);
    EXPECT_EQ(bob.AcceptControl(replies[0]).size(), 1u);
    EXPECT_EQ(bob.AcceptControl(replies[1]).size(), 2u);
    EXPECT_FALSE(bob.MissingControlSequence());
}

TEST_F(SecureChatTest, MissingHistoryClosesSessionAndDropsActiveTransfers) {
    client::SecureChatSession session(protocol::Role::Responder, Params(), {});
    const auto peer = ExchangePeer(session, Params());
    std::vector<std::byte> last_offer;
    auto file = File("ciphertext");

    for (std::uint64_t i = 0; i < 65; ++i) {
        file.close();
        file = File("ciphertext");
        std::istringstream input("hello");
        last_offer = session.PrepareTransfer(input, file);
        const auto msg = protocol::DecodeControlMessage(last_offer, {});
        const auto id = std::get<protocol::TransferOffer>(msg.payload).message.header.transfer_id;

        if (i != 64) {
            session.FinishSending(id);
        }
    }

    protocol::ControlMessage request{{}, 0, protocol::ResendRequest{0, 1}};
    const auto encoded = protocol::EncodeControlMessage(request);
    EXPECT_THROW((void)session.AcceptControl(encoded), std::runtime_error);
    EXPECT_TRUE(session.IsClosed());
    EXPECT_FALSE(session.MissingControlSequence());
    EXPECT_THROW((void)session.ResendControl(64), std::logic_error);
    EXPECT_THROW((void)session.TakeResentControls(), std::logic_error);
    EXPECT_THROW((void)session.CreateResendRequest(), std::logic_error);
    EXPECT_THROW((void)session.AcceptControl(encoded), std::logic_error);
    EXPECT_THROW((void)session.CreateRequest(), std::logic_error);
    EXPECT_THROW((void)session.NextChunk({}), std::logic_error);
    std::istringstream input("hello");
    auto output = File("output");
    EXPECT_THROW((void)session.PrepareTransfer(input, output), std::logic_error);
}

TEST_F(SecureChatTest, ResendRequestIDsAllowReorderingAndHaveBoundedReplayWindow) {
    client::SecureChatSession session(protocol::Role::Responder, Params(), {});
    const auto peer = ExchangePeer(session, Params());
    std::istringstream input("hello");
    auto encrypted = File("encrypted");
    const auto offer = session.PrepareTransfer(input, encrypted);

    for (const auto sequence : {2u, 0u, 66u}) {
        protocol::ControlMessage request{{}, sequence, protocol::ResendRequest{0, 0}};
        const auto encoded = protocol::EncodeControlMessage(request);
        EXPECT_TRUE(session.AcceptControl(encoded).empty());
        const auto replies = session.TakeResentControls();
        ASSERT_EQ(replies.size(), 1u);
        EXPECT_EQ(replies[0], offer);
        EXPECT_TRUE(session.AcceptControl(encoded).empty());
        EXPECT_TRUE(session.TakeResentControls().empty());
    }

    protocol::ControlMessage old{{}, 1, protocol::ResendRequest{0, 0}};
    EXPECT_TRUE(session.AcceptControl(protocol::EncodeControlMessage(old)).empty());
    EXPECT_TRUE(session.TakeResentControls().empty());
    old.sequence = std::numeric_limits<std::uint64_t>::max();
    EXPECT_THROW((void)session.AcceptControl(protocol::EncodeControlMessage(old)),
                 std::invalid_argument);
    EXPECT_FALSE(session.IsClosed());
}

TEST_F(SecureChatTest, ResendReplyQueueIsBoundedAndCanBeDrained) {
    client::SecureChatSession session(protocol::Role::Responder, Params(), {});
    const auto peer = ExchangePeer(session, Params());
    std::istringstream input("hello");
    auto encrypted = File("encrypted");
    const auto offer = session.PrepareTransfer(input, encrypted);

    for (std::uint64_t sequence = 0; sequence < 64; ++sequence) {
        protocol::ControlMessage request{{}, sequence, protocol::ResendRequest{0, 0}};
        EXPECT_TRUE(session.AcceptControl(protocol::EncodeControlMessage(request)).empty());
    }

    protocol::ControlMessage next{{}, 64, protocol::ResendRequest{0, 0}};
    const auto data = protocol::EncodeControlMessage(next);
    EXPECT_THROW((void)session.AcceptControl(data), std::length_error);
    EXPECT_FALSE(session.IsClosed());
    const auto replies = session.TakeResentControls();
    ASSERT_EQ(replies.size(), 64u);

    for (const auto& reply : replies) {
        EXPECT_EQ(reply, offer);
    }

    EXPECT_TRUE(session.AcceptControl(data).empty());
    EXPECT_EQ(session.TakeResentControls().size(), 1u);
}

TEST_F(SecureChatTest, ResendRequiresReadySession) {
    client::SecureChatSession session(protocol::Role::Responder, Params(), {});
    EXPECT_THROW((void)session.CreateResendRequest(), std::logic_error);
    EXPECT_THROW((void)session.TakeResentControls(), std::logic_error);
    EXPECT_FALSE(session.IsClosed());
}

TEST_F(SecureChatTest, ProgressReportsProcessedBytesForEveryMode) {
    for (int mode = 0; mode < 7; ++mode) {
        const auto params = Params(crypto::Algorithm::RC6, static_cast<crypto::modes::CipherMode>(mode));
        client::SecureChatSession alice(protocol::Role::Initiator, params, {});
        client::SecureChatSession bob(protocol::Role::Responder, params, {});
        Exchange(alice, bob);
        for (const auto size : {0u, 65536u, 131079u}) {
            SCOPED_TRACE(mode);
            SCOPED_TRACE(size);
            const auto plain = Data(size);
            std::istringstream input(plain);
            std::stringstream encrypted;
            std::vector<std::uint64_t> encryption;
            const auto offer = alice.PrepareTransfer(input, encrypted, nullptr, [&](std::uint64_t done, std::uint64_t total) {
                EXPECT_EQ(total, size);
                EXPECT_LE(done, total);
                EXPECT_TRUE(encryption.empty() || encryption.back() <= done);
                encryption.push_back(done);
            });
            ASSERT_FALSE(encryption.empty());
            EXPECT_EQ(encryption.front(), 0);
            EXPECT_EQ(encryption.back(), size);
            if (size > 65536) {
                EXPECT_NE(std::find(encryption.begin(), encryption.end(), 65536), encryption.end());
            }
            const auto id = OfferID(bob.AcceptControl(offer));
            std::stringstream received;
            bob.StartReceive(id, received);
            Deliver(alice, bob, id);
            std::ostringstream output;
            std::vector<std::uint64_t> decryption;
            bob.DecryptTransfer(id, output, nullptr, [&](std::uint64_t done, std::uint64_t total) {
                EXPECT_EQ(total, encrypted.str().size());
                EXPECT_LE(done, total);
                EXPECT_TRUE(decryption.empty() || decryption.back() <= done);
                decryption.push_back(done);
            });
            bob.FinishReceiving(id);
            ASSERT_FALSE(decryption.empty());
            EXPECT_EQ(decryption.front(), 0);
            EXPECT_EQ(decryption.back(), encrypted.str().size());
            EXPECT_EQ(output.str(), plain);
            alice.FinishSending(id);
        }
    }
}

TEST_F(SecureChatTest, CancelDuringEncryptionAndDecryptionDoesNotReportCompletion) {
    client::SecureChatSession alice(protocol::Role::Initiator, Params(), {});
    client::SecureChatSession bob(protocol::Role::Responder, Params(), {});
    Exchange(alice, bob);
    const auto plain = Data(131079);
    std::istringstream input(plain);
    std::stringstream cancelled;
    std::atomic_bool cancel{false};
    std::uint64_t last = 0;
    EXPECT_THROW((void)alice.PrepareTransfer(input, cancelled, &cancel, [&](std::uint64_t done, std::uint64_t) {
        last = done;
        if (done != 0) {
            cancel.store(true);
        }
    }), client::OperationCancelled);
    EXPECT_GT(last, 0);
    EXPECT_LT(last, plain.size());
    cancel.store(false);
    std::stringstream encrypted;
    const auto id = OfferID(bob.AcceptControl(alice.PrepareTransfer(input, encrypted)));
    std::stringstream received;
    bob.StartReceive(id, received);
    Deliver(alice, bob, id);
    std::ostringstream output;
    EXPECT_THROW(bob.DecryptTransfer(id, output, &cancel, [&](std::uint64_t done, std::uint64_t) {
        last = done;
        if (done != 0) {
            cancel.store(true);
        }
    }), client::OperationCancelled);
    EXPECT_GT(last, 0);
    EXPECT_LT(last, encrypted.str().size());
    cancel.store(false);
    std::ostringstream retried;
    bob.DecryptTransfer(id, retried, &cancel);
    bob.FinishReceiving(id);
    EXPECT_EQ(retried.str(), plain);
}

TEST_F(SecureChatTest, FailedFlushDoesNotReportEncryptionComplete) {
    class FailedFlush final : public std::stringbuf {
        int sync() override { return -1; }
    };
    client::SecureChatSession alice(protocol::Role::Initiator, Params(), {});
    client::SecureChatSession bob(protocol::Role::Responder, Params(), {});
    Exchange(alice, bob);
    for (const auto size : {0u, 65537u}) {
        FailedFlush buffer;
        std::istringstream input(Data(size));
        std::iostream output(&buffer);
        bool complete = false;
        EXPECT_THROW((void)alice.PrepareTransfer(input, output, nullptr, [&](std::uint64_t done, std::uint64_t total) {
            complete = done == total;
        }), std::runtime_error);
        EXPECT_FALSE(complete);
    }
}

TEST_F(SecureChatTest, CancellationAfterDecryptionBeforePayloadProcessing) {
    client::SecureChatSession alice(protocol::Role::Initiator, Params(), {});
    client::SecureChatSession bob(protocol::Role::Responder, Params(), {});
    Exchange(alice, bob);
    std::istringstream input("message");
    auto encrypted = File("encrypted");
    auto received = File("received");
    const auto offer = alice.PrepareTransfer(input, encrypted);
    const auto id = OfferID(bob.AcceptControl(offer));
    bob.StartReceive(id, received);
    Deliver(alice, bob, id);
    std::ostringstream output;
    EXPECT_THROW(bob.FinishReceiving(id), std::logic_error);
    bob.DecryptTransfer(id, output);
    EXPECT_EQ(output.str(), "message");
    EXPECT_NO_THROW((void)alice.AcceptControl(bob.CancelTransfer(id)));
    EXPECT_FALSE(alice.IsClosed());
    EXPECT_FALSE(bob.IsClosed());
}
