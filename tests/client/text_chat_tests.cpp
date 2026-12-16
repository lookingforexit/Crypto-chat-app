#include <QFile>
#include <gtest/gtest.h>
#include <thread>
#include "client/text_worker.hpp"

namespace {
    struct Pair {
        protocol::SessionID id{};
        std::shared_ptr<client::SecureChatSession> alice;
        std::shared_ptr<client::SecureChatSession> bob;
        std::unique_ptr<client::TextChat> first;
        std::unique_ptr<client::TextChat> second;
        std::vector<client::TextEvent> alice_events;
        std::vector<client::TextEvent> bob_events;
        std::uint64_t delivery = 1;
        unsigned acknowledgements{};

        explicit Pair(protocol::SessionParams params = {crypto::Algorithm::RC6, 16, crypto::modes::CipherMode::CBC, crypto::padding::PaddingMode::PKCS7}) {
            id[0] = std::byte{1};
            alice = std::make_shared<client::SecureChatSession>(protocol::Role::Initiator, params, id);
            bob = std::make_shared<client::SecureChatSession>(protocol::Role::Responder, params, id);
            const auto request = alice->CreateRequest();
            alice->AcceptResponse(bob->AcceptRequest(request));
            first = std::make_unique<client::TextChat>(*alice, id);
            second = std::make_unique<client::TextChat>(*bob, id);
        }

        bool Relay(client::TextChat& sender, client::TextChat& receiver, std::vector<client::TextEvent>& events) {
            auto output = sender.TakeUpdates();
            events.insert(events.end(), output.events.begin(), output.events.end());
            for (const auto& message : output.messages) {
                if (message.type == network::MessageType::PublishChunk) {
                    const auto chunk = network::DecodeChunkMessage(message.payload);
                    sender.Handle({network::MessageType::ChunkPublished, network::EncodeChunkPublished({id, chunk.chunk.transfer_id, chunk.chunk.offset})});
                    receiver.Handle({network::MessageType::DeliverChunk, network::EncodeChunkDelivery({id, delivery++, chunk.chunk})});
                } else if (message.type == network::MessageType::AckChunk) {
                    ++acknowledgements;
                } else {
                    receiver.Handle(message);
                }
            }

            return !output.messages.empty();
        }

        void Pump() {
            for (unsigned i = 0; i < 1000; ++i) {
                const auto a = Relay(*first, *second, alice_events);
                const auto b = Relay(*second, *first, bob_events);
                if (!a && !b) {

                    return;
                }
            }
            throw std::runtime_error("text test did not finish");
        }
    };

    unsigned Count(const std::vector<client::TextEvent>& events, client::TextState state) {
        return static_cast<unsigned>(std::count_if(events.begin(), events.end(), [state](const auto& event) { return event.state == state; }));
    }
}

TEST(TextPayload, PreservesUnicodeNullsMarkupAndMultilineText) {
    for (const auto text : {QByteArray("hello"), QByteArray("line one\nline two"), QByteArray("<b>not markup</b>"),
         QByteArray("Привет 🌍"), QByteArray("a\0b\0", 4), QByteArray(client::kMaxTextSize, 'x')}) {
        EXPECT_EQ(client::DecodeText(client::EncodeText(text)), text);
    }
    EXPECT_EQ(client::EncodeText("a"), QByteArray::fromHex("00000000016101"));
}

TEST(TextPayload, RejectsInvalidSizeEncodingAndFraming) {
    for (const auto text : {QByteArray{}, QByteArray(client::kMaxTextSize + 1, 'x'), QByteArray::fromHex("ff"),
         QByteArray::fromHex("e282"), QByteArray::fromHex("c080"), QByteArray::fromHex("eda080")}) {
        EXPECT_THROW((void)client::EncodeText(text), std::invalid_argument);
    }
    const auto valid = client::EncodeText("hello");
    for (qsizetype size = 0; size < valid.size(); ++size) {
        EXPECT_THROW((void)client::DecodeText(QByteArrayView(valid).first(size)), std::invalid_argument);
    }
    for (const auto offset : {0, 1, 4, 10}) {
        auto invalid = valid;
        invalid[offset] = static_cast<char>(255);
        EXPECT_THROW((void)client::DecodeText(invalid), std::invalid_argument);
    }
    EXPECT_THROW((void)client::DecodeText(valid + 'x'), std::invalid_argument);
}

class TextCiphers : public testing::TestWithParam<std::tuple<int, int, int>> {};
TEST_P(TextCiphers, BidirectionalDeliveryPreservesExactText) {
    const auto [algorithm, mode, padding] = GetParam();
    Pair pair({static_cast<crypto::Algorithm>(algorithm), 32, static_cast<crypto::modes::CipherMode>(mode), static_cast<crypto::padding::PaddingMode>(padding)});
    const auto first = QByteArray("Привет\n") + QByteArray(2500, 'a') + QByteArray("\0", 1);
    const auto second = QByteArray("<message>🌍</message>");
    pair.first->Send(first);
    pair.second->Send(second);
    pair.Pump();
    EXPECT_FALSE(pair.first->Sending());
    EXPECT_FALSE(pair.second->Sending());
    EXPECT_EQ(Count(pair.alice_events, client::TextState::Delivered), 1);
    EXPECT_EQ(Count(pair.bob_events, client::TextState::Delivered), 1);
    EXPECT_EQ(Count(pair.alice_events, client::TextState::Received), 1);
    EXPECT_EQ(Count(pair.bob_events, client::TextState::Received), 1);
    for (const auto& event : pair.alice_events) {
        if (event.state == client::TextState::Received) EXPECT_EQ(event.text, second);
    }
    for (const auto& event : pair.bob_events) {
        if (event.state == client::TextState::Received) EXPECT_EQ(event.text, first);
    }
    EXPECT_GE(pair.acknowledgements, 4);
}
INSTANTIATE_TEST_SUITE_P(All, TextCiphers, testing::Combine(testing::Range(0, 2), testing::Range(0, 7), testing::Range(0, 4)));

TEST(TextChat, MaximumTextAndSequentialMessagesReleaseTransfers) {
    Pair pair;
    pair.first->Send(QByteArray(client::kMaxTextSize, 'x'));
    EXPECT_THROW(pair.first->Send("second"), std::logic_error);
    pair.Pump();
    for (int i = 0; i < 10; ++i) {
        pair.first->Send("next message");
        pair.Pump();
    }
    EXPECT_EQ(Count(pair.bob_events, client::TextState::Received), 11);
    EXPECT_EQ(Count(pair.alice_events, client::TextState::Delivered), 11);
}

TEST(TextChat, CancelDrainsInFlightChunkAndLatePublication) {
    Pair pair;
    pair.first->Send(QByteArray(3000, 'x'));
    auto pending = pair.first->TakeUpdates();
    ASSERT_EQ(pending.messages.size(), 2);
    pair.second->Handle(pending.messages[0]);
    const auto chunk = network::DecodeChunkMessage(pending.messages[1].payload);
    pair.first->CancelAll();
    pair.Relay(*pair.first, *pair.second, pair.alice_events);
    pair.second->Handle({network::MessageType::DeliverChunk, network::EncodeChunkDelivery({pair.id, 1, chunk.chunk})});
    pair.first->Handle({network::MessageType::ChunkPublished, network::EncodeChunkPublished({pair.id, chunk.chunk.transfer_id, chunk.chunk.offset})});
    pair.Pump();
    EXPECT_FALSE(pair.first->Sending());
    EXPECT_EQ(Count(pair.bob_events, client::TextState::Received), 0);
    EXPECT_EQ(pair.acknowledgements, 1);
    pair.first->Send("after cancel");
    pair.Pump();
    EXPECT_EQ(Count(pair.bob_events, client::TextState::Received), 1);
}

TEST(TextChat, ReceiverCanCancelAndSenderCanContinue) {
    Pair pair;
    pair.first->Send(QByteArray(3000, 'x'));
    auto output = pair.first->TakeUpdates();
    pair.second->Handle(output.messages[0]);
    pair.second->CancelAll();
    pair.Pump();
    EXPECT_FALSE(pair.first->Sending());
    EXPECT_EQ(Count(pair.alice_events, client::TextState::Cancelled), 1);
    pair.first->Send("next message");
    pair.Pump();
    EXPECT_EQ(Count(pair.alice_events, client::TextState::Delivered), 1);
}

TEST(TextChat, CompletedRedeliveryIsAcknowledgedWithoutDisplayingTwice) {
    Pair pair;
    pair.first->Send("one message");
    auto output = pair.first->TakeUpdates();
    pair.second->Handle(output.messages[0]);
    const auto chunk = network::DecodeChunkMessage(output.messages[1].payload);
    pair.second->Handle({network::MessageType::DeliverChunk, network::EncodeChunkDelivery({pair.id, 1, chunk.chunk})});
    pair.second->Handle({network::MessageType::DeliverChunk, network::EncodeChunkDelivery({pair.id, 2, chunk.chunk})});
    pair.first->Handle({network::MessageType::ChunkPublished, network::EncodeChunkPublished({pair.id, chunk.chunk.transfer_id, 0})});
    pair.Pump();
    EXPECT_EQ(Count(pair.bob_events, client::TextState::Received), 1);
    EXPECT_EQ(Count(pair.alice_events, client::TextState::Delivered), 1);
    EXPECT_EQ(pair.acknowledgements, 2);
}

TEST(TextChat, PublicationAloneIsNotDeliveryAndTimeoutCancels) {
    Pair pair;
    pair.first->Send("hello");
    auto output = pair.first->TakeUpdates();
    const auto chunk = network::DecodeChunkMessage(output.messages[1].payload);
    pair.first->Handle({network::MessageType::ChunkPublished, network::EncodeChunkPublished({pair.id, chunk.chunk.transfer_id, 0})});
    output = pair.first->TakeUpdates();
    EXPECT_TRUE(pair.first->Sending());
    EXPECT_EQ(Count(output.events, client::TextState::Delivered), 0);
    EXPECT_EQ(Count(output.events, client::TextState::WaitingReceipt), 1);
    pair.first->Tick(std::chrono::steady_clock::now() + std::chrono::seconds(31));
    output = pair.first->TakeUpdates();
    EXPECT_FALSE(pair.first->Sending());
    EXPECT_EQ(Count(output.events, client::TextState::Failed), 1);
    EXPECT_EQ(output.messages.size(), 1);
}

TEST(TextChat, RejectsWrongSessionAndUnsolicitedReceipts) {
    Pair pair;
    auto wrong = pair.id;
    wrong[0] = std::byte{2};
    EXPECT_THROW(pair.first->Handle({network::MessageType::TransferReceived,
        network::EncodeSessionMessage(network::MessageType::TransferReceived, {wrong, QByteArray(16, '\0')})}), std::invalid_argument);
    EXPECT_THROW(pair.first->Handle({network::MessageType::TransferReceived,
        network::EncodeSessionMessage(network::MessageType::TransferReceived, {pair.id, QByteArray(16, '\0')})}), std::invalid_argument);
    EXPECT_THROW(pair.first->Handle({network::MessageType::Hello, {}}), std::invalid_argument);
    std::atomic_bool cancel{true};
    EXPECT_THROW(pair.first->Send("cancel before encryption", &cancel), client::OperationCancelled);
    EXPECT_FALSE(pair.first->Sending());
}

TEST(TextWorker, ProcessesMessageOffThreadAndStopsDuringCancellation) {
    Pair pair;
    client::TextWorker worker(pair.alice, pair.id);
    QTemporaryDir directory;
    worker.SendFile(directory.filePath("missing.bin"));
    bool failed = false;
    for (int i = 0; i < 500 && !failed; ++i) {
        const auto output = worker.TakeUpdates();
        ASSERT_TRUE(output.error.empty()) << output.error;
        for (const auto& event : output.events) {
            if (event.state == client::TextState::Failed) {
                failed = true;
                EXPECT_FALSE(event.error.empty());
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    ASSERT_TRUE(failed);
    worker.Send("worker message");
    bool delivered = false;
    for (int i = 0; i < 500 && !delivered; ++i) {
        auto output = worker.TakeUpdates();
        ASSERT_TRUE(output.error.empty()) << output.error;
        delivered = Count(output.events, client::TextState::Delivered) != 0;
        for (const auto& message : output.messages) {
            if (message.type == network::MessageType::PublishChunk) {
                const auto chunk = network::DecodeChunkMessage(message.payload);
                worker.Handle({network::MessageType::ChunkPublished, network::EncodeChunkPublished({pair.id, chunk.chunk.transfer_id, chunk.chunk.offset})});
                pair.second->Handle({network::MessageType::DeliverChunk, network::EncodeChunkDelivery({pair.id, pair.delivery++, chunk.chunk})});
            } else {
                pair.second->Handle(message);
            }
        }
        auto incoming = pair.second->TakeUpdates();
        for (const auto& message : incoming.messages) {
            if (message.type != network::MessageType::AckChunk) worker.Handle(message);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    EXPECT_TRUE(delivered);
    worker.Send(QByteArray(client::kMaxTextSize, 'x'));
    worker.Cancel();
    bool cancelled = false;
    for (int i = 0; i < 500 && !cancelled; ++i) {
        const auto output = worker.TakeUpdates();
        ASSERT_TRUE(output.error.empty()) << output.error;
        cancelled = Count(output.events, client::TextState::Cancelled) != 0;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    EXPECT_TRUE(cancelled);
}

TEST(ChatFiles, BinaryAndEmptyRoundTrip) {
    for (const auto size : {0, 1, 65537}) {
        QTemporaryDir directory;
        const auto path = directory.filePath(QStringLiteral("sample.bin"));
        const auto encoded = QFile::encodeName(path);
        std::string original(static_cast<std::size_t>(size), '\0');
        for (std::size_t i = 0; i < original.size(); ++i) {
            original[i] = static_cast<char>(i % 256);
        }
        {
            std::ofstream output(encoded.constData(), std::ios::binary);
            output.write(original.data(), static_cast<std::streamsize>(original.size()));
        }
        Pair pair;
        pair.first->SendFile(path);
        for (unsigned i = 0; i < 10000; ++i) {
            const auto a = pair.Relay(*pair.first, *pair.second, pair.alice_events);
            const auto b = pair.Relay(*pair.second, *pair.first, pair.bob_events);
            if (!a && !b) {
                break;
            }
        }
        std::shared_ptr<client::ChatFile> received;
        for (const auto& event : pair.bob_events) {
            if (event.file) {
                received = event.file;
            }
        }
        ASSERT_TRUE(received);
        EXPECT_EQ(received->name, QStringLiteral("sample.bin"));
        const auto saved = directory.filePath(QStringLiteral("saved.bin"));
        received->Save(saved);
        const auto saved_path = QFile::encodeName(saved);
        std::ifstream input(saved_path.constData(), std::ios::binary);
        const std::string actual{std::istreambuf_iterator<char>(input), {}};
        EXPECT_EQ(actual, original);
        EXPECT_FALSE(pair.first->Sending());
    }
}

TEST(ChatFiles, RejectsMalformedPayloadAndCancellation) {
    for (const auto& payload : {std::string{}, std::string(11, '\0'), std::string("\1\0\1\0\0\0\0\0\0\0\0/\1", 13)}) {
        std::istringstream input(payload);
        EXPECT_THROW(client::DecodeFile(input, nullptr), std::invalid_argument);
    }
    QTemporaryDir directory;
    const auto path = directory.filePath(QStringLiteral("file.bin"));
    const auto encoded = QFile::encodeName(path);
    { std::ofstream output(encoded.constData()); }
    std::atomic_bool cancel{true};
    EXPECT_THROW(client::EncodeFile(path, &cancel), client::OperationCancelled);
    EXPECT_THROW(client::EncodeFile(directory.path(), nullptr), std::invalid_argument);
}
