#include <gtest/gtest.h>
#include <algorithm>
#include <deque>
#include <iterator>
#include <map>
#include <sstream>
#include <stdexcept>
#include <QFile>
#include "client/room_client.hpp"
#include "server/room_server.hpp"
#include "client/secure_chat_session.hpp"
#include "client/text_chat.hpp"
#include "server/session_server.hpp"

namespace {
    template<class T>
    std::future<T> Ready(T value) {
        std::promise<T> promise;
        promise.set_value(std::move(value));
        return promise.get_future();
    }

    std::future<void> Ready() {
        std::promise<void> promise;
        promise.set_value();
        return promise.get_future();
    }

    template<class T>
    std::future<T> Failed() {
        std::promise<T> promise;
        promise.set_exception(std::make_exception_ptr(std::runtime_error("broker operation failed")));
        return promise.get_future();
    }

    class TestBroker final : public server::FragmentBroker {
    public:
        std::future<void> DeclareQueue(std::string queue) override {
            declared.push_back(queue);
            queues.try_emplace(queue);
            return failure == "declare" ? Failed<void>() : Ready();
        }

        std::future<void> Publish(std::string queue, protocol::TransferChunk chunk) override {
            ++publications;
            if (failure == "publish") {
                return Failed<void>();
            }
            if (hold_publish) {
                publish_queue = std::move(queue);
                publish_chunk = std::move(chunk);
                publish_promise.emplace();
                return publish_promise->get_future();
            }
            queues.at(queue).push_back(std::move(chunk));
            return Ready();
        }

        std::future<void> DeleteQueue(std::string queue) override {
            for (const auto& [tag, delivery] : pending) {
                if (delivery.first == queue) {
                    throw std::logic_error("test queue has pending delivery");
                }
            }
            deleted.push_back(queue);
            queues.erase(queue);
            return Ready();
        }

        std::optional<server::BrokerDelivery> Read(const std::string& queue) {
            auto& chunks = queues.at(queue);
            if (chunks.empty()) {
                return std::nullopt;
            }
            auto chunk = std::move(chunks.front());
            chunks.pop_front();
            const auto tag = next_tag++;
            pending.emplace(tag, std::pair{queue, chunk});
            return server::BrokerDelivery{tag, false, std::move(chunk)};
        }

        std::future<std::optional<server::BrokerDelivery>> Get(std::string queue) override {
            ++reads;
            if (failure == "get") {
                return Failed<std::optional<server::BrokerDelivery>>();
            }
            if (hold_get) {
                get_queue = std::move(queue);
                get_promise.emplace();
                return get_promise->get_future();
            }
            return Ready(Read(queue));
        }

        std::future<void> Ack(std::uint64_t tag) override {
            acknowledgements.push_back(tag);
            if (failure == "ack") {
                return Failed<void>();
            }
            if (hold_ack) {
                ack_tag = tag;
                ack_promise.emplace();
                return ack_promise->get_future();
            }
            if (pending.erase(tag) != 1) {
                throw std::logic_error("unknown test delivery");
            }
            return Ready();
        }

        std::future<void> Requeue(std::uint64_t tag) override {
            requeued.push_back(tag);
            if (failure == "requeue") {
                return Failed<void>();
            }
            auto delivery = std::move(pending.at(tag));
            pending.erase(tag);
            queues.at(delivery.first).push_front(std::move(delivery.second));
            return Ready();
        }

        void CompletePublish() {
            queues.at(publish_queue).push_back(std::move(publish_chunk));
            publish_promise->set_value();
            publish_promise.reset();
            hold_publish = false;
        }

        void CompleteGet() {
            get_promise->set_value(Read(get_queue));
            get_promise.reset();
            hold_get = false;
        }

        void CompleteAck() {
            pending.erase(ack_tag);
            ack_promise->set_value();
            ack_promise.reset();
            hold_ack = false;
        }

        std::vector<std::string> declared;
        std::vector<std::string> deleted;
        std::map<std::string, std::deque<protocol::TransferChunk>> queues;
        std::map<std::uint64_t, std::pair<std::string, protocol::TransferChunk>> pending;
        std::vector<std::uint64_t> acknowledgements;
        std::vector<std::uint64_t> requeued;
        std::string failure;
        bool hold_publish{};
        bool hold_get{};
        bool hold_ack{};
        unsigned publications{};
        unsigned reads{};
        std::uint64_t next_tag = 1;
        std::string publish_queue;
        protocol::TransferChunk publish_chunk;
        std::optional<std::promise<void>> publish_promise;
        std::string get_queue;
        std::optional<std::promise<std::optional<server::BrokerDelivery>>> get_promise;
        std::uint64_t ack_tag{};
        std::optional<std::promise<void>> ack_promise;
    };

    protocol::SessionID Session(unsigned value = 1) {
        protocol::SessionID id{};
        id[0] = static_cast<std::byte>(value);
        return id;
    }

    protocol::TransferChunk Chunk() {
        protocol::TransferChunk chunk{};
        chunk.transfer_id[0] = std::byte{7};
        chunk.total_size = 3;
        chunk.data = {std::byte{0}, std::byte{128}, std::byte{255}};
        return chunk;
    }

    QByteArray Array(std::span<const std::byte> bytes) {
        return {reinterpret_cast<const char*>(bytes.data()), static_cast<qsizetype>(bytes.size())};
    }

    std::span<const std::byte> Bytes(const QByteArray& bytes) {
        return std::as_bytes(std::span(bytes.data(), static_cast<std::size_t>(bytes.size())));
    }

    class SessionServerTest : public testing::Test {
    protected:
        TestBroker broker;
        server::SessionServer server{broker};
        server::ClientID first{};
        server::ClientID second{};
        std::vector<server::ServerEvent> events;
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();

        server::ClientID Connect() {
            const auto id = server.AddClient();
            server.Handle(id, {network::MessageType::Hello, {}});
            return id;
        }

        void SetUp() override {
            first = Connect();
            second = Connect();
            (void)server.TakeEvents();
            server.OpenSession(Session(), first, second);
            for (unsigned i = 0; i < 3; ++i) {
                server.Tick(now);
            }
            ASSERT_TRUE(server.IsReady(Session()));
        }

        void Pump(unsigned count = 1) {
            for (unsigned i = 0; i < count; ++i) {
                server.Tick(now);
                auto next = server.TakeEvents();
                events.insert(events.end(), std::make_move_iterator(next.begin()), std::make_move_iterator(next.end()));
            }
        }

        bool Has(network::MessageType type, server::ClientID client) const {
            return std::any_of(events.begin(), events.end(), [&](const auto& event) {
                return !event.disconnect && event.client == client && event.message.type == type;
            });
        }

        network::Message Take(network::MessageType type, server::ClientID client) {
            for (unsigned i = 0; i < 100 && !Has(type, client); ++i) {
                Pump();
            }
            const auto found = std::find_if(events.begin(), events.end(), [&](const auto& event) {
                return !event.disconnect && event.client == client && event.message.type == type;
            });
            if (found == events.end()) {
                throw std::runtime_error("test msg wasnt found");
            }
            auto result = std::move(found->message);
            events.erase(found);
            return result;
        }

        void Publish(server::ClientID client = 0) {
            server.Handle(client == 0 ? first : client,
                {network::MessageType::PublishChunk, network::EncodeChunkMessage({Session(), Chunk()})});
        }

        network::ChunkDelivery Deliver() {
            Publish();
            return network::DecodeChunkDelivery(Take(network::MessageType::DeliverChunk, second).payload);
        }

        void Ack(const network::ChunkDelivery& delivery, server::ClientID client = 0) {
            server.Handle(client == 0 ? second : client, {network::MessageType::AckChunk,
                network::EncodeChunkAck({delivery.session_id, delivery.delivery_id})});
        }
    };
}

TEST(SessionServer, HelloIsRequiredAndConnectionIdsAreNotReused) {
    TestBroker broker;
    server::SessionServer server(broker);
    const auto first = server.AddClient();
    EXPECT_THROW(server.Handle(first, {network::MessageType::Control, {}}), std::invalid_argument);
    EXPECT_THROW(server.Handle(first, {network::MessageType::Hello, "x"}), std::invalid_argument);
    EXPECT_THROW(server.OpenSession(Session(), first, first), std::invalid_argument);
    server.Handle(first, {network::MessageType::Hello, {}});
    const auto events = server.TakeEvents();
    ASSERT_EQ(events.size(), 1);
    EXPECT_EQ(events[0].message.type, network::MessageType::HelloReply);
    EXPECT_TRUE(events[0].message.payload.isEmpty());
    EXPECT_THROW(server.Handle(first, {network::MessageType::Hello, {}}), std::invalid_argument);
    server.RemoveClient(first);
    const auto second = server.AddClient();
    EXPECT_NE(first, second);
    EXPECT_THROW(server.Handle(first, {network::MessageType::Hello, {}}), std::invalid_argument);
}

TEST_F(SessionServerTest, QueuesAreDistinctAndReadyOnlyAfterBothDeclarations) {
    ASSERT_EQ(broker.declared.size(), 2);
    EXPECT_NE(broker.declared[0], broker.declared[1]);
    server.OpenSession(Session(2), first, second);
    EXPECT_FALSE(server.IsReady(Session(2)));
    Pump(4);
    EXPECT_TRUE(server.IsReady(Session(2)));
    ASSERT_EQ(broker.declared.size(), 4);
    EXPECT_NE(broker.declared[0], broker.declared[2]);
}

TEST_F(SessionServerTest, ForwardsExchangeWithoutSendingItToBroker) {
    const auto payload = network::EncodeSessionMessage(network::MessageType::KeyExchange,
        {Session(), QByteArray(261, '\0')});
    server.Handle(first, {network::MessageType::KeyExchange, payload});
    EXPECT_EQ(Take(network::MessageType::KeyExchange, second).payload, payload);
    EXPECT_EQ(broker.publications, 0);
    const auto stranger = Connect();
    EXPECT_THROW(server.Handle(stranger, {network::MessageType::KeyExchange, payload}), std::invalid_argument);
}

TEST_F(SessionServerTest, PublicationReceiptWaitsForBrokerConfirmation) {
    broker.hold_publish = true;
    Publish();
    Pump(10);
    ASSERT_TRUE(broker.publish_promise.has_value());
    EXPECT_FALSE(Has(network::MessageType::ChunkPublished, first));
    EXPECT_FALSE(Has(network::MessageType::DeliverChunk, second));
    broker.CompletePublish();
    const auto receipt = network::DecodeChunkPublished(Take(network::MessageType::ChunkPublished, first).payload);
    EXPECT_EQ(receipt.session_id, Session());
    EXPECT_EQ(receipt.transfer_id, Chunk().transfer_id);
    EXPECT_EQ(receipt.offset, Chunk().offset);
}

TEST_F(SessionServerTest, BrokerAckWaitsForRecipientAck) {
    const auto delivery = Deliver();
    EXPECT_EQ(delivery.chunk.data, Chunk().data);
    Pump(10);
    EXPECT_TRUE(broker.acknowledgements.empty());
    EXPECT_EQ(broker.pending.size(), 1);
    Ack(delivery);
    Pump(3);
    EXPECT_EQ(broker.acknowledgements, (std::vector<std::uint64_t>{delivery.delivery_id}));
    EXPECT_TRUE(broker.pending.empty());
}

TEST_F(SessionServerTest, RejectsWrongRecipientWrongSessionAndDuplicateAck) {
    const auto delivery = Deliver();
    EXPECT_THROW(Ack(delivery, first), std::invalid_argument);
    auto wrong = delivery;
    wrong.session_id = Session(2);
    EXPECT_THROW(Ack(wrong), std::invalid_argument);
    EXPECT_TRUE(broker.acknowledgements.empty());
    Ack(delivery);
    EXPECT_THROW(Ack(delivery), std::invalid_argument);
    Pump(3);
    EXPECT_EQ(broker.acknowledgements.size(), 1);
}

TEST_F(SessionServerTest, DisconnectRequeuesUnacknowledgedFragmentAndClosesSession) {
    const auto delivery = Deliver();
    server.RemoveClient(second);
    Pump(3);
    EXPECT_FALSE(server.IsReady(Session()));
    EXPECT_EQ(broker.requeued, (std::vector<std::uint64_t>{delivery.delivery_id}));
    EXPECT_TRUE(broker.acknowledgements.empty());
    EXPECT_EQ(network::DecodeSessionClosed(Take(network::MessageType::SessionClosed, first).payload), Session());
}

TEST_F(SessionServerTest, AcceptedAckIsNotRequeuedAfterDisconnect) {
    const auto delivery = Deliver();
    Ack(delivery);
    server.RemoveClient(second);
    Pump(3);
    EXPECT_EQ(broker.acknowledgements.size(), 1);
    EXPECT_TRUE(broker.requeued.empty());
}

TEST_F(SessionServerTest, PendingGetAfterSessionClosureIsRequeued) {
    broker.hold_get = true;
    Pump();
    ASSERT_TRUE(broker.get_promise.has_value());
    broker.queues.at(broker.get_queue).push_back(Chunk());
    server.CloseSession(Session());
    broker.CompleteGet();
    Pump(3);
    EXPECT_EQ(broker.requeued.size(), 1);
    EXPECT_FALSE(Has(network::MessageType::DeliverChunk, first));
    EXPECT_FALSE(Has(network::MessageType::DeliverChunk, second));
}

TEST_F(SessionServerTest, ReopeningIdCannotReceiveOldPendingGet) {
    broker.hold_get = true;
    Pump();
    ASSERT_TRUE(broker.get_promise.has_value());
    broker.queues.at(broker.get_queue).push_back(Chunk());
    server.CloseSession(Session());
    server.OpenSession(Session(), first, second);
    broker.CompleteGet();
    Pump(8);
    EXPECT_TRUE(server.IsReady(Session()));
    EXPECT_EQ(broker.requeued.size(), 1);
    EXPECT_FALSE(Has(network::MessageType::DeliverChunk, first));
    EXPECT_FALSE(Has(network::MessageType::DeliverChunk, second));
    EXPECT_NE(broker.declared[0], broker.declared[2]);
}

TEST_F(SessionServerTest, PendingPublishDoesNotSendReceiptAfterSessionClosure) {
    broker.hold_publish = true;
    Publish();
    Pump(3);
    ASSERT_TRUE(broker.publish_promise.has_value());
    server.CloseSession(Session());
    broker.CompletePublish();
    Pump(3);
    EXPECT_FALSE(Has(network::MessageType::ChunkPublished, first));
    EXPECT_FALSE(Has(network::MessageType::DeliverChunk, second));
}

TEST_F(SessionServerTest, AckTimeoutDisconnectsReceiverAndRequeues) {
    const auto delivery = Deliver();
    now += std::chrono::seconds(31);
    Pump(3);
    EXPECT_EQ(broker.requeued, (std::vector<std::uint64_t>{delivery.delivery_id}));
    EXPECT_TRUE(std::any_of(events.begin(), events.end(), [&](const auto& event) {
        return event.client == second && event.disconnect;
    }));
    EXPECT_THROW(Ack(delivery), std::invalid_argument);
}

TEST_F(SessionServerTest, OnlyOneFragmentWaitsForAckPerDirection) {
    Publish();
    Publish();
    const auto delivery = network::DecodeChunkDelivery(Take(network::MessageType::DeliverChunk, second).payload);
    Pump(20);
    EXPECT_FALSE(Has(network::MessageType::DeliverChunk, second));
    EXPECT_EQ(broker.pending.size(), 1);
    Ack(delivery);
    const auto next = network::DecodeChunkDelivery(Take(network::MessageType::DeliverChunk, second).payload);
    EXPECT_NE(delivery.delivery_id, next.delivery_id);
}

TEST_F(SessionServerTest, BidirectionalDeliveryUsesSeparateQueues) {
    Publish(first);
    Publish(second);
    const auto to_first = network::DecodeChunkDelivery(Take(network::MessageType::DeliverChunk, first).payload);
    const auto to_second = network::DecodeChunkDelivery(Take(network::MessageType::DeliverChunk, second).payload);
    EXPECT_NE(to_first.delivery_id, to_second.delivery_id);
    EXPECT_NE(broker.pending.at(to_first.delivery_id).first, broker.pending.at(to_second.delivery_id).first);
    Ack(to_first, first);
    Ack(to_second, second);
    Pump(5);
    EXPECT_EQ(broker.acknowledgements.size(), 2);
}

TEST_F(SessionServerTest, PendingAckDoesNotBlockCallerOrStartAnotherBrokerOperation) {
    const auto delivery = Deliver();
    broker.hold_ack = true;
    Ack(delivery);
    Pump(2);
    ASSERT_TRUE(broker.ack_promise.has_value());
    const auto reads = broker.reads;
    Pump(20);
    EXPECT_EQ(broker.reads, reads);
    broker.CompleteAck();
    Pump(3);
    EXPECT_TRUE(broker.pending.empty());
}

TEST_F(SessionServerTest, PendingPublicationsAreBoundedAndDroppedOnClose) {
    broker.hold_publish = true;
    Publish();
    Pump(3);
    for (unsigned i = 1; i < 64; ++i) {
        Publish();
    }
    EXPECT_THROW(Publish(), std::length_error);
    server.CloseSession(Session());
    broker.CompletePublish();
    Pump(3);
    EXPECT_EQ(broker.publications, 1);
}

TEST_F(SessionServerTest, BrokerPublicationFailureStopsServerWithoutReceipt) {
    broker.failure = "publish";
    Publish();
    EXPECT_THROW(Pump(4), std::runtime_error);
    EXPECT_FALSE(server.IsReady(Session()));
    EXPECT_FALSE(Has(network::MessageType::ChunkPublished, first));
    EXPECT_THROW(server.Tick(now), std::logic_error);
    EXPECT_THROW(Publish(), std::logic_error);
}

TEST_F(SessionServerTest, BrokerAckFailureStopsServer) {
    const auto delivery = Deliver();
    broker.failure = "ack";
    Ack(delivery);
    EXPECT_THROW(Pump(4), std::runtime_error);
    EXPECT_FALSE(server.IsReady(Session()));
    EXPECT_EQ(broker.pending.size(), 1);
}

TEST_F(SessionServerTest, BrokerGetFailureStopsServer) {
    broker.failure = "get";
    EXPECT_THROW(Pump(4), std::runtime_error);
    EXPECT_FALSE(server.IsReady(Session()));
}

TEST_F(SessionServerTest, BrokerRequeueFailureStopsServer) {
    (void)Deliver();
    broker.failure = "requeue";
    server.RemoveClient(second);
    EXPECT_THROW(Pump(4), std::runtime_error);
    EXPECT_THROW(server.Tick(now), std::logic_error);
}

TEST_F(SessionServerTest, CloseDropsUnsentEventsAndDeletesQueuesAfterRequeue) {
    Publish();
    for (unsigned i = 0; i < 20 && broker.pending.empty(); ++i) {
        server.Tick(now);
    }
    ASSERT_EQ(broker.pending.size(), 1);
    server.Tick(now);
    server.CloseSession(Session());
    const auto remaining = server.TakeEvents();
    ASSERT_EQ(remaining.size(), 2);
    for (const auto& event : remaining) {
        EXPECT_EQ(event.message.type, network::MessageType::SessionClosed);
    }
    Pump(6);
    EXPECT_TRUE(broker.pending.empty());
    EXPECT_TRUE(broker.queues.empty());
    EXPECT_EQ(broker.requeued.size(), 1);
    EXPECT_EQ(broker.deleted.size(), 2);
}

TEST(SessionServer, CloseDuringDeclarationDeletesOnlyStartedQueue) {
    TestBroker broker;
    server::SessionServer server(broker);
    const auto first = server.AddClient();
    const auto second = server.AddClient();
    server.Handle(first, {network::MessageType::Hello, {}});
    server.Handle(second, {network::MessageType::Hello, {}});
    server.OpenSession(Session(), first, second);
    server.Tick();
    ASSERT_EQ(broker.declared.size(), 1);
    server.CloseSession(Session());
    server.Tick();
    server.Tick();
    EXPECT_EQ(broker.declared.size(), 1);
    EXPECT_EQ(broker.deleted, broker.declared);
    EXPECT_TRUE(broker.queues.empty());
}

TEST(SessionServer, ClosingBeforeDeclarationDoesNotAccessBroker) {
    TestBroker broker;
    server::SessionServer server(broker);
    const auto first = server.AddClient();
    const auto second = server.AddClient();
    server.Handle(first, {network::MessageType::Hello, {}});
    server.Handle(second, {network::MessageType::Hello, {}});
    server.OpenSession(Session(), first, second);
    server.CloseSession(Session());
    server.Tick();
    EXPECT_TRUE(broker.declared.empty());
    EXPECT_TRUE(broker.deleted.empty());
}

TEST_F(SessionServerTest, ClientLimitCanBeReleasedAndNeverReusesIdentity) {
    std::vector<server::ClientID> clients;
    for (unsigned i = 2; i < 128; ++i) {
        clients.push_back(server.AddClient());
    }
    EXPECT_THROW((void)server.AddClient(), std::length_error);
    server.RemoveClient(clients.front());
    EXPECT_GT(server.AddClient(), clients.back());
}

TEST(SessionServer, BrokerDeclarationFailureDoesNotMakeSessionReady) {
    TestBroker broker;
    server::SessionServer server(broker);
    const auto first = server.AddClient();
    const auto second = server.AddClient();
    server.Handle(first, {network::MessageType::Hello, {}});
    server.Handle(second, {network::MessageType::Hello, {}});
    broker.failure = "declare";
    server.OpenSession(Session(), first, second);
    server.Tick();
    EXPECT_THROW(server.Tick(), std::runtime_error);
    EXPECT_FALSE(server.IsReady(Session()));
}

TEST_F(SessionServerTest, SecureChatPassesThroughServerAndBrokerWithoutPlaintext) {
    const protocol::SessionParams params{crypto::Algorithm::RC6, 16, crypto::modes::CipherMode::CBC,
                                         crypto::padding::PaddingMode::PKCS7};
    client::SecureChatSession sender(protocol::Role::Initiator, params, Session());
    client::SecureChatSession receiver(protocol::Role::Responder, params, Session());
    const auto exchange = [&](server::ClientID from, server::ClientID to, network::MessageType type,
                              const std::vector<std::byte>& bytes) {
        server.Handle(from, {type, network::EncodeSessionMessage(type, {Session(), Array(bytes)})});
        return network::DecodeSessionMessage(type, Take(type, to).payload).data;
    };
    const auto request = exchange(first, second, network::MessageType::KeyExchange, sender.CreateRequest());
    const auto response = exchange(second, first, network::MessageType::KeyExchange, receiver.AcceptRequest(Bytes(request)));
    sender.AcceptResponse(Bytes(response));

    const std::string plaintext(5000, 'x');
    std::istringstream input(plaintext);
    std::stringstream encrypted;
    std::stringstream received;
    std::ostringstream output;
    const auto offer = exchange(first, second, network::MessageType::Control, sender.PrepareTransfer(input, encrypted));
    const auto controls = receiver.AcceptControl(Bytes(offer));
    ASSERT_EQ(controls.size(), 1);
    const auto id = std::get<protocol::TransferOffer>(controls[0].payload).message.header.transfer_id;
    receiver.StartReceive(id, received);
    EXPECT_NE(encrypted.str(), plaintext);

    while (const auto chunk = sender.NextChunk(id)) {
        server.Handle(first, {network::MessageType::PublishChunk, network::EncodeChunkMessage({Session(), *chunk})});
        const auto receipt = network::DecodeChunkPublished(Take(network::MessageType::ChunkPublished, first).payload);
        EXPECT_EQ(receipt.offset, chunk->offset);
        const auto delivery = network::DecodeChunkDelivery(Take(network::MessageType::DeliverChunk, second).payload);
        EXPECT_EQ(delivery.chunk.data, chunk->data);
        EXPECT_TRUE(receiver.AcceptChunk(delivery.chunk));
        Ack(delivery);
        Pump(3);
    }

    receiver.DecryptTransfer(id, output);
    receiver.FinishReceiving(id);
    sender.FinishSending(id);
    EXPECT_EQ(output.str(), plaintext);
    EXPECT_TRUE(broker.pending.empty());
    EXPECT_EQ(broker.acknowledgements.size(), 5);
    for (const auto& [name, queue] : broker.queues) {
        EXPECT_TRUE(queue.empty());
    }
}

TEST_F(SessionServerTest, TextTravelsThroughBrokerAndIsDeletedAfterRecipientAcknowledgement) {
    const protocol::SessionParams params{crypto::Algorithm::Camellia, 32, crypto::modes::CipherMode::CBC, crypto::padding::PaddingMode::PKCS7};
    client::SecureChatSession alice(protocol::Role::Initiator, params, Session());
    client::SecureChatSession bob(protocol::Role::Responder, params, Session());
    const auto request = alice.CreateRequest();
    server.Handle(first, {network::MessageType::KeyExchange, network::EncodeSessionMessage(network::MessageType::KeyExchange, {Session(), Array(request)})});
    const auto routed_request = network::DecodeSessionMessage(network::MessageType::KeyExchange, Take(network::MessageType::KeyExchange, second).payload);
    const auto response = bob.AcceptRequest(Bytes(routed_request.data));
    server.Handle(second, {network::MessageType::KeyExchange, network::EncodeSessionMessage(network::MessageType::KeyExchange, {Session(), Array(response)})});
    const auto routed_response = network::DecodeSessionMessage(network::MessageType::KeyExchange, Take(network::MessageType::KeyExchange, first).payload);
    alice.AcceptResponse(Bytes(routed_response.data));
    client::TextChat outgoing(alice, Session());
    client::TextChat incoming(bob, Session());
    const auto text = QByteArray("Привет\n") + QByteArray(20000, 'x');
    const QByteArray reply("Reply 🌍");
    outgoing.Send(text);
    incoming.Send(reply);
    unsigned received = 0;
    unsigned delivered = 0;
    unsigned publications = 0;
    for (unsigned step = 0; step < 5000 && (received != 2 || delivered != 2); ++step) {
        for (const auto client : {first, second}) {
            auto output = (client == first ? outgoing : incoming).TakeUpdates();
            for (const auto& event : output.events) {
                if (event.state == client::TextState::Received) {
                    ++received;
                    EXPECT_EQ(event.text, client == first ? reply : text);
                }
                if (event.state == client::TextState::Delivered) ++delivered;
            }
            for (const auto& message : output.messages) {
                if (message.type == network::MessageType::PublishChunk) ++publications;
                server.Handle(client, message);
            }
        }
        server.Tick(now);
        for (const auto& event : server.TakeEvents()) {
            ASSERT_FALSE(event.disconnect);
            (event.client == first ? outgoing : incoming).Handle(event.message);
        }
    }
    EXPECT_EQ(received, 2);
    EXPECT_EQ(delivered, 2);
    EXPECT_GT(publications, 2);
    EXPECT_EQ(broker.publications, publications);
    for (unsigned i = 0; i < 20; ++i) server.Tick(now);
    EXPECT_EQ(broker.acknowledgements.size(), publications);
    EXPECT_TRUE(broker.pending.empty());
    for (const auto& [queue, chunks] : broker.queues) EXPECT_TRUE(chunks.empty());
}

TEST_F(SessionServerTest, LateMessagesFromClosedSessionAreDiscardedOnlyForItsParticipants) {
    const auto delivery = Deliver();
    events.clear();
    server.CloseSession(Session());
    EXPECT_NO_THROW(Ack(delivery));
    EXPECT_NO_THROW(Publish());
    const auto stranger = server.AddClient();
    server.Handle(stranger, {network::MessageType::Hello, {}});
    EXPECT_THROW(server.Handle(stranger, {network::MessageType::AckChunk,
        network::EncodeChunkAck({Session(), delivery.delivery_id})}), std::invalid_argument);
    Pump(20);
    EXPECT_EQ(broker.requeued, (std::vector<std::uint64_t>{delivery.delivery_id}));
    EXPECT_FALSE(Has(network::MessageType::ChunkPublished, first));
}

TEST_F(SessionServerTest, FilesAndTextPassThroughRoomExchangeBrokerAndReconnect) {
    class AcceptedContacts final : public server::ContactStore {
    public:
        std::future<bool> IsContact(server::UserID, server::UserID) override { return Ready(true); }
        std::future<network::ContactReply> Contacts(server::UserID, network::ContactRequest) override {
            return Ready(network::ContactReply{});
        }
    } contacts;
    server.CloseSession(Session());
    Pump(20);
    events.clear();
    server::RoomServer rooms(server, contacts);
    rooms.Bind(first, {1, "alice"});
    rooms.Bind(second, {2, "bob"});
    const protocol::SessionParams params{crypto::Algorithm::Camellia, 32, crypto::modes::CipherMode::CTR, crypto::padding::PaddingMode::PKCS7};
    rooms.Handle(first, {network::RoomAction::Create, {}, 2, params});
    rooms.Tick();
    client::RoomClient alice;
    client::RoomClient bob;
    const auto invitations = rooms.TakeEvents();
    ASSERT_EQ(invitations.size(), 2);
    for (const auto& event : invitations) {
        (void)(event.client == first ? alice : bob).Apply(network::DecodeRoomEvent(event.message.payload));
    }
    const auto room_id = alice.Current()->id;
    protocol::SessionID previous{};
    QTemporaryDir directory;
    const auto path = directory.filePath("binary.dat");
    const auto encoded = QFile::encodeName(path);
    std::string binary(65539, '\0');
    for (std::size_t i = 0; i < binary.size() - 3; ++i) {
        binary[i] = static_cast<char>(i % 256);
    }
    {
        std::ofstream output(encoded.constData(), std::ios::binary);
        output.write(binary.data(), static_cast<std::streamsize>(binary.size()));
    }
    for (unsigned round = 0; round < 2; ++round) {
        SCOPED_TRACE(round);
        if (round != 0) {
            rooms.Handle(first, {network::RoomAction::Join, room_id});
        }
        rooms.Handle(second, {network::RoomAction::Join, room_id});
        for (unsigned step = 0; step < 100 && (!alice.IsReady() || !bob.IsReady()); ++step) {
            server.Tick(now);
            rooms.Tick();
            for (const auto& event : rooms.TakeEvents()) {
                const auto output = (event.client == first ? alice : bob).Apply(network::DecodeRoomEvent(event.message.payload));
                if (output) {
                    server.Handle(event.client, *output);
                }
            }
            for (const auto& event : server.TakeEvents()) {
                ASSERT_FALSE(event.disconnect);
                ASSERT_EQ(event.message.type, network::MessageType::KeyExchange);
                const auto response = (event.client == first ? alice : bob).Exchange(
                    network::DecodeSessionMessage(event.message.type, event.message.payload));
                if (response) {
                    server.Handle(event.client, *response);
                }
            }
        }
        ASSERT_TRUE(alice.IsReady());
        ASSERT_TRUE(bob.IsReady());
        const auto session = alice.Current()->session_id;
        EXPECT_EQ(bob.Current()->session_id, session);
        EXPECT_NE(session, previous);
        previous = session;
        const auto alice_session = alice.SharedSession();
        const auto bob_session = bob.SharedSession();
        client::TextChat sender(*alice_session, session);
        client::TextChat receiver(*bob_session, session);
        sender.SendFile(path);
        receiver.Send(QByteArray("reply\0text", 10));
        unsigned received = 0;
        unsigned delivered = 0;
        std::optional<network::Message> old_publication;
        for (unsigned step = 0; step < 10000 && (received != 2 || delivered != 2); ++step) {
            for (const auto client_id : {first, second}) {
                auto output = (client_id == first ? sender : receiver).TakeUpdates();
                for (const auto& event : output.events) {
                    if (event.state == client::TextState::Received) {
                        ++received;
                        if (client_id == second) {
                            ASSERT_TRUE(event.file);
                            EXPECT_EQ(event.file->name, "binary.dat");
                            event.file->stream.seekg(0);
                            const std::string actual{std::istreambuf_iterator<char>(event.file->stream), {}};
                            EXPECT_EQ(actual, binary);
                        } else {
                            EXPECT_EQ(event.text, QByteArray("reply\0text", 10));
                        }
                    }
                    if (event.state == client::TextState::Delivered) {
                        ++delivered;
                    }
                }
                for (const auto& message : output.messages) {
                    if (client_id == first && message.type == network::MessageType::PublishChunk) {
                        old_publication = message;
                    }
                    server.Handle(client_id, message);
                }
            }
            server.Tick(now);
            for (const auto& event : server.TakeEvents()) {
                ASSERT_FALSE(event.disconnect);
                (event.client == first ? sender : receiver).Handle(event.message);
            }
        }
        ASSERT_EQ(received, 2);
        ASSERT_EQ(delivered, 2);
        for (unsigned i = 0; i < 20; ++i) {
            server.Tick(now);
        }
        EXPECT_TRUE(broker.pending.empty());
        for (const auto& [name, chunks] : broker.queues) {
            EXPECT_TRUE(chunks.empty());
        }
        rooms.Handle(first, {network::RoomAction::LeaveBoth, room_id});
        for (const auto& event : rooms.TakeEvents()) {
            const auto state = network::DecodeRoomEvent(event.message.payload);
            EXPECT_EQ(state.state, network::RoomState::Disconnected);
            (void)(event.client == first ? alice : bob).Apply(state);
        }
        EXPECT_FALSE(alice.IsReady());
        EXPECT_FALSE(bob.IsReady());
        ASSERT_TRUE(old_publication);
        EXPECT_NO_THROW(server.Handle(first, *old_publication));
        for (unsigned i = 0; i < 20; ++i) {
            server.Tick(now);
        }
        for (const auto& event : server.TakeEvents()) {
            EXPECT_EQ(event.message.type, network::MessageType::SessionClosed);
        }
        EXPECT_TRUE(broker.queues.empty());
    }
    rooms.Handle(first, {network::RoomAction::Close, room_id});
    const auto closed = rooms.TakeEvents();
    ASSERT_EQ(closed.size(), 2);
    for (const auto& event : closed) {
        (void)(event.client == first ? alice : bob).Apply(network::DecodeRoomEvent(event.message.payload));
    }
    EXPECT_FALSE(alice.Current());
    EXPECT_FALSE(bob.Current());
}
