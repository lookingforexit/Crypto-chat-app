#include <gtest/gtest.h>
#include <stdexcept>
#include "server/rabbitmq_broker.hpp"

namespace {
    protocol::TransferChunk Chunk() {
        protocol::TransferChunk chunk{};
        chunk.transfer_id[0] = std::byte{1};
        chunk.total_size = 3;
        chunk.data = {std::byte{0}, std::byte{1}, std::byte{255}};

        return chunk;
    }

}

TEST(RabbitMqBroker, RejectsInvalidSettings) {
    for (int change = 0; change < 6; ++change) {
        server::RabbitMqSettings settings;

        switch (change) {
            case 0: settings.host.clear(); break;
            case 1: settings.port = 0; break;
            case 2: settings.user.clear(); break;
            case 3: settings.password.clear(); break;
            case 4: settings.virtual_host.clear(); break;
            case 5: settings.host = std::string("a\0b", 3); break;
        }

        EXPECT_THROW((void)server::RabbitMqBroker(settings), std::invalid_argument);
    }
}

TEST(RabbitMqBroker, RejectsInvalidQueueNames) {
    server::RabbitMqBroker broker;

    for (const auto& queue : {std::string{}, std::string(256, 'x'), std::string("a\0b", 3), std::string("amq.test")}) {
        EXPECT_THROW((void)broker.DeclareQueue(queue), std::invalid_argument);
        EXPECT_THROW((void)broker.Publish(queue, Chunk()), std::invalid_argument);
        EXPECT_THROW((void)broker.Get(queue), std::invalid_argument);
        EXPECT_THROW((void)broker.DeleteQueue(queue), std::invalid_argument);
    }
}

TEST(RabbitMqBroker, RequiresConnectionAndPropagatesWorkerErrors) {
    server::RabbitMqBroker broker;
    EXPECT_THROW(broker.DeclareQueue("test").get(), std::logic_error);
    EXPECT_THROW(broker.Publish("test", Chunk()).get(), std::logic_error);
    EXPECT_THROW((void)broker.Get("test").get(), std::logic_error);
    EXPECT_THROW(broker.Ack(1).get(), std::logic_error);
    EXPECT_THROW(broker.Requeue(1).get(), std::logic_error);
    EXPECT_THROW(broker.DeleteQueue("test").get(), std::logic_error);
    EXPECT_NO_THROW(broker.Disconnect().get());
    EXPECT_NO_THROW(broker.Disconnect().get());
}

TEST(RabbitMqBroker, RejectsInvalidFragmentBeforeEnqueue) {
    server::RabbitMqBroker broker;
    auto chunk = Chunk();
    chunk.offset = 4;
    EXPECT_THROW((void)broker.Publish("test", chunk), std::invalid_argument);
}
