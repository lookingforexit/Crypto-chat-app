#ifndef CRYPTOCHAT_RABBITMQ_BROKER_HPP
#define CRYPTOCHAT_RABBITMQ_BROKER_HPP

#include <future>
#include <memory>
#include <optional>
#include <string>
#include "protocol/transfer.hpp"
#include "server/fragment_broker.hpp"

namespace server {
    struct RabbitMqSettings {
        std::string host = "127.0.0.1";
        std::uint16_t port = 5672;
        std::string user = "cryptochat";
        std::string password = "local-development-only";
        std::string virtual_host = "/";
    };

    class RabbitMqBroker final : public FragmentBroker {
    public:
        explicit RabbitMqBroker(RabbitMqSettings settings = {});
        ~RabbitMqBroker() override;

        RabbitMqBroker(const RabbitMqBroker& other) = delete;
        RabbitMqBroker& operator=(const RabbitMqBroker& other) = delete;

        [[nodiscard]]
        std::future<void> Connect();
        [[nodiscard]]
        std::future<void> Disconnect();
        [[nodiscard]]
        std::future<void> DeclareQueue(std::string queue) override;
        [[nodiscard]]
        std::future<void> DeleteQueue(std::string queue) override;
        [[nodiscard]]
        std::future<void> Publish(std::string queue, protocol::TransferChunk chunk) override;
        [[nodiscard]]
        std::future<std::optional<BrokerDelivery>> Get(std::string queue) override;
        [[nodiscard]]
        std::future<void> Ack(std::uint64_t delivery_tag) override;
        [[nodiscard]]
        std::future<void> Requeue(std::uint64_t delivery_tag) override;

    private:
        class RabbitMqBrokerImpl;
        std::unique_ptr<RabbitMqBrokerImpl> impl_;
    };
}

#endif
