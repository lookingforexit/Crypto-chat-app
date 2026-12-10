#ifndef CRYPTOCHAT_FRAGMENT_BROKER_HPP
#define CRYPTOCHAT_FRAGMENT_BROKER_HPP

#include <future>
#include <optional>
#include <string>
#include "protocol/transfer.hpp"

namespace server {
    struct BrokerDelivery {
        std::uint64_t delivery_tag{};
        bool redelivered{};
        protocol::TransferChunk chunk;
    };

    class FragmentBroker {
    public:
        virtual ~FragmentBroker() = default;
        virtual std::future<void> DeclareQueue(std::string queue) = 0;
        virtual std::future<void> DeleteQueue(std::string queue) = 0;
        virtual std::future<void> Publish(std::string queue, protocol::TransferChunk chunk) = 0;
        virtual std::future<std::optional<BrokerDelivery>> Get(std::string queue) = 0;
        virtual std::future<void> Ack(std::uint64_t delivery_tag) = 0;
        virtual std::future<void> Requeue(std::uint64_t delivery_tag) = 0;
    };
}

#endif
