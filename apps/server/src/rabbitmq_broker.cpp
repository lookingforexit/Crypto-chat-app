#include "server/rabbitmq_broker.hpp"

#include <amqp.h>
#include <amqp_framing.h>
#include <amqp_tcp_socket.h>
#include <sys/socket.h>
#include <condition_variable>
#include <functional>
#include <limits>
#include <mutex>
#include <queue>
#include <map>
#include <ranges>
#include <stdexcept>
#include <thread>
#include <utility>

namespace server {
    namespace {
        inline constexpr amqp_channel_t kPublishChannel = 1;
        inline constexpr amqp_channel_t kReceiveChannel = 2;
        inline constexpr std::size_t kMaxPending = 64;

        void ValidateText(const std::string& value) {
            if (value.empty() || value.find('\0') != std::string::npos) {
                throw std::invalid_argument("invalid broker settings");
            }
        }

        void ValidateQueue(const std::string& queue) {
            if (queue.empty() || queue.size() > 255 || queue.find('\0') != std::string::npos ||
                queue.starts_with("amq.")) {
                throw std::invalid_argument("invalid broker queue");
            }
        }

        class Connection final {
        public:
            explicit Connection(RabbitMqSettings settings) : settings_(std::move(settings)) {}

            ~Connection() {
                Disconnect();
            }

            void Disconnect() {
                if (connection_ != nullptr) {
                    amqp_destroy_connection(connection_);
                    connection_ = nullptr;
                }

                pending_.clear();
            }

            void Connect() {
                if (connection_ != nullptr) {
                    throw std::logic_error("broker already connected");
                }

                connection_ = amqp_new_connection();

                if (connection_ == nullptr) {
                    throw std::runtime_error("unable to create broker connection");
                }

                try {
                    auto* socket = amqp_tcp_socket_new(connection_);

                    if (socket == nullptr) {
                        throw std::runtime_error("unable to create broker socket");
                    }

                    timeval timeout{2, 0};
                    Check(amqp_socket_open_noblock(socket, settings_.host.c_str(), settings_.port, &timeout));
                    const auto fd = amqp_get_sockfd(connection_);

                    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
                        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
                        throw std::runtime_error("unable to set broker timeout");
                    }

                    Check(amqp_set_handshake_timeout(connection_, &timeout));
                    Check(amqp_set_rpc_timeout(connection_, &timeout));
                    Check(amqp_login(connection_, settings_.virtual_host.c_str(), 2, 131072, 0,
                                     AMQP_SASL_METHOD_PLAIN, settings_.user.c_str(), settings_.password.c_str()));
                    amqp_channel_open(connection_, kPublishChannel);
                    Check(amqp_get_rpc_reply(connection_));
                    amqp_channel_open(connection_, kReceiveChannel);
                    Check(amqp_get_rpc_reply(connection_));
                    amqp_confirm_select(connection_, kPublishChannel);
                    Check(amqp_get_rpc_reply(connection_));
                    next_publish_ = 1;
                } catch (...) {
                    Disconnect();
                    throw;
                }
            }

            void DeclareQueue(const std::string& queue) {
                RequireConnected();
                amqp_queue_declare(connection_, kReceiveChannel, amqp_cstring_bytes(queue.c_str()),
                                   0, 1, 0, 0, amqp_empty_table);
                Check(amqp_get_rpc_reply(connection_));
                amqp_maybe_release_buffers(connection_);
            }

            void DeleteQueue(const std::string& queue) {
                RequireConnected();

                for (const auto &[fst, snd]: pending_ | std::views::values) {
                    if (snd == queue) {
                        throw std::logic_error("broker queue has pending fragments");
                    }
                }

                amqp_queue_delete(connection_, kReceiveChannel, amqp_cstring_bytes(queue.c_str()), 1, 0);
                Check(amqp_get_rpc_reply(connection_));
                amqp_maybe_release_buffers(connection_);
            }

            void Publish(const std::string& queue, const protocol::TransferChunk& chunk) {
                RequireConnected();
                if (next_publish_ == std::numeric_limits<std::uint64_t>::max()) {
                    throw std::overflow_error("broker publish sequence exhausted");
                }

                const auto data = protocol::EncodeTransferChunk(chunk);
                amqp_basic_properties_t properties{};
                properties._flags = AMQP_BASIC_DELIVERY_MODE_FLAG | AMQP_BASIC_CONTENT_TYPE_FLAG;
                properties.delivery_mode = 2;
                properties.content_type = amqp_cstring_bytes("application/octet-stream");
                const amqp_bytes_t body{data.size(), const_cast<std::byte*>(data.data())};
                Check(amqp_basic_publish(connection_, kPublishChannel, amqp_empty_bytes,
                                         amqp_cstring_bytes(queue.c_str()), 1, 0, &properties, body));
                bool returned = false;

                for (;;) {
                    amqp_frame_t frame{};
                    timeval timeout{.tv_sec = 2, .tv_usec = 0};
                    Check(amqp_simple_wait_frame_noblock(connection_, &frame, &timeout));

                    if (frame.frame_type == AMQP_FRAME_HEARTBEAT) {
                        continue;
                    }

                    if (frame.frame_type != AMQP_FRAME_METHOD || frame.channel != kPublishChannel) {
                        Fail();
                    }

                    if (frame.payload.method.id == AMQP_BASIC_RETURN_METHOD) {
                        amqp_message_t message{};
                        Check(amqp_read_message(connection_, kPublishChannel, &message, 0));
                        amqp_destroy_message(&message);
                        returned = true;
                        continue;
                    }

                    if (frame.payload.method.id != AMQP_BASIC_ACK_METHOD) {
                        Fail();
                    }

                    const auto* ack = static_cast<amqp_basic_ack_t*>(frame.payload.method.decoded);

                    if (ack->delivery_tag != next_publish_) {
                        Fail();
                    }

                    ++next_publish_;
                    amqp_maybe_release_buffers(connection_);

                    if (returned) {
                        throw std::runtime_error("broker queue wasnt found");
                    }

                    return;
                }
            }

            std::optional<BrokerDelivery> Get(const std::string& queue) {
                RequireConnected();

                if (pending_.size() >= kMaxPending) {
                    throw std::length_error("too many pending fragments");
                }

                const auto reply = amqp_basic_get(connection_, kReceiveChannel, amqp_cstring_bytes(queue.c_str()), 0);
                Check(reply);

                if (reply.reply.id == AMQP_BASIC_GET_EMPTY_METHOD) {
                    amqp_maybe_release_buffers(connection_);
                    return std::nullopt;
                }

                if (reply.reply.id != AMQP_BASIC_GET_OK_METHOD) {
                    Fail();
                }

                const auto* delivery = static_cast<amqp_basic_get_ok_t*>(reply.reply.decoded);
                const auto tag = delivery->delivery_tag;
                const auto redelivered = delivery->redelivered != 0;
                amqp_message_t message{};
                Check(amqp_read_message(connection_, kReceiveChannel, &message, 0));
                protocol::TransferChunk chunk;

                try {
                    chunk = protocol::DecodeTransferChunk({static_cast<const std::byte*>(message.body.bytes), message.body.len});
                } catch (...) {
                    amqp_destroy_message(&message);
                    Disconnect();
                    throw;
                }

                amqp_destroy_message(&message);
                amqp_maybe_release_buffers(connection_);
                if (next_delivery_ == std::numeric_limits<std::uint64_t>::max()) {
                    Disconnect();
                    throw std::overflow_error("broker delivery sequence exhausted");
                }

                const auto id = next_delivery_++;
                pending_.emplace(id, std::pair{tag, queue});

                return BrokerDelivery{.delivery_tag = id, .redelivered = redelivered, .chunk = std::move(chunk)};
            }

            void Ack(std::uint64_t tag, bool requeue) {
                RequireConnected();

                const auto found = pending_.find(tag);

                if (found == pending_.end()) {
                    throw std::invalid_argument("unknown broker delivery");
                }

                if (requeue) {
                    Check(amqp_basic_reject(connection_, kReceiveChannel, found->second.first, 1));
                } else {
                    Check(amqp_basic_ack(connection_, kReceiveChannel, found->second.first, 0));
                }

                pending_.erase(tag);
            }

        private:
            void RequireConnected() const {
                if (connection_ == nullptr) {
                    throw std::logic_error("broker wasnt connected");
                }
            }

            [[noreturn]]
            void Fail() {
                Disconnect();
                throw std::runtime_error("broker operation failed");
            }

            void Check(int status) {
                if (status != AMQP_STATUS_OK) {
                    Fail();
                }
            }

            void Check(amqp_rpc_reply_t reply) {
                if (reply.reply_type != AMQP_RESPONSE_NORMAL) {
                    Fail();
                }
            }

            RabbitMqSettings settings_;
            amqp_connection_state_t connection_{};
            std::uint64_t next_publish_ = 1;
            std::uint64_t next_delivery_ = 1;
            std::map<std::uint64_t, std::pair<std::uint64_t, std::string>> pending_;
        };
    }

    class RabbitMqBroker::RabbitMqBrokerImpl {
    public:
        explicit RabbitMqBrokerImpl(RabbitMqSettings settings)
            : connection_(std::move(settings)), worker_([this] { Run(); }) {}

        ~RabbitMqBrokerImpl() {
            {
                std::lock_guard lock(mutex_);
                stopping_ = true;
                tasks_ = {};
            }

            ready_.notify_one();
            worker_.join();
        }

        template<class Function>
        auto Submit(Function function) {
            using Result = std::invoke_result_t<Function, Connection&>;
            auto task = std::make_shared<std::packaged_task<Result()>>(
                [this, function = std::move(function)]() mutable { return function(connection_); });
            auto result = task->get_future();

            {
                std::lock_guard lock(mutex_);

                if (tasks_.size() >= kMaxPending) {
                    throw std::length_error("too many broker requests");
                }

                tasks_.push([task] { (*task)(); });
            }

            ready_.notify_one();

            return result;
        }

    private:
        void Run() {
            for (;;) {
                std::function<void()> task;

                {
                    std::unique_lock lock(mutex_);
                    ready_.wait(lock, [this] { return stopping_ || !tasks_.empty(); });

                    if (stopping_) {
                        break;
                    }

                    task = std::move(tasks_.front());
                    tasks_.pop();
                }

                task();
            }

            connection_.Disconnect();
        }

        Connection connection_;
        std::mutex mutex_;
        std::condition_variable ready_;
        std::queue<std::function<void()>> tasks_;
        bool stopping_{};
        std::thread worker_;
    };

    RabbitMqBroker::RabbitMqBroker(RabbitMqSettings settings) {
        ValidateText(settings.host);
        ValidateText(settings.user);
        ValidateText(settings.password);
        ValidateText(settings.virtual_host);

        if (settings.port == 0) {
            throw std::invalid_argument("invalid broker port");
        }

        impl_ = std::make_unique<RabbitMqBrokerImpl>(std::move(settings));
    }

    RabbitMqBroker::~RabbitMqBroker() = default;

    std::future<void> RabbitMqBroker::Connect() {
        return impl_->Submit([](Connection& connection) { connection.Connect(); });
    }

    std::future<void> RabbitMqBroker::Disconnect() {
        return impl_->Submit([](Connection& connection) { connection.Disconnect(); });
    }

    std::future<void> RabbitMqBroker::DeclareQueue(std::string queue) {
        ValidateQueue(queue);
        return impl_->Submit([queue = std::move(queue)](Connection& connection) { connection.DeclareQueue(queue); });
    }

    std::future<void> RabbitMqBroker::DeleteQueue(std::string queue) {
        ValidateQueue(queue);
        return impl_->Submit([queue = std::move(queue)](Connection& connection) { connection.DeleteQueue(queue); });
    }

    std::future<void> RabbitMqBroker::Publish(std::string queue, protocol::TransferChunk chunk) {
        ValidateQueue(queue);
        protocol::ValidateTransferChunk(chunk);
        return impl_->Submit([queue = std::move(queue), chunk = std::move(chunk)](Connection& connection) {
            connection.Publish(queue, chunk);
        });
    }

    std::future<std::optional<BrokerDelivery>> RabbitMqBroker::Get(std::string queue) {
        ValidateQueue(queue);
        return impl_->Submit([queue = std::move(queue)](Connection& connection) { return connection.Get(queue); });
    }

    std::future<void> RabbitMqBroker::Ack(std::uint64_t delivery_tag) {
        return impl_->Submit([delivery_tag](Connection& connection) { connection.Ack(delivery_tag, false); });
    }

    std::future<void> RabbitMqBroker::Requeue(std::uint64_t delivery_tag) {
        return impl_->Submit([delivery_tag](Connection& connection) { connection.Ack(delivery_tag, true); });
    }
}
