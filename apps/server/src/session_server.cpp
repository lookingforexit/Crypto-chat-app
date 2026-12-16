#include <array>
#include <algorithm>
#include <deque>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include "server/session_server.hpp"

#include <ranges>

namespace server {
    class SessionServer::Impl {
    public:
        explicit Impl(FragmentBroker& broker) : broker_(broker) {}

        enum class OperationType { Declare, Delete, Publish, Get, Ack, Requeue };

        struct Command {
            OperationType type{};
            protocol::SessionID session_id{};
            std::uint64_t generation{};
            ClientID client{};
            std::string queue;
            protocol::TransferChunk chunk;
            network::ChunkPublished receipt;
            std::uint64_t delivery_id{};
        };

        struct Operation {
            Command command;
            std::future<void> result;
            std::future<std::optional<BrokerDelivery>> delivery;
        };

        struct Session {
            std::uint64_t generation{};
            std::array<ClientID, 2> clients{};
            std::array<std::string, 2> queues;
            unsigned declared{};
        };

        struct WaitingDelivery {
            protocol::SessionID session_id{};
            ClientID receiver{};
            std::chrono::steady_clock::time_point deadline;
        };

        void RequireActive() const {
            if (failed_) {
                throw std::logic_error("server stopped");
            }
        }

        void Send(ClientID client, network::MessageType type, QByteArray payload) {
            if (events_.size() >= 256) {
                throw std::length_error("too many server events");
            }

            events_.push_back({.client = client, .message = {.type = type, .payload = std::move(payload)}, .disconnect = false});
        }

        ClientID AddClient() {
            RequireActive();
            if (clients_.size() >= 128 || next_client_ == std::numeric_limits<ClientID>::max()) {
                throw std::length_error("too many clients");
            }

            const auto id = next_client_++;
            clients_.emplace(id, false);
            return id;
        }

        void OpenSession(const protocol::SessionID& id, ClientID initiator, ClientID responder) {
            RequireActive();
            if (!clients_.contains(initiator) || !clients_.contains(responder) ||
                !clients_.at(initiator) || !clients_.at(responder)) {
                throw std::invalid_argument("client isnt connected");
            }

            if (sessions_.size() >= 32 || commands_.size() > 126 ||
                next_generation_ == std::numeric_limits<std::uint64_t>::max()) {
                throw std::length_error("too many sessions");
            }

            router_.AddSession(id, initiator, responder);
            Session session;
            session.generation = next_generation_++;
            session.clients = {initiator, responder};
            const QByteArray bytes(reinterpret_cast<const char*>(id.data()), (id.size()));
            const auto hex = bytes.toHex();
            const auto prefix = "cryptochat." + std::string(hex.constData(), hex.size()) +"." + std::to_string(session.generation);

            for (std::size_t i = 0; i < session.queues.size(); ++i) {
                session.queues[i] = prefix + "." + std::to_string(i);
                Command command;
                command.type = OperationType::Declare;
                command.session_id = id;
                command.generation = session.generation;
                command.queue = session.queues[i];
                commands_.push_back(std::move(command));
            }

            sessions_.emplace(id, std::move(session));
        }

        bool IsReady(const protocol::SessionID& id) const {
            const auto found = sessions_.find(id);
            return !failed_ && found != sessions_.end() && found->second.declared == 2;
        }

        bool IsCurrent(const Command& command) const {
            const auto found = sessions_.find(command.session_id);
            return found != sessions_.end() && found->second.generation == command.generation;
        }

        void Release(std::uint64_t id, OperationType type) {
            Command command;
            command.type = type;
            command.delivery_id = id;
            commands_.push_front(std::move(command));
            waiting_.erase(id);
        }

        void CloseSession(const protocol::SessionID& id) {
            const auto found = sessions_.find(id);
            if (found == sessions_.end()) {
                return;
            }

            const auto clients = found->second.clients;
            closed_.emplace_back(id, clients);
            if (closed_.size() > 256) {
                closed_.pop_front();
            }
            std::vector<std::string> queues;
            for (std::size_t i = 0; i < found->second.queues.size(); ++i) {
                if (i < found->second.declared ||
                    (operation_ && operation_->command.type == OperationType::Declare &&
                     operation_->command.queue == found->second.queues[i])) {
                    queues.push_back(found->second.queues[i]);
                }
            }
            const auto pending = router_.RemoveSession(id);
            sessions_.erase(found);
            const auto prefix = network::EncodeSessionClosed(id);
            std::erase_if(events_, [&](const ServerEvent& event) {
                return !event.disconnect && event.message.type != network::MessageType::HelloReply &&
                       event.message.payload.startsWith(prefix);
            });

            for (auto it = commands_.begin(); it != commands_.end();) {
                if ((it->type == OperationType::Declare || it->type == OperationType::Publish) && it->session_id == id) {
                    if (it->type == OperationType::Publish) {
                        --publishing_;
                    }
                    it = commands_.erase(it);
                } else {
                    ++it;
                }
            }

            for (const auto delivery : pending) {
                Release(delivery, OperationType::Requeue);
            }

            for (auto& queue : queues) {
                Command command;
                command.type = OperationType::Delete;
                command.queue = std::move(queue);
                commands_.push_back(std::move(command));
            }

            for (const auto client : clients) {
                if (clients_.contains(client)) {
                    Send(client, network::MessageType::SessionClosed, network::EncodeSessionClosed(id));
                }
            }
        }

        void RemoveClient(ClientID client) {
            clients_.erase(client);
            std::erase_if(events_, [client](const ServerEvent& event) { return event.client == client; });
            std::vector<protocol::SessionID> closed;

            for (const auto& [id, session] : sessions_) {
                if (session.clients[0] == client || session.clients[1] == client) {
                    closed.push_back(id);
                }
            }

            for (const auto& id : closed) {
                CloseSession(id);
            }
        }

        void Handle(ClientID client, const network::Message& message) {
            RequireActive();
            const auto found = clients_.find(client);
            if (found == clients_.end()) {
                throw std::invalid_argument("client wasnt found");
            }

            if (!found->second) {
                if (message.type != network::MessageType::Hello || !message.payload.isEmpty()) {
                    throw std::invalid_argument("invalid client hello");
                }
                Send(client, network::MessageType::HelloReply, {});
                found->second = true;
                return;
            }

            if (message.payload.size() >= 16) {
                protocol::SessionID id;
                std::copy_n(reinterpret_cast<const std::byte*>(message.payload.constData()), id.size(), id.begin());
                const auto closed = std::ranges::find_if(closed_, [&](const auto& entry) {
                    return entry.first == id && (entry.second[0] == client || entry.second[1] == client);
                });
                if (!sessions_.contains(id) && closed != closed_.end()) {
                    if (message.type == network::MessageType::AckChunk) {
                        (void)network::DecodeChunkAck(message.payload);
                    } else if (message.type == network::MessageType::PublishChunk) {
                        (void)network::DecodeChunkMessage(message.payload);
                    } else if (message.type == network::MessageType::KeyExchange || message.type == network::MessageType::Control ||
                               message.type == network::MessageType::TransferReceived) {
                        (void)network::DecodeSessionMessage(message.type, message.payload);
                    } else {
                        throw std::invalid_argument("invalid client msg type");
                    }

                    return;
                }
            }
            if (message.type == network::MessageType::AckChunk) {
                const auto id = router_.AcceptAck(client, message.payload);
                Release(id, OperationType::Ack);
                return;
            }

            const auto routed = router_.Route(client, message);
            if (!IsReady(routed.session_id)) {
                throw std::logic_error("session isnt ready");
            }

            if (message.type != network::MessageType::PublishChunk) {
                Send(routed.receiver, message.type, message.payload);
                return;
            }

            if (publishing_ >= 64) {
                throw std::length_error("too many pending publications");
            }

            auto [session_id, chunk] = network::DecodeChunkMessage(message.payload);
            const auto& session = sessions_.at(routed.session_id);
            Command command;
            command.type = OperationType::Publish;
            command.session_id = routed.session_id;
            command.generation = session.generation;
            command.client = client;
            command.queue = session.queues[routed.receiver == session.clients[0] ? 0 : 1];
            command.receipt = {routed.session_id, chunk.transfer_id, chunk.offset};
            command.chunk = std::move(chunk);
            commands_.push_back(std::move(command));
            ++publishing_;
        }

        void Complete(std::chrono::steady_clock::time_point now) {
            if (!operation_) {
                return;
            }

            const auto ready = operation_->command.type == OperationType::Get
                ? operation_->delivery.wait_for(std::chrono::seconds(0))
                : operation_->result.wait_for(std::chrono::seconds(0));
            if (ready != std::future_status::ready) {
                return;
            }

            auto [command, result, delivery_future] = std::move(*operation_);
            operation_.reset();
            if (command.type == OperationType::Get) {
                auto delivery = delivery_future.get();
                if (!delivery) {
                    return;
                }

                ++unsettled_;
                if (!IsCurrent(command)) {
                    Release(delivery->delivery_tag, OperationType::Requeue);
                    return;
                }

                router_.RegisterDelivery(command.session_id, command.client, delivery->delivery_tag);
                waiting_.emplace(delivery->delivery_tag,
                    WaitingDelivery{.session_id = command.session_id, .receiver = command.client, .deadline = now + std::chrono::seconds(30)});
                Send(command.client, network::MessageType::DeliverChunk,
                    network::EncodeChunkDelivery({.session_id = command.session_id, .delivery_id = delivery->delivery_tag, .chunk = std::move(delivery->chunk)}));
                return;
            }

            result.get();
            if (command.type == OperationType::Ack || command.type == OperationType::Requeue) {
                --unsettled_;
            } else if (command.type == OperationType::Declare) {
                if (IsCurrent(command)) {
                    ++sessions_.at(command.session_id).declared;
                }
            } else if (command.type == OperationType::Publish) {
                --publishing_;
                if (IsCurrent(command)) {
                    Send(command.client, network::MessageType::ChunkPublished, network::EncodeChunkPublished(command.receipt));
                }
            }
        }

        void Start(Command command) {
            Operation operation;
            switch (command.type) {
                case OperationType::Declare:
                    operation.result = broker_.DeclareQueue(command.queue);
                    break;
                case OperationType::Delete:
                    operation.result = broker_.DeleteQueue(command.queue);
                    break;
                case OperationType::Publish:
                    operation.result = broker_.Publish(command.queue, std::move(command.chunk));
                    break;
                case OperationType::Get:
                    operation.delivery = broker_.Get(command.queue);
                    break;
                case OperationType::Ack:
                    operation.result = broker_.Ack(command.delivery_id);
                    break;
                case OperationType::Requeue:
                    operation.result = broker_.Requeue(command.delivery_id);
                    break;
            }

            operation.command = std::move(command);
            operation_ = std::move(operation);
        }

        void Poll() {
            if (unsettled_ >= 64) {
                return;
            }

            std::vector<Command> queues;
            for (const auto& [id, session] : sessions_) {
                if (session.declared != 2) {
                    continue;
                }

                for (std::size_t i = 0; i < session.clients.size(); ++i) {
                    bool waiting = false;
                    for (const auto &delivery: waiting_ | std::views::values) {
                        if (delivery.session_id == id && delivery.receiver == session.clients[i]) {
                            waiting = true;
                            break;
                        }
                    }
                    if (waiting) {
                        continue;
                    }

                    Command command;
                    command.type = OperationType::Get;
                    command.session_id = id;
                    command.generation = session.generation;
                    command.client = session.clients[i];
                    command.queue = session.queues[i];
                    queues.push_back(std::move(command));
                }
            }

            if (!queues.empty()) {
                poll_cursor_ %= queues.size();
                Start(std::move(queues[poll_cursor_++]));
            }
        }

        void Tick(std::chrono::steady_clock::time_point now) {
            RequireActive();
            try {
                Complete(now);
                std::vector<ClientID> expired;
                for (const auto &delivery: waiting_ | std::views::values) {
                    if (delivery.deadline <= now) {
                        expired.push_back(delivery.receiver);
                    }
                }

                for (const auto client : expired) {
                    if (clients_.contains(client)) {
                        RemoveClient(client);
                        events_.push_back({.client = client, .message = {}, .disconnect = true});
                    }
                }

                if (operation_) {
                    return;
                }

                if (!commands_.empty()) {
                    auto command = std::move(commands_.front());
                    commands_.pop_front();
                    Start(std::move(command));
                } else {
                    Poll();
                }
            } catch (...) {
                failed_ = true;
                events_.clear();
                throw;
            }
        }

public:
        FragmentBroker& broker_;
        SessionRouter router_;
        std::map<ClientID, bool> clients_;
        std::map<protocol::SessionID, Session> sessions_;
        std::deque<std::pair<protocol::SessionID, std::array<ClientID, 2>>> closed_;
        std::map<std::uint64_t, WaitingDelivery> waiting_;
        std::deque<Command> commands_;
        std::optional<Operation> operation_;
        std::vector<ServerEvent> events_;
        ClientID next_client_ = 1;
        std::uint64_t next_generation_ = 1;
        std::size_t publishing_{};
        std::size_t unsettled_{};
        std::size_t poll_cursor_{};
        bool failed_{};
    };

    SessionServer::SessionServer(FragmentBroker& broker) : impl_(std::make_unique<Impl>(broker)) {}
    SessionServer::~SessionServer() = default;

    ClientID SessionServer::AddClient() {
        return impl_->AddClient();
    }

    void SessionServer::RemoveClient(ClientID client) {
        impl_->RemoveClient(client);
    }

    void SessionServer::OpenSession(const protocol::SessionID& id, ClientID initiator, ClientID responder) {
        impl_->OpenSession(id, initiator, responder);
    }

    void SessionServer::CloseSession(const protocol::SessionID& id) {
        impl_->CloseSession(id);
    }

    bool SessionServer::IsReady(const protocol::SessionID& id) const {
        return impl_->IsReady(id);
    }

    void SessionServer::Handle(ClientID client, const network::Message& message) {
        impl_->Handle(client, message);
    }

    void SessionServer::Tick(std::chrono::steady_clock::time_point now) {
        impl_->Tick(now);
    }

    std::vector<ServerEvent> SessionServer::TakeEvents() {
        return std::exchange(impl_->events_, {});
    }
}
