#include <stdexcept>
#include "server/session_router.hpp"

namespace server {
    void SessionRouter::AddSession(const protocol::SessionID& id, ClientID initiator, ClientID responder) {
        if (initiator == 0 || responder == 0 || initiator == responder) {
            throw std::invalid_argument("invalid session participants");
        }

        if (sessions_.contains(id)) {
            throw std::logic_error("session already exists");
        }

        if (sessions_.size() >= 1024) {
            throw std::length_error("too many sessions");
        }

        sessions_.emplace(id, Participants{.initiator = initiator, .responder = responder});
    }

    const SessionRouter::Participants& SessionRouter::FindSession(const protocol::SessionID& id, ClientID client) const {
        const auto found = sessions_.find(id);

        if (found == sessions_.end()) {
            throw std::invalid_argument("session wasnt found");
        }

        if (client != found->second.initiator && client != found->second.responder) {
            throw std::invalid_argument("client isnt in session");
        }

        return found->second;
    }

    RoutedMessage SessionRouter::Route(ClientID sender, const network::Message& message) const {
        protocol::SessionID id{};
        const auto type = message.type;

        if (type == network::MessageType::PublishChunk) {
            id = network::DecodeChunkMessage(message.payload).session_id;
        } else if (type == network::MessageType::KeyExchange || type == network::MessageType::KeyConfirmation ||
                   type == network::MessageType::Control) {
            const auto [session_id, data] = network::DecodeSessionMessage(type, message.payload);
            id = session_id;
            const auto&[initiator, responder] = FindSession(id, sender);

            if (type == network::MessageType::KeyExchange || type == network::MessageType::KeyConfirmation) {
                const auto expected = sender == initiator ? 0 : 1;

                if (static_cast<quint8>(data[0]) != expected) {
                    throw std::invalid_argument("session role mismatch");
                }
            }
        } else {
            throw std::invalid_argument("invalid client msg type");
        }

        const auto& participants = FindSession(id, sender);
        return {.session_id = id, .receiver = sender == participants.initiator ? participants.responder : participants.initiator, .message = message};
    }

    void SessionRouter::RegisterDelivery(const protocol::SessionID& id, ClientID receiver, std::uint64_t delivery_id) {
        (void)FindSession(id, receiver);

        if (delivery_id == 0) {
            throw std::invalid_argument("invalid delivery id");
        }

        if (deliveries_.contains(delivery_id)) {
            throw std::logic_error("delivery already exists");
        }

        if (deliveries_.size() >= 64) {
            throw std::length_error("too many pending fragments");
        }

        deliveries_.emplace(delivery_id, PendingDelivery{id, receiver});
    }

    std::uint64_t SessionRouter::AcceptAck(ClientID receiver, QByteArrayView payload) {
        const auto [session_id, delivery_id] = network::DecodeChunkAck(payload);
        (void)FindSession(session_id, receiver);
        const auto found = deliveries_.find(delivery_id);

        if (found == deliveries_.end() || found->second.session_id != session_id || found->second.receiver != receiver) {
            throw std::invalid_argument("delivery ack mismatch");
        }

        deliveries_.erase(found);
        return delivery_id;
    }

    std::vector<std::uint64_t> SessionRouter::RemoveSession(const protocol::SessionID& id) {
        std::vector<std::uint64_t> pending;

        for (const auto& [delivery_id, delivery] : deliveries_) {
            if (delivery.session_id == id) {
                pending.push_back(delivery_id);
            }
        }

        for (const auto delivery_id : pending) {
            deliveries_.erase(delivery_id);
        }

        sessions_.erase(id);
        return pending;
    }

    std::vector<std::uint64_t> SessionRouter::RemoveClient(ClientID client) {
        std::vector<protocol::SessionID> removed;

        for (const auto& [id, participants] : sessions_) {
            if (participants.initiator == client || participants.responder == client) {
                removed.push_back(id);
            }
        }

        std::vector<std::uint64_t> pending;

        for (const auto& [delivery_id, delivery] : deliveries_) {
            if (const auto&[initiator, responder] = sessions_.at(delivery.session_id); initiator == client || responder == client) {
                pending.push_back(delivery_id);
            }
        }

        for (const auto delivery_id : pending) {
            deliveries_.erase(delivery_id);
        }

        for (const auto& id : removed) {
            sessions_.erase(id);
        }

        return pending;
    }
}
