#ifndef CRYPTOCHAT_SESSION_MESSAGE_HPP
#define CRYPTOCHAT_SESSION_MESSAGE_HPP

#include <QByteArray>
#include "network/frame.hpp"
#include "protocol/session_keys.hpp"
#include "protocol/transfer.hpp"

namespace network {
    struct SessionMessage {
        protocol::SessionID session_id{};
        QByteArray data;
    };

    struct ChunkMessage {
        protocol::SessionID session_id{};
        protocol::TransferChunk chunk;
    };

    struct ChunkPublished {
        protocol::SessionID session_id{};
        protocol::TransferID transfer_id{};
        std::uint64_t offset{};
    };

    struct ChunkDelivery {
        protocol::SessionID session_id{};
        std::uint64_t delivery_id{};
        protocol::TransferChunk chunk;
    };

    struct ChunkAck {
        protocol::SessionID session_id{};
        std::uint64_t delivery_id{};
    };

    [[nodiscard]]
    QByteArray EncodeSessionMessage(MessageType type, const SessionMessage& message);
    [[nodiscard]]
    SessionMessage DecodeSessionMessage(MessageType type, QByteArrayView data);
    [[nodiscard]]
    QByteArray EncodeChunkMessage(const ChunkMessage& message);
    [[nodiscard]]
    ChunkMessage DecodeChunkMessage(QByteArrayView data);
    [[nodiscard]]
    QByteArray EncodeChunkPublished(const ChunkPublished& message);
    [[nodiscard]]
    ChunkPublished DecodeChunkPublished(QByteArrayView data);
    [[nodiscard]]
    QByteArray EncodeChunkDelivery(const ChunkDelivery& message);
    [[nodiscard]]
    ChunkDelivery DecodeChunkDelivery(QByteArrayView data);
    [[nodiscard]]
    QByteArray EncodeChunkAck(const ChunkAck& message);
    [[nodiscard]]
    ChunkAck DecodeChunkAck(QByteArrayView data);
    [[nodiscard]]
    QByteArray EncodeSessionClosed(const protocol::SessionID& id);
    [[nodiscard]]
    protocol::SessionID DecodeSessionClosed(QByteArrayView data);
}

#endif
