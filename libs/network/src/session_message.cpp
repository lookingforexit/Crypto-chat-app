#include <QtEndian>
#include <algorithm>
#include <span>
#include <stdexcept>
#include "network/session_message.hpp"
#include "protocol/secure_message.hpp"

namespace network {
    namespace {
        constexpr qsizetype kSessionSize = protocol::SessionID{}.size();
        constexpr qsizetype kChunkHeaderSize = protocol::TransferID{}.size() + 2 * sizeof(std::uint64_t);

        std::span<const std::byte> Bytes(QByteArrayView data) {
            return std::as_bytes(std::span(data.data(), data.size()));
        }

        void Append(QByteArray& output, std::span<const std::byte> data) {
            if (!data.empty()) {
                output.append(reinterpret_cast<const char*>(data.data()), static_cast<qsizetype>(data.size()));
            }
        }

        void AppendUint64(QByteArray& output, std::uint64_t value) {
            char bytes[sizeof(value)];
            qToBigEndian<quint64>(value, bytes);
            output.append(bytes, sizeof(bytes));
        }

        void ValidateSize(QByteArrayView data, qsizetype minimum, qsizetype maximum) {
            if (data.size() < minimum || data.size() > maximum) {
                throw std::invalid_argument("invalid session msg size");
            }
        }

        protocol::SessionID ReadSession(QByteArrayView data) {
            protocol::SessionID id{};
            std::copy_n(Bytes(data).begin(), id.size(), id.begin());
            return id;
        }

        void ValidateDelivery(std::uint64_t id) {
            if (id == 0) {
                throw std::invalid_argument("invalid delivery id");
            }
        }

        void ValidateSessionMessage(MessageType type, const SessionMessage& message) {
            const auto data = QByteArrayView(message.data);

            switch (type) {
                case MessageType::KeyExchange:
                    ValidateSize(data, 5 + 256 + 32, 5 + 256 + 32);
                    if (static_cast<quint8>(data[0]) > 1) {
                        throw std::invalid_argument("invalid key exchange type");
                    }
                    return;
                case MessageType::KeyConfirmation:
                    ValidateSize(data, 1 + kSessionSize + 32, 1 + kSessionSize + 32);
                    if (static_cast<quint8>(data[0]) > 1) {
                        throw std::invalid_argument("invalid confirmation role");
                    }
                    break;
                case MessageType::Control: {
                    constexpr auto header = 1 + kSessionSize + static_cast<qsizetype>(sizeof(std::uint64_t));
                    constexpr auto offer_size = kSessionSize + static_cast<qsizetype>(protocol::TransferID{}.size()) +
                        2 * static_cast<qsizetype>(sizeof(std::uint64_t)) + 1 + 32;
                    ValidateSize(data, header + 16 + 32, header + offer_size + 16 + 32);
                    const auto control = static_cast<quint8>(data[0]);
                    if ((control == 0 && data.size() != header + offer_size + 32 && data.size() != header + offer_size + 16 + 32) ||
                        ((control == 1 || control == 2) && data.size() != header + 16 + 32) || control > 2) {
                        throw std::invalid_argument("invalid control msg size or type");
                    }
                    if (control == 0) {
                        if (const auto [msg_header, tag] = protocol::DecodeSecureMessage(Bytes(data.sliced(header, data.size() - header - 32))); msg_header.session_id != message.session_id) {
                            throw std::invalid_argument("session id mismatch");
                        }
                    }
                    break;
                }
                default:
                    throw std::invalid_argument("invalid session msg type");
            }

            if (ReadSession(data.sliced(1)) != message.session_id) {
                throw std::invalid_argument("session id mismatch");
            }
        }
    }

    QByteArray EncodeSessionMessage(MessageType type, const SessionMessage& message) {
        ValidateSessionMessage(type, message);
        QByteArray output;
        Append(output, message.session_id);
        output.append(message.data);
        return output;
    }

    SessionMessage DecodeSessionMessage(MessageType type, QByteArrayView data) {
        ValidateSize(data, kSessionSize, kSessionSize + 5 + 256 + 32);
        SessionMessage message{.session_id = ReadSession(data), .data = data.sliced(kSessionSize).toByteArray()};
        ValidateSessionMessage(type, message);
        return message;
    }

    QByteArray EncodeChunkMessage(const ChunkMessage& message) {
        const auto chunk = protocol::EncodeTransferChunk(message.chunk);
        QByteArray output;
        Append(output, message.session_id);
        Append(output, chunk);
        return output;
    }

    ChunkMessage DecodeChunkMessage(QByteArrayView data) {
        ValidateSize(data, kSessionSize + kChunkHeaderSize,
                     kSessionSize + kChunkHeaderSize + protocol::kMaxChunkDataSize);
        return {.session_id = ReadSession(data), .chunk = protocol::DecodeTransferChunk(Bytes(data.sliced(kSessionSize)))};
    }

    QByteArray EncodeChunkPublished(const ChunkPublished& message) {
        QByteArray output;
        Append(output, message.session_id);
        Append(output, message.transfer_id);
        AppendUint64(output, message.offset);
        return output;
    }

    ChunkPublished DecodeChunkPublished(QByteArrayView data) {
        constexpr qsizetype size = kSessionSize + protocol::TransferID{}.size() + sizeof(std::uint64_t);
        ValidateSize(data, size, size);
        ChunkPublished message{.session_id = ReadSession(data)};
        std::copy_n(Bytes(data.sliced(kSessionSize)).begin(), message.transfer_id.size(), message.transfer_id.begin());
        message.offset = qFromBigEndian<quint64>(data.data() + size - sizeof(std::uint64_t));
        return message;
    }

    QByteArray EncodeChunkDelivery(const ChunkDelivery& message) {
        ValidateDelivery(message.delivery_id);
        const auto chunk = protocol::EncodeTransferChunk(message.chunk);
        QByteArray output;
        Append(output, message.session_id);
        AppendUint64(output, message.delivery_id);
        Append(output, chunk);
        return output;
    }

    ChunkDelivery DecodeChunkDelivery(QByteArrayView data) {
        constexpr qsizetype header = kSessionSize + sizeof(std::uint64_t);
        ValidateSize(data, header + kChunkHeaderSize, header + kChunkHeaderSize + protocol::kMaxChunkDataSize);
        const auto id = qFromBigEndian<quint64>(data.data() + kSessionSize);
        ValidateDelivery(id);
        return {.session_id = ReadSession(data), .delivery_id = id, .chunk = protocol::DecodeTransferChunk(Bytes(data.sliced(header)))};
    }

    QByteArray EncodeChunkAck(const ChunkAck& message) {
        ValidateDelivery(message.delivery_id);
        QByteArray output;
        Append(output, message.session_id);
        AppendUint64(output, message.delivery_id);
        return output;
    }

    ChunkAck DecodeChunkAck(QByteArrayView data) {
        constexpr qsizetype size = kSessionSize + sizeof(std::uint64_t);
        ValidateSize(data, size, size);
        const auto id = qFromBigEndian<quint64>(data.data() + kSessionSize);
        ValidateDelivery(id);
        return {.session_id = ReadSession(data), .delivery_id = id};
    }

    QByteArray EncodeSessionClosed(const protocol::SessionID& id) {
        QByteArray output;
        Append(output, id);
        return output;
    }

    protocol::SessionID DecodeSessionClosed(QByteArrayView data) {
        ValidateSize(data, kSessionSize, kSessionSize);
        return ReadSession(data);
    }
}
