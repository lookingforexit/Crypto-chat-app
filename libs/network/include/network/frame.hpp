#ifndef CRYPTOCHAT_NETWORK_FRAME_HPP
#define CRYPTOCHAT_NETWORK_FRAME_HPP

#include <QByteArray>
#include <QList>

namespace network {
    enum class MessageType : quint8 {
        Hello = 0,
        HelloReply = 1,
        KeyExchange = 2,
        Control = 4,
        PublishChunk = 5,
        ChunkPublished = 6,
        DeliverChunk = 7,
        AckChunk = 8,
        SessionClosed = 9,
        RegisterRequest = 10,
        RegisterReply = 11,
        LoginRequest = 12,
        LoginReply = 13,
        ContactRequest = 14,
        ContactReply = 15,
        RoomRequest = 16,
        RoomEvent = 17,
        TransferReceived = 18,
    };

    inline constexpr qsizetype kMaxPayloadSize = 64 << 10;

    struct Message {
        MessageType type{};
        QByteArray payload;
    };

    [[nodiscard]]
    QByteArray EncodeFrame(MessageType type, const QByteArray& payload);

    class FrameDecoder final {
    public:
        [[nodiscard]]
        QList<Message> Feed(QByteArrayView data);
        void Reset();

    private:
        QByteArray input_;
        qsizetype expected_size_{};
    };
}

#endif
