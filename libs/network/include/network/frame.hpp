#ifndef CRYPTOCHAT_NETWORK_FRAME_HPP
#define CRYPTOCHAT_NETWORK_FRAME_HPP

#include <QByteArray>
#include <QList>

namespace network {
    enum class MessageType : quint8 {
        Hello = 0,
        HelloReply = 1,
        KeyExchange = 2,
        KeyConfirmation = 3,
        Control = 4,
        PublishChunk = 5,
        ChunkPublished = 6,
        DeliverChunk = 7,
        AckChunk = 8,
        SessionClosed = 9,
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
