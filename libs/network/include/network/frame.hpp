#ifndef CRYPTOCHAT_NETWORK_FRAME_HPP
#define CRYPTOCHAT_NETWORK_FRAME_HPP

#include <QByteArray>
#include <QList>

namespace network {
    enum class MessageType : quint8 {
        Hello = 0,
        HelloReply = 1,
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
