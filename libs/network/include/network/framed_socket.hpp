#ifndef CRYPTOCHAT_FRAMED_SOCKET_HPP
#define CRYPTOCHAT_FRAMED_SOCKET_HPP

#include <QSslSocket>
#include "network/frame.hpp"

namespace network {
    class FramedSocket final : public QObject {
        Q_OBJECT

    public:
        explicit FramedSocket(QSslSocket* socket, QObject* parent = nullptr);

        bool Send(MessageType type, const QByteArray& payload);
        void Connect(const QString& host, quint16 port);
        void Disconnect();
        [[nodiscard]]
        QAbstractSocket::SocketState State() const;

    signals:
        void Connected();
        void Disconnected();
        void MessageReceived(MessageType type, const QByteArray& payload);
        void Failed(const QString& message);

    private:
        void Read();
        void Fail(const QString& message);

    private:
        QSslSocket* socket_;
        FrameDecoder decoder_;
    };
}

#endif
