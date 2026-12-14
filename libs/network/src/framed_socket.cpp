#include "network/framed_socket.hpp"

#include <QPointer>
#include <stdexcept>

namespace network {
    FramedSocket::FramedSocket(QSslSocket* socket, QObject* parent)
        : QObject(parent), socket_(socket) {
        if (socket_ == nullptr) {
            throw std::invalid_argument("invalid socket");
        }

        socket_->setParent(this);
        socket_->setReadBufferSize(kMaxPayloadSize + 5);
        connect(socket_, &QSslSocket::readyRead, this, &FramedSocket::Read);
        connect(socket_, &QSslSocket::encrypted, this, &FramedSocket::Connected);
        connect(socket_, &QSslSocket::disconnected, this, [this] {
            decoder_.Reset();
            emit Disconnected();
        });
        connect(socket_, &QSslSocket::errorOccurred, this, [this] {
            emit Failed(socket_->errorString());
        });
        QMetaObject::invokeMethod(this, &FramedSocket::Read, Qt::QueuedConnection);
    }

    void FramedSocket::Connect(const QString& host, quint16 port) {
        if (State() != QAbstractSocket::UnconnectedState) {
            return;
        }

        decoder_.Reset();
        socket_->connectToHostEncrypted(host, port);
    }

    void FramedSocket::Disconnect() {
        socket_->abort();
        decoder_.Reset();
    }

    QAbstractSocket::SocketState FramedSocket::State() const {
        return socket_->state();
    }

    bool FramedSocket::Send(MessageType type, const QByteArray& payload) {
        if (!socket_->isEncrypted() || State() != QAbstractSocket::ConnectedState || payload.size() > kMaxPayloadSize ||
            socket_->bytesToWrite() + socket_->encryptedBytesToWrite() + payload.size() + 5 > 2 * (kMaxPayloadSize + 5)) {
            return false;
        }

        const auto frame = EncodeFrame(type, payload);

        if (socket_->write(frame) != frame.size()) {
            Fail(QStringLiteral("unable to write network msg"));
            return false;
        }

        return true;
    }

    void FramedSocket::Fail(const QString& message) {
        Disconnect();
        emit Failed(message);
    }

    void FramedSocket::Read() {
        if (!socket_->isEncrypted()) {

            return;
        }

        while (socket_->bytesAvailable() != 0) {
            QList<Message> messages;

            try {
                messages = decoder_.Feed(socket_->read(kMaxPayloadSize + 5));
            } catch (const std::invalid_argument& error) {
                Fail(QString::fromUtf8(error.what()));
                return;
            }

            for (const auto&[type, payload] : messages) {
                const QPointer guard(this);
                emit MessageReceived(type, payload);

                if (!guard || State() != QAbstractSocket::ConnectedState) {
                    return;
                }
            }
        }
    }
}
