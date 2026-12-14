#include <QCoreApplication>
#include <QElapsedTimer>
#include <QHostAddress>
#include <QSslServer>
#include <QThread>
#include <QtEndian>
#include <gtest/gtest.h>
#include "network/framed_socket.hpp"
#include "network/tls.hpp"

namespace {
    template<class Predicate>
    bool Wait(Predicate predicate) {
        QElapsedTimer timer;
        timer.start();

        while (!predicate() && timer.elapsed() < 2000) {
            QCoreApplication::processEvents();
            QThread::msleep(1);
        }

        return predicate();
    }

    QByteArray Frame(network::MessageType type, const QByteArray& data) {
        QByteArray frame(5, '\0');
        qToBigEndian<quint32>(static_cast<quint32>(data.size() + 1), frame.data());
        frame[4] = static_cast<char>(type);
        frame.append(data);

        return frame;
    }

    class NetworkTest : public testing::Test {
    protected:
        QSslServer server;
        QSslSocket sender;
        std::unique_ptr<network::FramedSocket> receiver;
        QList<QByteArray> messages;
        QString error;

        void SetUp() override {
            server.setSslConfiguration(network::ServerTls(QStringLiteral(TLS_TEST_DIR "/server.crt"), QStringLiteral(TLS_TEST_DIR "/server.key")));
            sender.setSslConfiguration(network::ClientTls(QStringLiteral(TLS_TEST_DIR "/server.crt")));
            ASSERT_TRUE(server.listen(QHostAddress::LocalHost, 0)) << server.errorString().toUtf8().constData();
            sender.connectToHostEncrypted(QStringLiteral("127.0.0.1"), server.serverPort());
            ASSERT_TRUE(Wait([this] { return server.hasPendingConnections(); }));
            receiver = std::make_unique<network::FramedSocket>(qobject_cast<QSslSocket*>(server.nextPendingConnection()));
            QObject::connect(receiver.get(), &network::FramedSocket::MessageReceived,
                receiver.get(), [this](network::MessageType, const QByteArray& payload) {
                    messages.push_back(payload);
                });
            QObject::connect(receiver.get(), &network::FramedSocket::Failed,
                receiver.get(), [this](const QString& message) { error = message; });
            ASSERT_TRUE(Wait([this] { return sender.isEncrypted(); }));
        }
    };
}

TEST_F(NetworkTest, ReadsSplitHeaderAndPayload) {
    const auto frame = Frame(network::MessageType::Hello, QByteArray("abc\0def", 7));

    for (qsizetype i = 0; i < frame.size(); ++i) {
        ASSERT_EQ(sender.write(frame.mid(i, 1)), 1);
        ASSERT_TRUE(Wait([this] { return sender.bytesToWrite() == 0; }));

        if (i + 1 != frame.size()) {
            EXPECT_TRUE(messages.empty());
        }
    }

    ASSERT_TRUE(Wait([this] { return messages.size() == 1; }));
    EXPECT_TRUE(messages[0] == QByteArray("abc\0def", 7));
}

TEST_F(NetworkTest, ReadsSeveralFramesInOneWrite) {
    QByteArray data;
    data += Frame(network::MessageType::Hello, {});
    data += Frame(network::MessageType::Hello, QByteArray("second"));
    data += Frame(network::MessageType::Hello, QByteArray(network::kMaxPayloadSize, 'x'));
    ASSERT_EQ(sender.write(data), data.size());
    ASSERT_TRUE(Wait([this] { return messages.size() == 3; }));
    EXPECT_TRUE(messages[0].isEmpty());
    EXPECT_TRUE(messages[1] == "second");
    EXPECT_EQ(messages[2].size(), network::kMaxPayloadSize);
}

TEST_F(NetworkTest, SendsExactBinaryFrame) {
    ASSERT_TRUE(receiver->Send(network::MessageType::HelloReply, {}));
    ASSERT_TRUE(Wait([this] { return sender.bytesAvailable() == 5; }));
    EXPECT_TRUE(sender.readAll() == QByteArray::fromHex("0000000101"));
    EXPECT_FALSE(receiver->Send(network::MessageType::Hello, QByteArray(network::kMaxPayloadSize + 1, 'x')));
}

TEST_F(NetworkTest, RejectsOversizedHeaderWithoutReadingBody) {
    QByteArray data(4, '\0');
    qToBigEndian<quint32>(static_cast<quint32>(network::kMaxPayloadSize + 2), data.data());
    sender.write(data);
    ASSERT_TRUE(Wait([this] { return !error.isEmpty(); }));
    EXPECT_TRUE(messages.empty());
    EXPECT_EQ(receiver->State(), QAbstractSocket::UnconnectedState);
}

TEST_F(NetworkTest, RejectsEmptyFrame) {
    sender.write(QByteArray(4, '\0'));
    ASSERT_TRUE(Wait([this] { return !error.isEmpty(); }));
    EXPECT_TRUE(messages.empty());
}

TEST_F(NetworkTest, RejectsUnknownType) {
    sender.write(Frame(static_cast<network::MessageType>(255), {}));
    ASSERT_TRUE(Wait([this] { return !error.isEmpty(); }));
    EXPECT_TRUE(messages.empty());
}

TEST_F(NetworkTest, SendQueueIsBounded) {
    const QByteArray data(network::kMaxPayloadSize, 'x');
    ASSERT_TRUE(receiver->Send(network::MessageType::Hello, data));
    ASSERT_TRUE(receiver->Send(network::MessageType::Hello, data));
    EXPECT_FALSE(receiver->Send(network::MessageType::Hello, data));
}

TEST_F(NetworkTest, DisconnectRejectsFurtherWrites) {
    receiver->Disconnect();
    EXPECT_FALSE(receiver->Send(network::MessageType::Hello, {}));
}

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}

TEST(NetworkFrame, ExactWireFormat) {
    EXPECT_TRUE(network::EncodeFrame(network::MessageType::Hello, {}) ==
                QByteArray::fromHex("0000000100"));
    EXPECT_TRUE(network::EncodeFrame(network::MessageType::HelloReply, {}) ==
                QByteArray::fromHex("0000000101"));
}

TEST(NetworkFrame, EverySplitPointAndBinaryPayload) {
    const QByteArray payload("abc\0def", 7);
    const auto frame = network::EncodeFrame(network::MessageType::Hello, payload);

    for (qsizetype split = 0; split <= frame.size(); ++split) {
        network::FrameDecoder decoder;
        auto messages = decoder.Feed(QByteArrayView(frame).first(split));
        messages.append(decoder.Feed(QByteArrayView(frame).sliced(split)));
        ASSERT_EQ(messages.size(), 1);
        EXPECT_EQ(messages[0].type, network::MessageType::Hello);
        EXPECT_TRUE(messages[0].payload == payload);
    }
}

TEST(NetworkFrame, MultipleFramesAndMaximumPayload) {
    const QByteArray payload(network::kMaxPayloadSize, 'x');
    const auto frame = network::EncodeFrame(network::MessageType::Hello, payload);
    network::FrameDecoder decoder;
    const auto messages = decoder.Feed(frame + network::EncodeFrame(network::MessageType::HelloReply, {}));
    ASSERT_EQ(messages.size(), 2);
    EXPECT_TRUE(messages[0].payload == payload);
    EXPECT_TRUE(messages[1].payload.isEmpty());
    EXPECT_THROW((void)network::EncodeFrame(network::MessageType::Hello, QByteArray(network::kMaxPayloadSize + 1, 'x')),
                 std::invalid_argument);
}

TEST(NetworkFrame, InvalidLengthAndType) {
    for (const auto bytes : {QByteArray::fromHex("00000000"), QByteArray::fromHex("ffffffff"),
                            QByteArray::fromHex("00010002"), QByteArray::fromHex("00000001ff")}) {
        network::FrameDecoder decoder;
        EXPECT_THROW((void)decoder.Feed(bytes), std::invalid_argument);
        EXPECT_EQ(decoder.Feed(network::EncodeFrame(network::MessageType::Hello, {})).size(), 1);
    }

    EXPECT_THROW((void)network::EncodeFrame(static_cast<network::MessageType>(255), {}), std::invalid_argument);
}

TEST(NetworkFrame, PartialRecordIsNotDeliveredAndResetDropsIt) {
    network::FrameDecoder decoder;
    const auto frame = network::EncodeFrame(network::MessageType::Hello, QByteArray("test"));
    EXPECT_TRUE(decoder.Feed(QByteArrayView(frame).first(frame.size() - 1)).empty());
    decoder.Reset();
    EXPECT_EQ(decoder.Feed(frame).size(), 1);
    EXPECT_TRUE(decoder.Feed({}).empty());
}
