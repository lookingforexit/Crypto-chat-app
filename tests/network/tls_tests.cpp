#include <QCoreApplication>
#include <QElapsedTimer>
#include <QSslServer>
#include <QSslKey>
#include <QTemporaryFile>
#include <QThread>
#include <gtest/gtest.h>
#include "network/framed_socket.hpp"
#include "network/tls.hpp"

namespace {
    const auto certificate = QStringLiteral(TLS_TEST_DIR "/server.crt");
    const auto key = QStringLiteral(TLS_TEST_DIR "/server.key");

    template<class Predicate>
    bool Wait(Predicate predicate) {
        QElapsedTimer timer;
        timer.start();
        while (!predicate() && timer.elapsed() < 3000) {
            QCoreApplication::processEvents();
            QThread::msleep(1);
        }

        return predicate();
    }
}

TEST(TlsConfiguration, LoadsCertificateAndRequiresPeerVerificationOnClient) {
    const auto server = network::ServerTls(certificate, key);
    EXPECT_FALSE(server.localCertificate().isNull());
    EXPECT_FALSE(server.privateKey().isNull());
    EXPECT_EQ(server.protocol(), QSsl::TlsV1_2OrLater);
    const auto client = network::ClientTls(certificate);
    EXPECT_EQ(client.peerVerifyMode(), QSslSocket::VerifyPeer);
    EXPECT_EQ(client.protocol(), QSsl::TlsV1_2OrLater);
    ASSERT_EQ(client.caCertificates().size(), 1);
    EXPECT_EQ(client.caCertificates().first(), server.localCertificate());
    EXPECT_EQ(network::ClientTls().peerVerifyMode(), QSslSocket::VerifyPeer);
}

TEST(TlsConfiguration, RejectsMissingAndInvalidFiles) {
    EXPECT_THROW((void)network::ClientTls(QStringLiteral("/missing/cert.pem")), std::runtime_error);
    EXPECT_THROW((void)network::ServerTls(certificate, QStringLiteral("/missing/key.pem")), std::runtime_error);
    QTemporaryFile file;
    ASSERT_TRUE(file.open());
    file.write("invalid PEM");
    file.flush();
    EXPECT_THROW((void)network::ClientTls(file.fileName()), std::invalid_argument);
    EXPECT_THROW((void)network::ServerTls(certificate, file.fileName()), std::invalid_argument);
}

TEST(TlsConfiguration, RejectsSendsBeforeHandshake) {
    network::FramedSocket socket(new QSslSocket);
    EXPECT_FALSE(socket.Send(network::MessageType::Hello, {}));
    EXPECT_THROW(network::FramedSocket(nullptr), std::invalid_argument);
}

TEST(TlsConnection, DeliversHelloOnlyAfterVerifiedHandshakeAndReconnects) {
    QSslServer server;
    server.setSslConfiguration(network::ServerTls(certificate, key));
    ASSERT_TRUE(server.listen(QHostAddress::LocalHost));
    auto* socket = new QSslSocket;
    socket->setSslConfiguration(network::ClientTls(certificate));
    network::FramedSocket client(socket);
    int connected = 0;
    int replies = 0;
    QObject::connect(&client, &network::FramedSocket::Connected, &client, [&] {
        EXPECT_TRUE(socket->isEncrypted());
        ++connected;
        EXPECT_TRUE(client.Send(network::MessageType::Hello, {}));
    });
    QObject::connect(&client, &network::FramedSocket::MessageReceived, &client,
        [&](network::MessageType type, const QByteArray& payload) {
            EXPECT_EQ(type, network::MessageType::HelloReply);
            EXPECT_TRUE(payload.isEmpty());
            ++replies;
        });
    for (int attempt = 1; attempt <= 2; ++attempt) {
        client.Connect(QStringLiteral("127.0.0.1"), server.serverPort());
        EXPECT_FALSE(client.Send(network::MessageType::Hello, {}));
        ASSERT_TRUE(Wait([&] { return server.hasPendingConnections(); }));
        network::FramedSocket peer(qobject_cast<QSslSocket*>(server.nextPendingConnection()));
        QObject::connect(&peer, &network::FramedSocket::MessageReceived, &peer,
            [&](network::MessageType type, const QByteArray&) {
                EXPECT_EQ(type, network::MessageType::Hello);
                EXPECT_TRUE(peer.Send(network::MessageType::HelloReply, {}));
            });
        ASSERT_TRUE(Wait([&] { return replies == attempt; }));
        EXPECT_EQ(connected, attempt);
        client.Disconnect();
        EXPECT_FALSE(client.Send(network::MessageType::Hello, {}));
    }
}

TEST(TlsConnection, RejectsUntrustedCertificateAndWrongHostname) {
    for (const bool trusted : {false, true}) {
        QSslServer server;
        server.setSslConfiguration(network::ServerTls(certificate, key));
        ASSERT_TRUE(server.listen(QHostAddress::LocalHost));
        auto* socket = new QSslSocket;
        socket->setSslConfiguration(network::ClientTls(trusted ? certificate : QString{}));
        if (trusted) {
            socket->setPeerVerifyName(QStringLiteral("wrong.example"));
        }
        network::FramedSocket client(socket);
        bool connected = false;
        bool failed = false;
        QObject::connect(&client, &network::FramedSocket::Connected, &client, [&] { connected = true; });
        QObject::connect(&client, &network::FramedSocket::Failed, &client, [&](const QString&) { failed = true; });
        client.Connect(QStringLiteral("127.0.0.1"), server.serverPort());
        ASSERT_TRUE(Wait([&] { return failed; }));
        EXPECT_FALSE(connected);
        EXPECT_FALSE(client.Send(network::MessageType::Hello, {}));
    }
}

TEST(TlsConnection, DoesNotAcceptPlaintextClient) {
    QSslServer server;
    server.setSslConfiguration(network::ServerTls(certificate, key));
    server.setHandshakeTimeout(100);
    ASSERT_TRUE(server.listen(QHostAddress::LocalHost));
    QTcpSocket client;
    client.connectToHost(QHostAddress::LocalHost, server.serverPort());
    ASSERT_TRUE(Wait([&] { return client.state() == QAbstractSocket::ConnectedState; }));
    client.write(network::EncodeFrame(network::MessageType::Hello, {}));
    EXPECT_TRUE(Wait([&] { return client.state() == QAbstractSocket::UnconnectedState; }));
    EXPECT_FALSE(server.hasPendingConnections());
}
