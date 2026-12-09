#include <QCommandLineParser>
#include <QCoreApplication>
#include <QTcpServer>
#include <QTextStream>
#include <QTimer>
#include <chrono>
#include "network/framed_socket.hpp"
#include "server/rabbitmq_broker.hpp"

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("CryptoChat Server"));
    QCommandLineParser parser;
    parser.addHelpOption();
    parser.addOption({QStringLiteral("port"), QStringLiteral("TCP port"), QStringLiteral("port"), QStringLiteral("45454")});
    parser.process(app);
    bool valid = false;
    const auto port = parser.value(QStringLiteral("port")).toUShort(&valid);

    if (!valid || port == 0) {
        QTextStream(stderr) << "invalid server port\n";
        return 1;
    }

    server::RabbitMqSettings settings;
    settings.host = qEnvironmentVariable("RABBITMQ_HOST", QStringLiteral("127.0.0.1")).toUtf8().constData();
    settings.user = qEnvironmentVariable("RABBITMQ_USER", QStringLiteral("cryptochat")).toUtf8().constData();
    settings.password = qEnvironmentVariable("RABBITMQ_PASSWORD", QStringLiteral("local-development-only")).toUtf8().constData();
    std::unique_ptr<server::RabbitMqBroker> broker;

    try {
        broker = std::make_unique<server::RabbitMqBroker>(std::move(settings));
    } catch (const std::exception& error) {
        QTextStream(stderr) << error.what() << '\n';
        return 1;
    }

    QTcpServer server;
    auto connecting = broker->Connect();
    QTimer broker_timer;
    broker_timer.setInterval(50);
    QObject::connect(&broker_timer, &QTimer::timeout, &app, [&] {
        if (connecting.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
            return;
        }

        broker_timer.stop();

        try {
            connecting.get();
            if (!server.listen(QHostAddress::LocalHost, port)) {
                QTextStream(stderr) << server.errorString() << '\n';
                QCoreApplication::exit(1);
                return;
            }

            QTextStream(stdout) << "RabbitMQ connected\n";
            QTextStream(stdout) << "CryptoChat server: 127.0.0.1:" << port << '\n';
        } catch (const std::exception& error) {
            QTextStream(stderr) << error.what() << '\n';
            QCoreApplication::exit(1);
        }
    });
    broker_timer.start();
    QObject::connect(&server, &QTcpServer::newConnection, &app, [&server] {
        while (server.hasPendingConnections()) {
            auto* connection = new network::FramedSocket(server.nextPendingConnection(), &server);
            auto* timer = new QTimer(connection);
            timer->setSingleShot(true);
            timer->start(5000);
            QObject::connect(timer, &QTimer::timeout, connection, &network::FramedSocket::Disconnect);
            QObject::connect(connection, &network::FramedSocket::Disconnected, connection, &QObject::deleteLater);
            QObject::connect(connection, &network::FramedSocket::MessageReceived, connection,
                [connection, timer, ready = false](network::MessageType type, const QByteArray& payload) mutable {
                    if (ready || type != network::MessageType::Hello ||
                        !payload.isEmpty()) {
                        connection->Disconnect();
                        return;
                    }

                    ready = true;
                    timer->stop();

                    if (!connection->Send(network::MessageType::HelloReply, payload)) {
                        connection->Disconnect();
                    }
                });
        }
    });

    return QCoreApplication::exec();
}
