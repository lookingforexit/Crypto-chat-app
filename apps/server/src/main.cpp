#include <QCommandLineParser>
#include <QCoreApplication>
#include <QPointer>
#include <QSslServer>
#include <QTextStream>
#include <QTimer>
#include <chrono>
#include <map>
#include "network/framed_socket.hpp"
#include "network/tls.hpp"
#include "server/client_session.hpp"
#include "server/room_server.hpp"
#include "server/postgres_users.hpp"
#include "server/rabbitmq_broker.hpp"
#include "server/session_server.hpp"

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("CryptoChat Server"));
    QCommandLineParser parser;
    parser.addHelpOption();
    parser.addOption({QStringLiteral("port"), QStringLiteral("TLS port"), QStringLiteral("port"), QStringLiteral("45454")});
    parser.addOption({QStringLiteral("cert"), QStringLiteral("Server PEM certificate"), QStringLiteral("path")});
    parser.addOption({QStringLiteral("key"), QStringLiteral("Server RSA PEM private key"), QStringLiteral("path")});
    parser.process(app);
    bool valid = false;
    const auto port = parser.value(QStringLiteral("port")).toUShort(&valid);

    if (!valid || port == 0) {
        QTextStream(stderr) << "invalid server port\n";
        return 1;
    }

    QSslServer server;
    try {
        server.setSslConfiguration(network::ServerTls(parser.value(QStringLiteral("cert")), parser.value(QStringLiteral("key"))));
        server.setHandshakeTimeout(5000);
    } catch (const std::exception& error) {
        QTextStream(stderr) << error.what() << '\n';

        return 1;
    }

    server::RabbitMqSettings settings;
    settings.host = qEnvironmentVariable("RABBITMQ_HOST", QStringLiteral("127.0.0.1")).toUtf8().constData();
    settings.user = qEnvironmentVariable("RABBITMQ_USER", QStringLiteral("cryptochat")).toUtf8().constData();
    settings.password = qEnvironmentVariable("RABBITMQ_PASSWORD", QStringLiteral("local-development-only")).toUtf8().constData();
    std::unique_ptr<server::RabbitMqBroker> broker;
    server::PostgresSettings database_settings;
    database_settings.host = qEnvironmentVariable("PGHOST", QStringLiteral("127.0.0.1")).toUtf8().constData();
    database_settings.database = qEnvironmentVariable("PGDATABASE", QStringLiteral("cryptochat")).toUtf8().constData();
    database_settings.user = qEnvironmentVariable("PGUSER", QStringLiteral("cryptochat")).toUtf8().constData();
    database_settings.password = qEnvironmentVariable("PGPASSWORD", QStringLiteral("local-development-only")).toUtf8().constData();
    database_settings.port = qEnvironmentVariable("PGPORT", QStringLiteral("5252")).toUShort(&valid);
    if (!valid || database_settings.port == 0) {
        QTextStream(stderr) << "invalid database port\n";
        return 1;
    }
    std::unique_ptr<server::PostgresUsers> users;

    try {
        broker = std::make_unique<server::RabbitMqBroker>(std::move(settings));
        users = std::make_unique<server::PostgresUsers>(std::move(database_settings));
    } catch (const std::exception& error) {
        QTextStream(stderr) << error.what() << '\n';
        return 1;
    }

    server::SessionServer sessions(*broker);
    server::RoomServer rooms(sessions, *users);
    struct Connection {
        QPointer<network::FramedSocket> socket;
        std::unique_ptr<server::ClientSession> session;
    };
    std::map<server::ClientID, Connection> connections;
    const auto flush = [&] {
        auto events = sessions.TakeEvents();
        for (const auto& [client, connection] : connections) {
            if (auto reply = connection.session->Poll()) {
                events.push_back({client, std::move(*reply), false});
            }
        }
        for (const auto& [client, connection] : connections) {
            if (const auto& user = connection.session->CurrentUser()) {
                rooms.Bind(client, *user);
            }
        }
        rooms.Tick();
        auto room_events = rooms.TakeEvents();
        events.insert(events.end(), std::make_move_iterator(room_events.begin()), std::make_move_iterator(room_events.end()));
        for (const auto& event : events) {
            const auto found = connections.find(event.client);
            if (found == connections.end() || !found->second.socket) {
                continue;
            }

            const auto connection = found->second.socket;
            if (event.disconnect || !connection->Send(event.message.type, event.message.payload)) {
                if (connection) {
                    connection->Disconnect();
                }
            }
        }
    };
    QTimer delivery_timer;
    delivery_timer.setInterval(10);
    QObject::connect(&delivery_timer, &QTimer::timeout, &app, [&] {
        try {
            sessions.Tick();
            flush();
        } catch (const std::exception& error) {
            delivery_timer.stop();
            server.close();
            QTextStream(stderr) << error.what() << '\n';
            QCoreApplication::exit(1);
        }
    });
    auto connecting = broker->Connect();
    auto database_connecting = users->Connect();
    QTimer startup_timer;
    startup_timer.setInterval(50);
    QObject::connect(&startup_timer, &QTimer::timeout, &app, [&] {
        if (connecting.wait_for(std::chrono::seconds(0)) != std::future_status::ready ||
            database_connecting.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
            return;
        }

        startup_timer.stop();

        try {
            database_connecting.get();
            connecting.get();
            if (!server.listen(QHostAddress::LocalHost, port)) {
                QTextStream(stderr) << server.errorString() << '\n';
                QCoreApplication::exit(1);
                return;
            }

            QTextStream(stdout) << "RabbitMQ connected\n";
            QTextStream(stdout) << "PostgreSQL connected\n";
            QTextStream(stdout) << "CryptoChat server: 127.0.0.1:" << port << '\n';
            delivery_timer.start();
        } catch (const std::exception& error) {
            QTextStream(stderr) << error.what() << '\n';
            QCoreApplication::exit(1);
        }
    });
    startup_timer.start();
    QObject::connect(&server, &QTcpServer::pendingConnectionAvailable, &app, [&] {
        while (server.hasPendingConnections()) {
            auto* connection = new network::FramedSocket(qobject_cast<QSslSocket*>(server.nextPendingConnection()), &server);
            server::ClientID client;
            try {
                client = sessions.AddClient();
            } catch (const std::exception&) {
                connection->Disconnect();
                connection->deleteLater();
                continue;
            }
            connections.emplace(client, Connection{connection, std::make_unique<server::ClientSession>(sessions, *users, *users, client)});
            auto* timer = new QTimer(connection);
            timer->setSingleShot(true);
            timer->start(5000);
            QObject::connect(timer, &QTimer::timeout, connection, &network::FramedSocket::Disconnect);
            QObject::connect(connection, &network::FramedSocket::Disconnected, &app, [&, connection, client] {
                connections.erase(client);
                try {
                    rooms.RemoveClient(client);
                    sessions.RemoveClient(client);
                } catch (const std::exception& error) {
                    QTextStream(stderr) << error.what() << '\n';
                    QCoreApplication::exit(1);
                }
                connection->deleteLater();
            });
            QObject::connect(connection, &network::FramedSocket::MessageReceived, connection,
                [&, connection, timer, client](network::MessageType type, const QByteArray& payload) {
                    try {
                        if (type == network::MessageType::RoomRequest) {
                            const auto& user = connections.at(client).session->CurrentUser();
                            if (!user) {
                                throw std::logic_error("user isnt authenticated");
                            }
                            rooms.Bind(client, *user);
                            rooms.Handle(client, network::DecodeRoomRequest(payload));
                            flush();

                            return;
                        }
                        const auto reply = connections.at(client).session->Handle({type, payload});
                        if (reply && !connection->Send(reply->type, reply->payload)) {
                            connection->Disconnect();

                            return;
                        }
                        timer->stop();
                        flush();
                    } catch (const std::exception&) {
                        connection->Disconnect();
                    }
                });
        }
    });

    const auto result = QCoreApplication::exec();
    for (const auto& [client, connection] : connections) {
        if (connection.socket) {
            QObject::disconnect(connection.socket, nullptr, nullptr, nullptr);
            connection.socket->Disconnect();
        }
    }

    return result;
}
