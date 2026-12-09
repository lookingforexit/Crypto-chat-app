#include <QApplication>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>
#include "network/framed_socket.hpp"

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    QWidget window;
    window.setWindowTitle(QStringLiteral("CryptoChat"));
    window.resize(440, 240);
    auto* layout = new QVBoxLayout(&window);
    auto* title = new QLabel(QStringLiteral("Connect to server"), &window);
    auto* form = new QFormLayout;
    auto* host = new QLineEdit(QStringLiteral("127.0.0.1"), &window);
    auto* port = new QSpinBox(&window);
    port->setRange(1, 65535);
    port->setValue(45454);
    form->addRow(QStringLiteral("Host"), host);
    form->addRow(QStringLiteral("Port"), port);
    auto* button = new QPushButton(QStringLiteral("Connect"), &window);
    auto* status = new QLabel(QStringLiteral("Disconnected"), &window);
    status->setWordWrap(true);
    layout->addWidget(title);
    layout->addLayout(form);
    layout->addWidget(button);
    layout->addWidget(status);
    layout->addStretch();
    auto* connection = new network::FramedSocket(new QTcpSocket, &window);
    auto* timer = new QTimer(&window);
    timer->setSingleShot(true);

    QObject::connect(button, &QPushButton::clicked, &window, [=] {
        if (connection->State() != QAbstractSocket::UnconnectedState) {
            connection->Disconnect();
            timer->stop();
            host->setEnabled(true);
            port->setEnabled(true);
            button->setText(QStringLiteral("Connect"));
            status->setText(QStringLiteral("Disconnected"));
            return;
        }

        host->setEnabled(false);
        port->setEnabled(false);
        button->setText(QStringLiteral("Cancel"));
        status->setText(QStringLiteral("Connecting..."));
        timer->start(5000);
        connection->Connect(host->text().trimmed(), static_cast<quint16>(port->value()));
    });
    QObject::connect(connection, &network::FramedSocket::Connected, &window, [=] {
        if (!connection->Send(network::MessageType::Hello, {})) {
            connection->Disconnect();
        }
    });
    QObject::connect(connection, &network::FramedSocket::MessageReceived, &window,
        [=](network::MessageType type, const QByteArray& payload) {
            if (type != network::MessageType::HelloReply ||
                !payload.isEmpty()) {
                connection->Disconnect();
                status->setText(QStringLiteral("Invalid server response"));
                return;
            }

            timer->stop();
            status->setText(QStringLiteral("Connected to server"));
            button->setText(QStringLiteral("Disconnect"));
        });
    QObject::connect(connection, &network::FramedSocket::Disconnected, &window, [=] {
        timer->stop();
        host->setEnabled(true);
        port->setEnabled(true);
        button->setText(QStringLiteral("Connect"));
        status->setText(QStringLiteral("Disconnected"));
    });
    QObject::connect(connection, &network::FramedSocket::Failed, &window, [=](const QString&) {
        connection->Disconnect();
        timer->stop();
        host->setEnabled(true);
        port->setEnabled(true);
        button->setText(QStringLiteral("Connect"));
        status->setText(QStringLiteral("Unable to connect to server"));
    });
    QObject::connect(timer, &QTimer::timeout, &window, [=] {
        connection->Disconnect();
        host->setEnabled(true);
        port->setEnabled(true);
        button->setText(QStringLiteral("Connect"));
        status->setText(QStringLiteral("Server response timed out"));
    });

    window.show();
    return QApplication::exec();
}
