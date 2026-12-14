#include <QApplication>
#include <QCommandLineParser>
#include <QMessageBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>
#include <QTreeWidget>
#include "client/auth_client.hpp"
#include "network/framed_socket.hpp"
#include "network/contact_message.hpp"
#include "network/tls.hpp"

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    QCommandLineParser parser;
    parser.addHelpOption();
    parser.addOption({QStringLiteral("ca"), QStringLiteral("Trusted PEM certificate"), QStringLiteral("path")});
    parser.process(app);
    QSslConfiguration tls;
    try {
        tls = network::ClientTls(parser.value(QStringLiteral("ca")));
    } catch (const std::exception& error) {
        QMessageBox::critical(nullptr, QStringLiteral("Connection error"), QString::fromUtf8(error.what()));

        return 1;
    }
    QWidget window;
    window.setWindowTitle(QStringLiteral("CryptoChat"));
    window.resize(520, 640);
    auto* layout = new QVBoxLayout(&window);
    auto* form = new QFormLayout;
    auto* host = new QLineEdit(QStringLiteral("127.0.0.1"), &window);
    auto* port = new QSpinBox(&window);
    port->setRange(1, 65535);
    port->setValue(45454);
    form->addRow(QStringLiteral("Host"), host);
    form->addRow(QStringLiteral("Port"), port);
    auto* button = new QPushButton(QStringLiteral("Connect"), &window);
    auto* credentials = new QFormLayout;
    auto* login = new QLineEdit(&window);
    login->setMaxLength(32);
    auto* password = new QLineEdit(&window);
    password->setEchoMode(QLineEdit::Password);
    password->setMaxLength(1024);
    credentials->addRow(QStringLiteral("Login"), login);
    credentials->addRow(QStringLiteral("Password"), password);
    auto* actions = new QHBoxLayout;
    auto* register_button = new QPushButton(QStringLiteral("Register"), &window);
    auto* login_button = new QPushButton(QStringLiteral("Log in"), &window);
    actions->addWidget(register_button);
    actions->addWidget(login_button);
    auto* status = new QLabel(QStringLiteral("Disconnected"), &window);
    status->setWordWrap(true);
    layout->addLayout(form);
    layout->addWidget(button);
    layout->addLayout(credentials);
    layout->addLayout(actions);
    auto* contacts_panel = new QWidget(&window);
    auto* contacts_layout = new QVBoxLayout(contacts_panel);
    contacts_layout->setContentsMargins(0, 0, 0, 0);
    auto* new_contact = new QLineEdit(contacts_panel);
    new_contact->setPlaceholderText(QStringLiteral("Contact login"));
    new_contact->setMaxLength(32);
    auto* add_contact = new QPushButton(QStringLiteral("Send request"), contacts_panel);
    auto* add_row = new QHBoxLayout;
    add_row->addWidget(new_contact);
    add_row->addWidget(add_contact);
    auto* contacts = new QTreeWidget(contacts_panel);
    contacts->setHeaderLabels({QStringLiteral("Login"), QStringLiteral("Status")});
    contacts->setRootIsDecorated(false);
    contacts->setSelectionMode(QAbstractItemView::SingleSelection);
    auto* contact_actions = new QHBoxLayout;
    auto* accept_contact = new QPushButton(QStringLiteral("Accept"), contacts_panel);
    auto* reject_contact = new QPushButton(QStringLiteral("Reject"), contacts_panel);
    auto* remove_contact = new QPushButton(QStringLiteral("Remove"), contacts_panel);
    auto* refresh_contacts = new QPushButton(QStringLiteral("Refresh"), contacts_panel);
    auto* next_contacts = new QPushButton(QStringLiteral("Next page"), contacts_panel);
    contact_actions->addWidget(accept_contact);
    contact_actions->addWidget(reject_contact);
    contact_actions->addWidget(remove_contact);
    contact_actions->addWidget(refresh_contacts);
    contact_actions->addWidget(next_contacts);
    contacts_layout->addLayout(add_row);
    contacts_layout->addWidget(contacts);
    contacts_layout->addLayout(contact_actions);
    layout->addWidget(contacts_panel);
    layout->addWidget(status);
    layout->addStretch();
    auto* socket = new QSslSocket;
    socket->setSslConfiguration(tls);
    auto* connection = new network::FramedSocket(socket, &window);
    auto* timer = new QTimer(&window);
    timer->setSingleShot(true);
    client::AuthClient auth;
    std::optional<network::ContactAction> contact_pending;
    std::int64_t next_cursor = 0;
    bool more_contacts = false;

    const auto update = [&] {
        const bool disconnected = connection->State() == QAbstractSocket::UnconnectedState;
        const bool ready = auth.State() == client::AuthState::Ready;
        host->setEnabled(disconnected);
        port->setEnabled(disconnected);
        login->setEnabled(ready);
        password->setEnabled(ready);
        register_button->setEnabled(ready);
        login_button->setEnabled(ready);
        const bool authenticated = auth.State() == client::AuthState::Authenticated;
        contacts_panel->setVisible(authenticated);
        contacts_panel->setEnabled(authenticated && !contact_pending);
        const auto* selected = contacts->currentItem();
        const bool incoming = selected && selected->data(0, Qt::UserRole).toInt() == static_cast<int>(network::ContactState::Incoming);
        const bool accepted = selected && selected->data(0, Qt::UserRole).toInt() == static_cast<int>(network::ContactState::Accepted);
        accept_contact->setEnabled(incoming);
        reject_contact->setEnabled(incoming);
        remove_contact->setEnabled(accepted);
        next_contacts->setEnabled(more_contacts);
        button->setText(disconnected ? QStringLiteral("Connect") : QStringLiteral("Disconnect"));
    };
    const auto fail = [&](const QString& message) {
        connection->Disconnect();
        timer->stop();
        auth.Reset();
        contact_pending.reset();
        contacts->clear();
        next_cursor = 0;
        more_contacts = false;
        password->clear();
        update();
        status->setText(message);
    };
    const auto send = [&](const network::Message& message) {
        if (!connection->Send(message.type, message.payload)) {
            fail(QStringLiteral("Unable to send request"));

            return false;
        }

        return true;
    };
    const auto contact_request = [&](network::ContactAction action, std::int64_t after = 0) {
        if (auth.State() != client::AuthState::Authenticated || contact_pending) {

            return;
        }
        network::ContactRequest request{action};
        request.after = after;
        if (action != network::ContactAction::List) {
            const auto* selected = contacts->currentItem();
            if (action != network::ContactAction::Request && !selected) {

                return;
            }
            const auto bytes = (action == network::ContactAction::Request ? new_contact->text() : selected->text(0)).toUtf8();
            request.login.assign(bytes.constData(), static_cast<std::size_t>(bytes.size()));
        }
        try {
            const auto payload = network::EncodeContactRequest(request);
            contact_pending = action;
            if (!send({network::MessageType::ContactRequest, payload})) {

                return;
            }
            timer->start(10000);
            status->setText(QStringLiteral("Loading contacts..."));
            update();
        } catch (const std::exception&) {
            contact_pending.reset();
            status->setText(QStringLiteral("Invalid contact login"));
            update();
        }
    };
    QObject::connect(contacts, &QTreeWidget::itemSelectionChanged, &window, update);
    QObject::connect(add_contact, &QPushButton::clicked, &window, [&] { contact_request(network::ContactAction::Request); });
    QObject::connect(new_contact, &QLineEdit::returnPressed, &window, [&] { contact_request(network::ContactAction::Request); });
    QObject::connect(accept_contact, &QPushButton::clicked, &window, [&] { contact_request(network::ContactAction::Accept); });
    QObject::connect(reject_contact, &QPushButton::clicked, &window, [&] { contact_request(network::ContactAction::Reject); });
    QObject::connect(remove_contact, &QPushButton::clicked, &window, [&] { contact_request(network::ContactAction::Remove); });
    QObject::connect(refresh_contacts, &QPushButton::clicked, &window, [&] { contact_request(network::ContactAction::List); });
    QObject::connect(next_contacts, &QPushButton::clicked, &window, [&] { contact_request(network::ContactAction::List, next_cursor); });
    const auto request = [&](network::MessageType type) {
        if (auth.State() != client::AuthState::Ready) {

            return;
        }
        try {
            const auto login_bytes = login->text().toUtf8();
            const auto password_bytes = password->text().toUtf8();
            const auto message = auth.Request(type, {
                std::string(login_bytes.constData(), static_cast<std::size_t>(login_bytes.size())),
                std::string(password_bytes.constData(), static_cast<std::size_t>(password_bytes.size()))
            });
            if (!send(message)) {

                return;
            }
            timer->start(10000);
            status->setText(type == network::MessageType::RegisterRequest
                ? QStringLiteral("Registering...") : QStringLiteral("Logging in..."));
            update();
        } catch (const std::exception&) {
            status->setText(QStringLiteral("Login must contain 3-32 bytes and password 8-1024 bytes"));
        }
    };
    QObject::connect(register_button, &QPushButton::clicked, &window, [&] { request(network::MessageType::RegisterRequest); });
    QObject::connect(login_button, &QPushButton::clicked, &window, [&] { request(network::MessageType::LoginRequest); });
    QObject::connect(password, &QLineEdit::returnPressed, &window, [&] { request(network::MessageType::LoginRequest); });
    QObject::connect(button, &QPushButton::clicked, &window, [&] {
        if (connection->State() != QAbstractSocket::UnconnectedState) {
            fail(QStringLiteral("Disconnected"));

            return;
        }
        status->setText(QStringLiteral("Connecting..."));
        timer->start(5000);
        connection->Connect(host->text().trimmed(), static_cast<quint16>(port->value()));
        update();
    });
    QObject::connect(connection, &network::FramedSocket::Connected, &window, [&] {
        try {
            (void)send(auth.Start());
        } catch (const std::exception&) {
            fail(QStringLiteral("Invalid connection state"));
        }
    });
    QObject::connect(connection, &network::FramedSocket::MessageReceived, &window,
        [&](network::MessageType type, const QByteArray& payload) {
            try {
                if (type == network::MessageType::ContactReply) {
                    if (!contact_pending || auth.State() != client::AuthState::Authenticated) {
                        throw std::invalid_argument("unexpected contact reply");
                    }
                    const auto reply = network::DecodeContactReply(payload);
                    if (reply.action != *contact_pending) {
                        throw std::invalid_argument("unexpected contact action");
                    }
                    contact_pending.reset();
                    timer->stop();
                    switch (reply.status) {
                        case network::ContactStatus::Success:
                            if (reply.action != network::ContactAction::List) {
                                new_contact->clear();
                                contact_request(network::ContactAction::List);

                                return;
                            }
                            contacts->clear();
                            for (const auto& contact : reply.contacts) {
                                const auto state = contact.state == network::ContactState::Accepted ? QStringLiteral("Contact")
                                    : contact.state == network::ContactState::Incoming ? QStringLiteral("Incoming request") : QStringLiteral("Outgoing request");
                                auto* item = new QTreeWidgetItem(contacts, {QString::fromStdString(contact.login), state});
                                item->setData(0, Qt::UserRole, static_cast<int>(contact.state));
                            }
                            more_contacts = reply.more;
                            next_cursor = reply.contacts.empty() ? 0 : reply.contacts.back().id;
                            status->setText(QStringLiteral("Contacts updated"));
                            break;
                        case network::ContactStatus::NotFound:
                            status->setText(QStringLiteral("User wasnt found"));
                            break;
                        case network::ContactStatus::Self:
                            status->setText(QStringLiteral("You cannot add yourself"));
                            break;
                        case network::ContactStatus::Conflict:
                            status->setText(QStringLiteral("Contact or request already exists, or its state has changed. Refresh the list"));
                            break;
                        case network::ContactStatus::InvalidInput:
                            status->setText(QStringLiteral("Invalid contact login"));
                            break;
                        case network::ContactStatus::Busy:
                            status->setText(QStringLiteral("Server is busy. Try again"));
                            break;
                        case network::ContactStatus::ServerError:
                            status->setText(QStringLiteral("Unable to load or update contacts. Try again"));
                            break;
                    }
                    update();

                    return;
                }
                const auto reply = auth.Receive({type, payload});
                timer->stop();
                if (!reply) {
                    status->setText(QStringLiteral("Connected. Register or log in"));
                    update();
                    login->setFocus();

                    return;
                }
                password->clear();
                switch (reply->status) {
                    case network::AuthStatus::Success:
                        login->setText(QString::fromStdString(reply->login));
                        status->setText(type == network::MessageType::RegisterReply
                            ? QStringLiteral("Registered. Log in to continue")
                            : QStringLiteral("Logged in as %1").arg(QString::fromStdString(reply->login)));
                        break;
                    case network::AuthStatus::LoginTaken:
                        status->setText(QStringLiteral("Login is already taken"));
                        break;
                    case network::AuthStatus::InvalidCredentials:
                        status->setText(QStringLiteral("Invalid login or password"));
                        break;
                    case network::AuthStatus::InvalidInput:
                        status->setText(QStringLiteral("Use 3-32 letters, digits or underscores for login and 8-1024 bytes for password"));
                        break;
                    case network::AuthStatus::Busy:
                        status->setText(QStringLiteral("Server is busy. Try again"));
                        break;
                    case network::AuthStatus::ServerError:
                        status->setText(QStringLiteral("Unable to access user database. Try again"));
                        break;
                    case network::AuthStatus::AlreadyAuthenticated:
                        fail(QStringLiteral("Already logged in. Reconnect to continue"));
                        break;
                }
                update();
                if (auth.State() == client::AuthState::Authenticated) {
                    contact_request(network::ContactAction::List);
                }
            } catch (const std::exception&) {
                fail(QStringLiteral("Invalid server response"));
            }
        });
    QObject::connect(connection, &network::FramedSocket::Disconnected, &window, [&] {
        timer->stop();
        auth.Reset();
        contact_pending.reset();
        contacts->clear();
        next_cursor = 0;
        more_contacts = false;
        password->clear();
        update();
        status->setText(QStringLiteral("Disconnected"));
    });
    QObject::connect(connection, &network::FramedSocket::Failed, &window, [&](const QString& message) { fail(message); });
    QObject::connect(timer, &QTimer::timeout, &window, [&] { fail(QStringLiteral("Server response timed out. Reconnect to try again")); });

    update();
    window.show();
    const auto result = QApplication::exec();
    QObject::disconnect(connection, nullptr, &window, nullptr);
    QObject::disconnect(contacts, nullptr, &window, nullptr);

    return result;
}
