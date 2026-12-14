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
#include <QComboBox>
#include <QPlainTextEdit>
#include <QProgressBar>
#include "client/auth_client.hpp"
#include "client/room_client.hpp"
#include "client/text_worker.hpp"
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
    window.resize(620, 820);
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
    auto* room_panel = new QWidget(&window);
    auto* room_layout = new QVBoxLayout(room_panel);
    room_layout->setContentsMargins(0, 0, 0, 0);
    auto* settings = new QFormLayout;
    auto* algorithm = new QComboBox(room_panel);
    algorithm->addItems({QStringLiteral("RC6"), QStringLiteral("Camellia")});
    auto* key_size = new QComboBox(room_panel);
    key_size->addItems({QStringLiteral("128"), QStringLiteral("192"), QStringLiteral("256")});
    auto* mode = new QComboBox(room_panel);
    mode->addItems({QStringLiteral("ECB"), QStringLiteral("CBC"), QStringLiteral("PCBC"), QStringLiteral("CFB"),
        QStringLiteral("OFB"), QStringLiteral("CTR"), QStringLiteral("RandomDelta")});
    mode->setCurrentIndex(1);
    auto* padding = new QComboBox(room_panel);
    padding->addItems({QStringLiteral("Zeros"), QStringLiteral("ANSI X.923"), QStringLiteral("PKCS7"), QStringLiteral("ISO10126")});
    padding->setCurrentIndex(2);
    settings->addRow(QStringLiteral("Cipher"), algorithm);
    settings->addRow(QStringLiteral("Key bits"), key_size);
    settings->addRow(QStringLiteral("Mode"), mode);
    settings->addRow(QStringLiteral("Padding"), padding);
    auto* room_actions = new QHBoxLayout;
    auto* create_room = new QPushButton(QStringLiteral("Create secret chat"), room_panel);
    auto* join_room = new QPushButton(QStringLiteral("Join"), room_panel);
    auto* close_room = new QPushButton(QStringLiteral("Close / Decline"), room_panel);
    room_actions->addWidget(create_room);
    room_actions->addWidget(join_room);
    room_actions->addWidget(close_room);
    auto* room_status = new QLabel(QStringLiteral("No secret chat"), room_panel);
    room_status->setWordWrap(true);
    room_layout->addLayout(settings);
    room_layout->addLayout(room_actions);
    room_layout->addWidget(room_status);
    layout->addWidget(contacts_panel);
    auto* chat_panel = new QWidget(&window);
    auto* chat_layout = new QVBoxLayout(chat_panel);
    chat_layout->setContentsMargins(0, 0, 0, 0);
    auto* history = new QTreeWidget(chat_panel);
    history->setHeaderLabels({QStringLiteral("Message"), QStringLiteral("Status")});
    history->setRootIsDecorated(false);
    history->setWordWrap(true);
    history->setColumnWidth(0, 420);
    auto* composer = new QPlainTextEdit(chat_panel);
    composer->setPlaceholderText(QStringLiteral("Message (up to 64 KiB UTF-8)"));
    composer->setMaximumHeight(90);
    auto* text_actions = new QHBoxLayout;
    auto* send_text = new QPushButton(QStringLiteral("Send"), chat_panel);
    auto* cancel_text = new QPushButton(QStringLiteral("Cancel transfers"), chat_panel);
    text_actions->addWidget(send_text);
    text_actions->addWidget(cancel_text);
    auto* send_progress = new QProgressBar(chat_panel);
    send_progress->setFormat(QStringLiteral("Sending: %p%"));
    send_progress->setValue(0);
    auto* receive_progress = new QProgressBar(chat_panel);
    receive_progress->setFormat(QStringLiteral("Receiving: %p%"));
    receive_progress->setValue(0);
    chat_layout->addWidget(history);
    chat_layout->addWidget(composer);
    chat_layout->addLayout(text_actions);
    chat_layout->addWidget(send_progress);
    chat_layout->addWidget(receive_progress);
    layout->addWidget(room_panel);
    layout->addWidget(chat_panel);
    layout->addWidget(status);
    layout->addStretch();
    auto* socket = new QSslSocket;
    socket->setSslConfiguration(tls);
    auto* connection = new network::FramedSocket(socket, &window);
    auto* timer = new QTimer(&window);
    timer->setSingleShot(true);
    client::AuthClient auth;
    client::RoomClient room;
    std::unique_ptr<client::TextWorker> text_worker;
    bool text_pending = false;
    QTreeWidgetItem* sending_item = nullptr;
    std::map<protocol::TransferID, QTreeWidgetItem*> text_items;
    const auto reset_text = [&] {
        text_worker.reset();
        if (sending_item) {
            sending_item->setText(1, QStringLiteral("Failed: chat closed"));
        }
        for (const auto& [id, item] : text_items) {
            if (item->data(0, Qt::UserRole).toInt() == static_cast<int>(client::TextState::Receiving)) {
                item->setText(1, QStringLiteral("Failed: chat closed"));
                item->setData(0, Qt::UserRole, static_cast<int>(client::TextState::Failed));
            }
        }
        sending_item = nullptr;
        text_pending = false;
        composer->clear();
        send_progress->setValue(0);
        receive_progress->setValue(0);
    };
    bool room_pending = false;
    auto* room_timer = new QTimer(&window);
    room_timer->setSingleShot(true);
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
        room_panel->setVisible(authenticated);
        chat_panel->setVisible(authenticated && (room.Current().has_value() || history->topLevelItemCount() != 0));
        composer->setEnabled(text_worker && !text_pending && !room_pending);
        send_text->setEnabled(text_worker && !text_pending && !room_pending);
        bool receiving = false;
        for (const auto& [id, item] : text_items) {
            receiving = receiving || item->data(0, Qt::UserRole).toInt() == static_cast<int>(client::TextState::Receiving);
        }
        cancel_text->setEnabled(text_worker && (text_pending || receiving));
        create_room->setEnabled(authenticated && accepted && !room.Current() && !room_pending && !contact_pending);
        join_room->setEnabled(room.Current() && room.Current()->state == network::RoomState::Invited && !room_pending);
        close_room->setEnabled(room.Current().has_value() && !room_pending);
        for (auto* combo : {algorithm, key_size, mode, padding}) {
            combo->setEnabled(!room.Current() && !room_pending);
        }
        button->setText(disconnected ? QStringLiteral("Connect") : QStringLiteral("Disconnect"));
    };
    const auto fail = [&](const QString& message) {
        connection->Disconnect();
        timer->stop();
        auth.Reset();
        reset_text();
        room.Reset();
        room_pending = false;
        room_timer->stop();
        room_status->setText(QStringLiteral("No secret chat"));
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
    QObject::connect(send_text, &QPushButton::clicked, &window, [&] {
        if (!text_worker || text_pending || room_pending) {

            return;
        }
        const auto text = composer->toPlainText().toUtf8();
        try {
            text_worker->Send(text);
            sending_item = new QTreeWidgetItem(history, {QStringLiteral("You: %1").arg(QString::fromUtf8(text)), QStringLiteral("Encrypting...")});
            sending_item->setData(0, Qt::UserRole, static_cast<int>(client::TextState::Sending));
            text_pending = true;
            composer->clear();
            send_progress->setValue(0);
            history->scrollToItem(sending_item);
            update();
        } catch (const std::invalid_argument&) {
            room_status->setText(QStringLiteral("Enter a message of 1-65536 UTF-8 bytes"));
        } catch (const std::exception& error) {
            fail(QString::fromUtf8(error.what()));
        }
    });
    QObject::connect(cancel_text, &QPushButton::clicked, &window, [&] {
        if (text_worker) {
            text_worker->Cancel();
        }
    });
    auto* text_timer = new QTimer(&window);
    text_timer->setInterval(20);
    QObject::connect(text_timer, &QTimer::timeout, &window, [&] {
        if (!text_worker) {

            return;
        }
        auto output = text_worker->TakeUpdates();
        if (!output.error.empty()) {
            fail(QString::fromUtf8(output.error.data(), static_cast<qsizetype>(output.error.size())));

            return;
        }
        for (const auto& message : output.messages) {
            if (!send(message)) {

                return;
            }
        }
        for (const auto& event : output.events) {
            QTreeWidgetItem* item = nullptr;
            if (event.outgoing) {
                const auto found = text_items.find(event.id);
                item = found == text_items.end() ? sending_item : found->second;
            } else {
                auto& stored = text_items[event.id];
                if (!stored) {
                    stored = new QTreeWidgetItem(history, {QStringLiteral("Receiving message..."), QStringLiteral("Receiving")});
                }
                item = stored;
            }
            if (!item) {
                continue;
            }
            if (event.id != protocol::TransferID{}) {
                text_items[event.id] = item;
            }
            item->setData(0, Qt::UserRole, static_cast<int>(event.state));
            const auto progress = event.total == 0 ? 0 : static_cast<int>(100 * event.done / event.total);
            (event.outgoing ? send_progress : receive_progress)->setValue(progress);
            switch (event.state) {
                case client::TextState::Sending: item->setText(1, QStringLiteral("Sending %1%").arg(progress)); break;
                case client::TextState::Receiving: item->setText(1, QStringLiteral("Receiving %1%").arg(progress)); break;
                case client::TextState::WaitingReceipt: item->setText(1, QStringLiteral("Waiting for recipient")); break;
                case client::TextState::Delivered: item->setText(1, QStringLiteral("Delivered")); break;
                case client::TextState::Received:
                    item->setText(0, QStringLiteral("%1: %2").arg(QString::fromStdString(room.Current()->login), QString::fromUtf8(event.text)));
                    item->setText(1, QStringLiteral("Received"));
                    break;
                case client::TextState::Cancelled: item->setText(1, QStringLiteral("Cancelled")); break;
                case client::TextState::Failed: item->setText(1, QStringLiteral("Failed: timed out")); break;
            }
            if (event.outgoing && (event.state == client::TextState::Delivered || event.state == client::TextState::Cancelled || event.state == client::TextState::Failed)) {
                text_pending = false;
                sending_item = nullptr;
            }
            history->scrollToItem(item);
        }
        for (int index = 0; history->topLevelItemCount() > 200 && index < history->topLevelItemCount();) {
            auto* item = history->topLevelItem(index);
            const auto state = static_cast<client::TextState>(item->data(0, Qt::UserRole).toInt());
            if (item != sending_item && state != client::TextState::Sending && state != client::TextState::Receiving && state != client::TextState::WaitingReceipt) {
                std::erase_if(text_items, [item](const auto& entry) { return entry.second == item; });
                delete history->takeTopLevelItem(index);
            } else {
                ++index;
            }
        }
        update();
    });
    text_timer->start();
    const auto room_request = [&](network::RoomAction action) {
        if (auth.State() != client::AuthState::Authenticated || room_pending) {

            return;
        }
        try {
            network::RoomRequest request{action};
            if (action == network::RoomAction::Create) {
                const auto* selected = contacts->currentItem();
                if (room.Current() || !selected || selected->data(0, Qt::UserRole).toInt() != static_cast<int>(network::ContactState::Accepted)) {

                    return;
                }
                request.peer = selected->data(0, Qt::UserRole + 1).toLongLong();
                request.params = {static_cast<crypto::Algorithm>(algorithm->currentIndex()),
                    static_cast<std::size_t>(16 + 8 * key_size->currentIndex()),
                    static_cast<crypto::modes::CipherMode>(mode->currentIndex()),
                    static_cast<crypto::padding::PaddingMode>(padding->currentIndex())};
            } else {
                if (!room.Current()) {

                    return;
                }
                request.id = room.Current()->id;
            }
            if (!send({network::MessageType::RoomRequest, network::EncodeRoomRequest(request)})) {

                return;
            }
            room_pending = true;
            room_timer->start(15000);
            room_status->setText(QStringLiteral("Waiting for server..."));
            update();
        } catch (const std::exception&) {
            fail(QStringLiteral("Unable to request secret chat"));
        }
    };
    QObject::connect(create_room, &QPushButton::clicked, &window, [&] { room_request(network::RoomAction::Create); });
    QObject::connect(join_room, &QPushButton::clicked, &window, [&] { room_request(network::RoomAction::Join); });
    QObject::connect(close_room, &QPushButton::clicked, &window, [&] { room_request(network::RoomAction::Close); });
    QObject::connect(room_timer, &QTimer::timeout, &window, [&] { fail(QStringLiteral("Secret chat timed out. Reconnect to try again")); });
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
                if (type == network::MessageType::RoomEvent) {
                    const auto event = network::DecodeRoomEvent(payload);
                    room_pending = false;
                    room_timer->stop();
                    if (event.status != network::RoomStatus::Success) {
                        switch (event.status) {
                            case network::RoomStatus::Offline: room_status->setText(QStringLiteral("Contact is offline")); break;
                            case network::RoomStatus::NotContact: room_status->setText(QStringLiteral("Accepted contact is required")); break;
                            case network::RoomStatus::Busy: room_status->setText(QStringLiteral("Participant is busy or has multiple connections")); break;
                            case network::RoomStatus::NotFound: room_status->setText(QStringLiteral("Chat wasnt found")); break;
                            default: room_status->setText(QStringLiteral("Unable to create or join chat")); break;
                        }
                        update();

                        return;
                    }
                    if (event.state == network::RoomState::Closed && room.Current() && room.Current()->id == event.id) {
                        reset_text();
                    }
                    if (event.state == network::RoomState::Waiting || event.state == network::RoomState::Invited) {
                        reset_text();
                        text_items.clear();
                        history->clear();
                    }
                    const auto outgoing = room.Apply(event);
                    if (event.state == network::RoomState::Closed) {
                        room_status->setText(QStringLiteral("Secret chat closed"));
                    } else {
                        algorithm->setCurrentIndex(static_cast<int>(event.params.algorithm));
                        key_size->setCurrentIndex(static_cast<int>((event.params.key_size - 16) / 8));
                        mode->setCurrentIndex(static_cast<int>(event.params.cipher_mode));
                        padding->setCurrentIndex(static_cast<int>(event.params.padding_mode));
                        const auto peer = QString::fromStdString(event.login);
                        if (event.state == network::RoomState::Waiting) {
                            room_status->setText(QStringLiteral("Waiting for %1 to join").arg(peer));
                            room_timer->start(65000);
                        } else if (event.state == network::RoomState::Invited) {
                            room_status->setText(QStringLiteral("Invitation from %1. Review settings and join").arg(peer));
                            room_timer->start(65000);
                        } else {
                            room_status->setText(QStringLiteral("Exchanging keys with %1...").arg(peer));
                            room_timer->start(10000);
                        }
                    }
                    if (outgoing && !send(*outgoing)) {

                        return;
                    }
                    update();

                    return;
                }
                if (type == network::MessageType::SessionClosed) {
                    const auto id = network::DecodeSessionClosed(payload);
                    if (room.Current() && room.Current()->id == id) {
                        reset_text();
                        room.Close(id);
                        room_pending = false;
                        room_timer->stop();
                        room_status->setText(QStringLiteral("Secret chat closed"));
                        update();
                    }

                    return;
                }
                if (type == network::MessageType::KeyExchange) {
                    const auto message = network::DecodeSessionMessage(type, payload);
                    if (!room.Current() || room.Current()->id != message.session_id) {

                        return;
                    }
                    const auto outgoing = room.Exchange(message);
                    if (outgoing && !send(*outgoing)) {

                        return;
                    }
                    if (room.IsReady()) {
                        room_timer->stop();
                        if (!text_worker) {
                            text_worker = std::make_unique<client::TextWorker>(room.SharedSession(), room.Current()->id);
                        }
                        room_status->setText(QStringLiteral("Secret chat with %1 is ready").arg(QString::fromStdString(room.Current()->login)));
                    }
                    update();

                    return;
                }
                if (type == network::MessageType::Control || type == network::MessageType::DeliverChunk ||
                    type == network::MessageType::ChunkPublished || type == network::MessageType::TransferReceived) {
                    if (text_worker) {
                        text_worker->Handle({type, payload});
                    }

                    return;
                }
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
                                item->setData(0, Qt::UserRole + 1, static_cast<qlonglong>(contact.id));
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
        reset_text();
        room.Reset();
        room_pending = false;
        room_timer->stop();
        room_status->setText(QStringLiteral("No secret chat"));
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
    text_timer->stop();
    text_worker.reset();
    QObject::disconnect(connection, nullptr, &window, nullptr);
    QObject::disconnect(contacts, nullptr, &window, nullptr);

    return result;
}
