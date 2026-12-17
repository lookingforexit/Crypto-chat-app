#include <QApplication>
#include <cstring>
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
#include <QFileDialog>
#include <QFileInfo>
#include <QDialog>
#include <QTabWidget>
#include <QSplitter>
#include <QScrollArea>
#include "client/gui/chat_pane.hpp"
#include "client/history_store.hpp"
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
    window.resize(980, 700);
    window.setMinimumSize(780, 520);
    auto* layout = new QVBoxLayout(&window);
    auto* splitter = new QSplitter(Qt::Horizontal, &window);
    auto* sidebar = new QTabWidget(splitter);
    auto* connection_panel = new QWidget(sidebar);
    auto* connection_layout = new QVBoxLayout(connection_panel);
    sidebar->addTab(connection_panel, QStringLiteral("Connection"));
    auto* contacts_page = new QWidget;
    auto* contacts_page_layout = new QVBoxLayout(contacts_page);
    auto* contacts_scroll = new QScrollArea(sidebar);
    contacts_scroll->setWidgetResizable(true);
    contacts_scroll->setWidget(contacts_page);
    sidebar->addTab(contacts_scroll, QStringLiteral("Contacts"));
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
    connection_layout->addLayout(form);
    connection_layout->addWidget(button);
    connection_layout->addLayout(credentials);
    connection_layout->addLayout(actions);
    connection_layout->addStretch();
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
    auto* contact_pages = new QHBoxLayout;
    contact_pages->addWidget(refresh_contacts);
    contact_pages->addWidget(next_contacts);
    contacts_layout->addLayout(add_row);
    contacts->setMinimumHeight(130);
    contacts_layout->addWidget(contacts, 1);
    contacts_layout->addLayout(contact_actions);
    contacts_layout->addLayout(contact_pages);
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
    room_actions->addWidget(create_room);
    auto* room_status = new QLabel(QStringLiteral("No secret chat"), room_panel);
    room_status->setWordWrap(true);
    room_layout->addLayout(settings);
    room_layout->addLayout(room_actions);
    room_layout->addWidget(room_status);
    contacts_page_layout->addWidget(contacts_panel, 1);
    auto* show_history = new QPushButton(QStringLiteral("History"), contacts_panel);
    contacts_panel->layout()->addWidget(show_history);
    auto* chats = new QTabWidget(&window);
    chats->setTabsClosable(true);
    chats->setMovable(true);
    contacts_page_layout->addWidget(room_panel);
    auto* chat_panel = new QWidget(splitter);
    auto* chat_layout = new QVBoxLayout(chat_panel);
    chat_layout->setContentsMargins(0, 0, 0, 0);
    auto* chat_hint = new QLabel(QStringLiteral("Select a contact and create a secret chat"), chat_panel);
    chat_hint->setAlignment(Qt::AlignCenter);
    chat_hint->setWordWrap(true);
    chat_layout->addWidget(chat_hint, 1);
    chat_layout->addWidget(chats, 1);
    splitter->addWidget(sidebar);
    splitter->addWidget(chat_panel);
    splitter->setChildrenCollapsible(false);
    splitter->setStretchFactor(0, 0);
    splitter->setStretchFactor(1, 1);
    splitter->setSizes({320, 640});
    layout->addWidget(splitter, 1);
    layout->addWidget(status);
    auto* socket = new QSslSocket;
    socket->setSslConfiguration(tls);
    auto* connection = new network::FramedSocket(socket, &window);
    auto* timer = new QTimer(&window);
    timer->setSingleShot(true);
    client::AuthClient auth;
    std::map<protocol::SessionID, client::ChatPane*> panes;
    const auto remove_chat = [&](const protocol::SessionID& id) {
        const auto found = panes.find(id);
        if (found == panes.end()) {

            return;
        }
        auto* pane = found->second;
        pane->Stop();
        chats->removeTab(chats->indexOf(pane));
        pane->deleteLater();
        panes.erase(found);
    };
    const auto reset_chats = [&] {
        while (!panes.empty()) {
            const auto id = panes.begin()->first;
            remove_chat(id);
        }
    };
    client::HistoryStore history_store;
    std::vector<std::future<void>> history_writes;
    std::optional<std::future<std::vector<client::HistoryEntry>>> history_load;
    std::optional<std::future<std::shared_ptr<client::ChatFile>>> history_file;
    client::HistoryScope history_scope;
    std::vector<client::HistoryEntry> history_entries;
    auto* archive = new QDialog(&window);
    archive->setWindowTitle(QStringLiteral("Message history — latest 100"));
    archive->resize(720, 480);
    auto* archive_layout = new QVBoxLayout(archive);
    auto* archive_list = new QTreeWidget(archive);
    archive_list->setHeaderLabels({QStringLiteral("Message / file"), QStringLiteral("State"), QStringLiteral("Time")});
    archive_list->setColumnWidth(0, 350);
    archive_layout->addWidget(archive_list);
    auto* archive_hint = new QLabel(QStringLiteral("Double-click a file to save it"), archive);
    archive_layout->addWidget(archive_hint);
    const auto server_identity = [&] {
        return host->text().trimmed().toLower() + QStringLiteral(":") + QString::number(port->value());
    };
    const auto same_history_user = [&] {
        return auth.CurrentUser() && auth.CurrentUser()->user_id == history_scope.owner && server_identity() == history_scope.server;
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
        sidebar->setTabEnabled(1, authenticated);
        if (!authenticated) {
            sidebar->setCurrentIndex(0);
        }
        window.setWindowTitle(authenticated
            ? QStringLiteral("CryptoChat — %1").arg(QString::fromUtf8(auth.CurrentUser()->login.data(), static_cast<qsizetype>(auth.CurrentUser()->login.size())))
            : QStringLiteral("CryptoChat"));
        contacts_panel->setVisible(authenticated);
        if (!authenticated) {
            archive->hide();
            archive_list->clear();
            history_entries.clear();
        }
        contacts_panel->setEnabled(authenticated && !contact_pending);
        const auto* selected = contacts->currentItem();
        show_history->setEnabled(authenticated && selected && !history_load && !history_file);
        const bool incoming = selected && selected->data(0, Qt::UserRole).toInt() == static_cast<int>(network::ContactState::Incoming);
        const bool accepted = selected && selected->data(0, Qt::UserRole).toInt() == static_cast<int>(network::ContactState::Accepted);
        accept_contact->setEnabled(incoming);
        reject_contact->setEnabled(incoming);
        remove_contact->setEnabled(accepted);
        next_contacts->setEnabled(more_contacts);
        room_panel->setVisible(authenticated);
        chats->setVisible(authenticated && !panes.empty());
        chat_hint->setVisible(!authenticated || panes.empty());
        create_room->setEnabled(authenticated && accepted && panes.size() < 8 && !room_pending && !contact_pending);
        for (auto* combo : {algorithm, key_size, mode, padding}) {
            combo->setEnabled(!room_pending);
        }
        button->setText(disconnected ? QStringLiteral("Connect") : QStringLiteral("Disconnect"));
    };
    const auto fail = [&](const QString& message) {
        connection->Disconnect();
        timer->stop();
        auth.Reset();
        reset_chats();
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
    QObject::connect(show_history, &QPushButton::clicked, &window, [&] {
        const auto* selected = contacts->currentItem();
        if (!auth.CurrentUser() || !selected || history_load || history_file) {

            return;
        }
        history_scope = {server_identity(), auth.CurrentUser()->user_id, selected->data(0, Qt::UserRole + 1).toLongLong()};
        try {
            history_load = history_store.Load(history_scope);
            archive_list->clear();
            history_entries.clear();
            archive_hint->setText(QStringLiteral("Loading history..."));
            archive->show();
            update();
        } catch (const std::exception& error) {
            room_status->setText(QString::fromUtf8(error.what()));
        }
    });
    QObject::connect(archive_list, &QTreeWidget::itemDoubleClicked, &window, [&](QTreeWidgetItem* item, int) {
        const auto index = static_cast<std::size_t>(item->data(0, Qt::UserRole).toULongLong());
        if (!same_history_user() || history_file || index >= history_entries.size() || history_entries[index].name.isEmpty()) {

            return;
        }
        try {
            history_file = history_store.File(history_scope, history_entries[index]);
            archive_hint->setText(QStringLiteral("Loading file..."));
        } catch (const std::exception& error) {
            archive_hint->setText(QString::fromUtf8(error.what()));
        }
    });
    QObject::connect(chats, &QTabWidget::tabCloseRequested, &window, [&](int index) {
        if (auto* pane = dynamic_cast<client::ChatPane*>(chats->widget(index))) {
            pane->Close();
        }
    });
    QObject::connect(chats, &QTabWidget::currentChanged, &window, [&](int index) {
        if (index >= 0) {
            chats->setTabText(index, chats->widget(index)->property("peer").toString());
        }
    });
    auto* text_timer = new QTimer(&window);
    text_timer->setInterval(20);
    QObject::connect(text_timer, &QTimer::timeout, &window, [&] {
        for (auto it = history_writes.begin(); it != history_writes.end();) {
            if (it->wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
                ++it;
                continue;
            }
            try {
                it->get();
            } catch (const std::exception& error) {
                room_status->setText(QStringLiteral("History: %1").arg(QString::fromUtf8(error.what())));
            }
            it = history_writes.erase(it);
        }
        if (history_load && history_load->wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
            try {
                auto entries = history_load->get();
                if (same_history_user()) {
                    history_entries = std::move(entries);
                    for (std::size_t i = 0; i < history_entries.size(); ++i) {
                        const auto& entry = history_entries[i];
                        auto* item = new QTreeWidgetItem(archive_list, {
                            (entry.outgoing ? QStringLiteral("You: ") : QStringLiteral("Peer: ")) +
                            (entry.name.isEmpty() ? entry.text : QStringLiteral("File: ") + entry.name), entry.state, entry.time});
                        item->setData(0, Qt::UserRole, static_cast<qulonglong>(i));
                    }
                    archive_hint->setText(QStringLiteral("Double-click a file to save it. Sending means delivery wasnt confirmed."));
                }
            } catch (const std::exception& error) {
                archive_hint->setText(QString::fromUtf8(error.what()));
            }
            history_load.reset();
            update();
        }
        if (history_file && history_file->wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
            try {
                const auto file = history_file->get();
                history_file.reset();
                if (same_history_user()) {
                    const auto path = QFileDialog::getSaveFileName(archive, QStringLiteral("Save history file"), QFileInfo(file->name).fileName());
                    if (!path.isEmpty()) {
                        file->Save(path);
                    }
                    archive_hint->setText(QStringLiteral("Double-click a file to save it"));
                }
            } catch (const std::exception& error) {
                archive_hint->setText(QString::fromUtf8(error.what()));
            }
            history_file.reset();
            update();
        }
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
                if (!selected || selected->data(0, Qt::UserRole).toInt() != static_cast<int>(network::ContactState::Accepted)) {

                    return;
                }
                request.peer = selected->data(0, Qt::UserRole + 1).toLongLong();
                request.params = {static_cast<crypto::Algorithm>(algorithm->currentIndex()),
                    static_cast<std::size_t>(16 + 8 * key_size->currentIndex()),
                    static_cast<crypto::modes::CipherMode>(mode->currentIndex()),
                    static_cast<crypto::padding::PaddingMode>(padding->currentIndex())};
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
                    if (event.status != network::RoomStatus::Success) {
                        if (event.id != protocol::SessionID{}) {
                            const auto found = panes.find(event.id);
                            if (found != panes.end()) {
                                found->second->RequestFailed(event);
                            }
                            if (event.status == network::RoomStatus::NotFound) {
                                remove_chat(event.id);
                            }
                            update();

                            return;
                        }
                        room_pending = false;
                        room_timer->stop();
                        room_status->setText(event.status == network::RoomStatus::Offline ? "Contact is offline" :
                            event.status == network::RoomStatus::NotContact ? "Accepted contact is required" :
                            event.status == network::RoomStatus::Busy ? "Chat already exists, chat limit reached, or participant is busy" :
                            "Unable to update secret chat");
                        update();

                        return;
                    }
                    if (event.state == network::RoomState::Closed) {
                        remove_chat(event.id);
                    } else {
                        if (event.state == network::RoomState::Waiting) {
                            room_pending = false;
                            room_timer->stop();
                        }
                        auto found = panes.find(event.id);
                        if (found == panes.end()) {
                            if (event.state != network::RoomState::Waiting && event.state != network::RoomState::Invited) {
                                throw std::invalid_argument("unknown chat");
                            }
                            if (panes.size() >= 8 || !auth.CurrentUser()) {
                                (void)send({network::MessageType::RoomRequest, network::EncodeRoomRequest({network::RoomAction::Close, event.id})});

                                return;
                            }
                            const client::HistoryScope scope{server_identity(), auth.CurrentUser()->user_id, event.peer};
                            auto* pane = new client::ChatPane(chats,
                                [&](const network::Message& message) {
                                    if (!connection->Send(message.type, message.payload)) {
                                        QTimer::singleShot(0, &window, [&] { fail("Unable to send chat message"); });
                                    }
                                },
                                [&, scope](client::HistoryEntry entry) {
                                    history_writes.push_back(history_store.Save(scope, std::move(entry)));
                                },
                                [&, id = event.id] {
                                    const auto found = panes.find(id);
                                    if (found != panes.end() && chats->currentWidget() != found->second) {
                                        chats->setTabText(chats->indexOf(found->second), found->second->property("peer").toString() + " *");
                                    }
                                });
                            pane->setProperty("peer", QString::fromStdString(event.login));
                            panes.emplace(event.id, pane);
                            const auto index = chats->addTab(pane, QString::fromStdString(event.login));
                            if (event.state == network::RoomState::Waiting || panes.size() == 1) {
                                chats->setCurrentIndex(index);
                            } else {
                                chats->setTabText(index, QString::fromStdString(event.login) + " (invitation)");
                            }
                            found = panes.find(event.id);
                        }
                        found->second->Apply(event);
                    }
                    update();

                    return;
                }
                if (type == network::MessageType::SessionClosed) {
                    const auto id = network::DecodeSessionClosed(payload);
                    for (const auto& [room_id, pane] : panes) {
                        if (pane->MatchesSession(id)) {
                            pane->SessionClosed();
                        }
                    }
                    update();

                    return;
                }
                if (type == network::MessageType::KeyExchange || type == network::MessageType::Control ||
                    type == network::MessageType::DeliverChunk || type == network::MessageType::ChunkPublished ||
                    type == network::MessageType::TransferReceived) {
                    if (payload.size() < 16) {
                        throw std::invalid_argument("invalid chat message");
                    }
                    protocol::SessionID id;
                    std::memcpy(id.data(), payload.constData(), id.size());
                    for (const auto& [room_id, pane] : panes) {
                        if (pane->MatchesSession(id)) {
                            pane->Handle({type, payload});
                            break;
                        }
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
                    sidebar->setCurrentIndex(1);
                    contact_request(network::ContactAction::List);
                }
            } catch (const std::exception&) {
                fail(QStringLiteral("Invalid server response"));
            }
        });
    QObject::connect(connection, &network::FramedSocket::Disconnected, &window, [&] {
        timer->stop();
        auth.Reset();
        reset_chats();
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
    reset_chats();
    QObject::disconnect(connection, nullptr, &window, nullptr);
    QObject::disconnect(contacts, nullptr, &window, nullptr);

    return result;
}
