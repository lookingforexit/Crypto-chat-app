#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QPointer>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QGridLayout>
#include "client/gui/chat_pane.hpp"
#include "client/image_preview.hpp"

namespace client {
    ChatPane::ChatPane(QWidget* parent, std::function<void(const network::Message&)> send,
                       std::function<void(HistoryEntry)> save, std::function<void()> activity)
        : QWidget(parent), send_(std::move(send)), save_(std::move(save)), activity_(std::move(activity)) {
        auto* layout = new QVBoxLayout(this);
        status_ = new QLabel(this);
        status_->setWordWrap(true);
        layout->addWidget(status_);
        auto* actions = new QHBoxLayout;
        join_ = new QPushButton("Join", this);
        close_ = new QPushButton("Close room", this);
        leave_ = new QPushButton("Disconnect", this);
        leave_both_ = new QPushButton("Disconnect both", this);
        actions->addWidget(join_);
        actions->addWidget(leave_);
        actions->addWidget(leave_both_);
        actions->addWidget(close_);
        layout->addLayout(actions);
        history_ = new QTreeWidget(this);
        history_->setHeaderLabels({"Message", "Status"});
        history_->setColumnWidth(0, 420);
        history_->setRootIsDecorated(false);
        history_->setWordWrap(true);
        history_->setIconSize(QSize(320, 240));
        layout->addWidget(history_, 1);
        composer_ = new QPlainTextEdit(this);
        composer_->setPlaceholderText("Message (up to 64 KiB UTF-8)");
        composer_->setFixedHeight(70);
        layout->addWidget(composer_);
        auto* sending = new QHBoxLayout;
        send_text_ = new QPushButton("Send", this);
        send_file_ = new QPushButton("Send file", this);
        cancel_ = new QPushButton("Cancel transfers", this);
        sending->addWidget(send_text_);
        sending->addWidget(send_file_);
        sending->addWidget(cancel_);
        layout->addLayout(sending);
        encrypted_ = new QProgressBar(this);
        decrypted_ = new QProgressBar(this);
        encrypted_->setObjectName("encryptionProgress");
        decrypted_->setObjectName("decryptionProgress");
        encrypted_->setFormat("Encrypting: %p%");
        decrypted_->setFormat("Decrypting: %p%");
        encrypted_->setValue(0);
        decrypted_->setValue(0);

        sent_ = new QProgressBar(this);
        received_ = new QProgressBar(this);
        sent_->setFormat("Sending: %p%");
        received_->setFormat("Receiving: %p%");
        sent_->setValue(0);
        received_->setValue(0);
        auto* progress = new QGridLayout;
        progress->addWidget(encrypted_, 0, 0);
        progress->addWidget(decrypted_, 0, 1);
        progress->addWidget(sent_, 1, 0);
        progress->addWidget(received_, 1, 1);
        layout->addLayout(progress);
        connect(join_, &QPushButton::clicked, this, [this] { Request(network::RoomAction::Join); });
        connect(close_, &QPushButton::clicked, this, [this] { Close(); });
        connect(leave_, &QPushButton::clicked, this, [this] { Request(network::RoomAction::Leave); });
        connect(leave_both_, &QPushButton::clicked, this, [this] { Request(network::RoomAction::LeaveBoth); });
        connect(send_text_, &QPushButton::clicked, this, [this] { Send(false); });
        connect(send_file_, &QPushButton::clicked, this, [this] { Send(true); });
        connect(cancel_, &QPushButton::clicked, this, [this] { if (worker_) { worker_->Cancel(); } });
        connect(history_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item, int) {
            const auto found = files_.find(item);
            if (found == files_.end()) {

                return;
            }
            const auto file = found->second;
            const QPointer guard(this);
            const auto path = QFileDialog::getSaveFileName(this, "Save file", file->name);
            if (!guard) {

                return;
            }
            if (!path.isEmpty()) {
                try {
                    file->Save(path);
                    status_->setText("File saved");
                } catch (const std::exception& error) {
                    status_->setText(QString::fromUtf8(error.what()));
                }
            }
        });
        deadline_.setSingleShot(true);
        connect(&deadline_, &QTimer::timeout, this, [this] { Error("Secret chat timed out"); });
        connect(&timer_, &QTimer::timeout, this, [this] { Poll(); });
        timer_.start(20);
        Update();
    }

    ChatPane::~ChatPane() { Stop(); }

    void ChatPane::Stop() {
        Suspend();
        stopped_ = true;
        timer_.stop();
        Update();
    }

    bool ChatPane::MatchesSession(const protocol::SessionID& id) const {
        return !stopped_ && room_.Current() && room_.Current()->state == network::RoomState::Ready && room_.Current()->session_id == id;
    }

    void ChatPane::Suspend() {
        worker_.reset();
        deadline_.stop();
        pending_ = false;
        for (const auto& [id, item] : items_) {
            const auto state = static_cast<TextState>(item->data(0, Qt::UserRole).toInt());
            if (state == TextState::Sending || state == TextState::WaitingReceipt || state == TextState::Receiving) {
                Display({.id = id, .state = TextState::Cancelled, .outgoing = state != TextState::Receiving});
            }
        }
        if (sending_) {
            sending_->setText(1, "Cancelled: disconnected");
            sending_->setData(0, Qt::UserRole, static_cast<int>(TextState::Cancelled));
            sending_ = nullptr;
        }
    }

    void ChatPane::SessionClosed() {
        Suspend();
        if (room_.Current()) {
            auto event = *room_.Current();
            event.state = network::RoomState::WaitingPeer;
            (void)room_.Apply(event);
        }
        status_->setText("Chat connection closed. Waiting for room state...");
        Update();
    }

    void ChatPane::RequestFailed(const network::RoomEvent& event) {
        if (!room_.Current() || event.id != room_.Current()->id) {
            throw std::invalid_argument("room error mismatch");
        }
        pending_ = false;
        deadline_.stop();
        status_->setText(event.status == network::RoomStatus::NotContact ? "Accepted contact is required" :
            event.status == network::RoomStatus::NotFound ? "Room wasnt found" :
            event.status == network::RoomStatus::Busy ? "Room operation is busy. Try again" : "Unable to update room. Try again");
        Update();
    }

    void ChatPane::Update() {
        const bool ready = worker_ && !pending_ && !stopped_;
        composer_->setEnabled(ready && !sending_);
        send_text_->setEnabled(ready && !sending_);
        send_file_->setEnabled(ready && !sending_);
        cancel_->setEnabled(ready);
        join_->setEnabled(!stopped_ && !pending_ && room_.Current() && (room_.Current()->state == network::RoomState::Invited || room_.Current()->state == network::RoomState::Disconnected));
        close_->setEnabled(!stopped_ && !pending_ && room_.Current().has_value());
        leave_->setEnabled(!stopped_ && !pending_ && room_.Current() && room_.Current()->state != network::RoomState::Disconnected);
        leave_both_->setEnabled(!stopped_ && !pending_ && room_.Current().has_value());
        join_->setText(room_.Current() && room_.Current()->state == network::RoomState::Disconnected ? "Reconnect" : "Join");
    }

    void ChatPane::Request(network::RoomAction action) {
        if (!room_.Current() || stopped_ || pending_) {

            return;
        }
        try {
            send_({network::MessageType::RoomRequest, network::EncodeRoomRequest({action, room_.Current()->id})});
            if (action == network::RoomAction::Leave || action == network::RoomAction::LeaveBoth) {
                SessionClosed();
            }
            pending_ = true;
            deadline_.start(15000);
            status_->setText("Waiting for server...");
            Update();
        } catch (const std::exception& error) {
            Error(QString::fromUtf8(error.what()));
        }
    }

    void ChatPane::Close() {
        Request(network::RoomAction::Close);
    }

    void ChatPane::Error(const QString& message) {
        if (!stopped_ && room_.Current()) {
            send_({network::MessageType::RoomRequest, network::EncodeRoomRequest({network::RoomAction::Close, room_.Current()->id})});
        }
        Stop();
        status_->setText(message);
    }

    void ChatPane::Apply(const network::RoomEvent& event) {
        pending_ = false;
        if (event.state == network::RoomState::Disconnected || event.state == network::RoomState::WaitingPeer) {
            Suspend();
            (void)room_.Apply(event);
            status_->setText(event.state == network::RoomState::Disconnected ? "Disconnected. Reconnect to join this room." : "Waiting for peer to reconnect...");
            Update();

            return;
        }
        if (const auto output = room_.Apply(event)) {
            send_(*output);
        }
        const auto algorithm = event.params.algorithm == crypto::Algorithm::RC6 ? "RC6" : "Camellia";
        const QStringList modes{"ECB", "CBC", "PCBC", "CFB", "OFB", "CTR", "Random Delta"};
        const QStringList paddings{"Zeros", "ANSI X.923", "PKCS7", "ISO10126"};
        const auto settings = QString("%1 / %2 bits / %3 / %4").arg(algorithm).arg(event.params.key_size * 8)
            .arg(modes.at(static_cast<int>(event.params.cipher_mode)), paddings.at(static_cast<int>(event.params.padding_mode)));
        status_->setText((event.state == network::RoomState::Invited ? "Invitation: " :
            event.state == network::RoomState::Waiting ? "Waiting for peer: " : "Exchanging keys: ") + settings);
        deadline_.start(event.state == network::RoomState::Ready ? 10000 : 65000);
        Update();
    }

    void ChatPane::Handle(const network::Message& message) {
        if (stopped_) {

            return;
        }
        try {
            if (message.type == network::MessageType::KeyExchange) {
                if (const auto output = room_.Exchange(network::DecodeSessionMessage(message.type, message.payload))) {
                    send_(*output);
                }
                if (room_.IsReady()) {
                    deadline_.stop();
                    worker_ = std::make_unique<TextWorker>(room_.SharedSession(), room_.Current()->session_id);
                    status_->setText("Secret chat is ready");
                }
            } else if (worker_) {
                worker_->Handle(message);
            } else {
                throw std::logic_error("chat isnt ready");
            }
            Update();
        } catch (const std::exception& error) {
            Error(QString::fromUtf8(error.what()));
        }
    }

    void ChatPane::Preview(QTreeWidgetItem* item, const QString& path) {
        QFile input(path);
        if (input.open(QIODevice::ReadOnly)) {
            const auto preview = ImagePreview(input);
            if (!preview.isNull()) {
                item->setIcon(0, QIcon(QPixmap::fromImage(preview)));
            }
        }
    }

    void ChatPane::Send(bool file) {
        if (!worker_ || sending_ || stopped_ || pending_) {

            return;
        }
        const QPointer<ChatPane> guard(this);
        const auto path = file ? QFileDialog::getOpenFileName(this, "Send file (up to 32 MiB)") : QString{};
        if (!guard || !worker_ || stopped_ || (file && path.isEmpty())) {

            return;
        }
        try {
            QString text;
            if (file) {
                if (!QFileInfo(path).isFile() || QFileInfo(path).size() > static_cast<qint64>(kMaxFileSize)) {
                    throw std::invalid_argument("select a file up to 32 MiB");
                }
                worker_->SendFile(path);
                text = "File: " + QFileInfo(path).fileName();
            } else {
                text = composer_->toPlainText();
                worker_->Send(text.toUtf8());
                composer_->clear();
            }
            sending_ = new QTreeWidgetItem(history_, {"You: " + text, "Encrypting..."});
            sending_->setData(0, Qt::UserRole, static_cast<int>(TextState::Sending));
            if (file) {
                Preview(sending_, path);
            }
            sent_->setValue(0);
            encrypted_->setValue(0);
            encrypted_->setFormat("Encrypting: %p%");
            sent_->repaint();
            encrypted_->repaint();
            Update();
        } catch (const std::exception& error) {
            status_->setText(QString::fromUtf8(error.what()));
        }
    }

    void ChatPane::Display(const TextEvent& event) {
        const bool initial = event.state == TextState::Received || (event.state == TextState::Sending && event.done == 0);
        const bool terminal = event.state == TextState::Delivered || event.state == TextState::Failed || event.state == TextState::Cancelled;
        if ((initial || terminal) && event.id != protocol::TransferID{}) {
            try {
                const auto& session = room_.Current()->session_id;
                const auto state = event.state == TextState::Delivered ? "Delivered" : event.state == TextState::Received ? "Received" :
                    event.state == TextState::Failed ? "Failed" : event.state == TextState::Cancelled ? "Cancelled" : "Sending";
                save_({QByteArray(reinterpret_cast<const char*>(session.data()), session.size()),
                    QByteArray(reinterpret_cast<const char*>(event.id.data()), event.id.size()), event.outgoing,
                    QString::fromUtf8(event.text), event.file ? event.file->name : QString{}, state, {}, event.file, initial});
            } catch (const std::exception& error) {
                status_->setText(QString("History wasnt saved: %1").arg(QString::fromUtf8(error.what())));
            }
        }
        QTreeWidgetItem* item = nullptr;
        if (event.outgoing) {
            const auto found = items_.find(event.id);
            item = found == items_.end() ? sending_ : found->second;
        } else {
            auto& stored = items_[event.id];
            if (!stored) {
                stored = new QTreeWidgetItem(history_, {"Receiving message...", "Receiving"});
            }
            item = stored;
        }
        if (!item) {

            return;
        }
        if (event.id != protocol::TransferID{}) {
            items_[event.id] = item;
        }
        if (event.state == TextState::Receiving && event.done == 0) {
            received_->setValue(0);
            decrypted_->setValue(0);
            decrypted_->setFormat("Decrypting: %p%");
            received_->repaint();
            decrypted_->repaint();
        }
        if (event.state == TextState::Cancelled || event.state == TextState::Failed) {
            (event.outgoing ? encrypted_ : decrypted_)->setFormat(event.state == TextState::Cancelled ? "Cancelled: %p%" : "Failed: %p%");
        }
        item->setData(0, Qt::UserRole, static_cast<int>(event.state));
        const auto progress = event.total == 0 ? 0 : static_cast<int>(100 * event.done / event.total);
        (event.outgoing ? sent_ : received_)->setValue(progress);
        switch (event.state) {
            case TextState::Sending: item->setText(1, QString("Sending %1%").arg(progress)); break;
            case TextState::Receiving: item->setText(1, QString("Receiving %1%").arg(progress)); break;
            case TextState::WaitingReceipt: item->setText(1, "Waiting for recipient"); break;
            case TextState::Delivered: item->setText(1, "Delivered"); break;
            case TextState::Received:
                item->setText(0, QString("%1: %2").arg(QString::fromStdString(room_.Current()->login), QString::fromUtf8(event.text)));
                item->setText(1, "Received");
                activity_();
                break;
            case TextState::Cancelled: item->setText(1, "Cancelled"); break;
            case TextState::Failed:
                item->setText(1, event.error.empty() ? QStringLiteral("Failed: timed out") : QStringLiteral("Failed: %1").arg(QString::fromUtf8(event.error.data(), static_cast<qsizetype>(event.error.size()))));
                break;
        }
        if (event.file) {
            files_[item] = event.file;
            Preview(item, event.file->Path());
            item->setText(0, (event.outgoing ? "You: File " : "File: ") + event.file->name);
            item->setToolTip(0, "Double-click to save");
        }
        if (event.outgoing && terminal) {
            sending_ = nullptr;
        }
        history_->scrollToItem(item);
    }

    void ChatPane::Poll() {
        if (!worker_) {

            return;
        }
        try {
            auto output = worker_->TakeUpdates();
            if (!output.error.empty()) {
                Error(QString::fromUtf8(output.error.data(), static_cast<qsizetype>(output.error.size())));

                return;
            }
            for (const auto& message : output.messages) {
                send_(message);
                if (stopped_) {

                    return;
                }
            }
            for (const auto& event : output.events) {
                Display(event);
            }
            const auto progress = [](QProgressBar* bar, const std::optional<CryptoProgress>& value) {
                if (value) {
                    bar->setValue(value->total == 0 ? 100 : static_cast<int>(100 * value->done / value->total));
                }
            };
            progress(encrypted_, output.encryption);
            progress(decrypted_, output.decryption);
            for (int index = 0; history_->topLevelItemCount() > 200 && index < history_->topLevelItemCount();) {
                auto* item = history_->topLevelItem(index);
                const auto state = static_cast<TextState>(item->data(0, Qt::UserRole).toInt());
                if (item != sending_ && state != TextState::Sending && state != TextState::Receiving && state != TextState::WaitingReceipt) {
                    std::erase_if(items_, [item](const auto& entry) { return entry.second == item; });
                    files_.erase(item);
                    delete history_->takeTopLevelItem(index);
                } else {
                    ++index;
                }
            }
            Update();
        } catch (const std::exception& error) {
            Error(QString::fromUtf8(error.what()));
        }
    }
}
