#ifndef CRYPTOCHAT_CHAT_PANE_HPP
#define CRYPTOCHAT_CHAT_PANE_HPP

#include <QLabel>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QTimer>
#include <QTreeWidget>
#include <QWidget>
#include <functional>
#include "client/history_store.hpp"
#include "client/room_client.hpp"
#include "client/text_worker.hpp"

namespace client {
    class ChatPane final : public QWidget {
    public:
        ChatPane(QWidget* parent, std::function<void(const network::Message&)> send,
                 std::function<void(HistoryEntry)> save, std::function<void()> activity);
        ~ChatPane() override;
        void Apply(const network::RoomEvent& event);
        void Handle(const network::Message& message);
        void Close();
        void Stop();
        void SessionClosed();
        void RequestFailed(const network::RoomEvent& event);
        bool MatchesSession(const protocol::SessionID& id) const;

    private:
        void Update();
        void Suspend();
        void Poll();
        void Send(bool file);
        void Request(network::RoomAction action);
        void Preview(QTreeWidgetItem* item, const QString& path);
        void Display(const TextEvent& event);
        void Error(const QString& message);
        RoomClient room_;
        std::unique_ptr<TextWorker> worker_;
        std::function<void(const network::Message&)> send_;
        std::function<void(HistoryEntry)> save_;
        std::function<void()> activity_;
        QTimer timer_;
        QTimer deadline_;
        QTreeWidget* history_;
        QPlainTextEdit* composer_;
        QLabel* status_;
        QPushButton* join_;
        QPushButton* close_;
        QPushButton* leave_;
        QPushButton* leave_both_;
        QPushButton* send_text_;
        QPushButton* send_file_;
        QPushButton* cancel_;
        QProgressBar* encrypted_;
        QProgressBar* decrypted_;
        QProgressBar* sent_;
        QProgressBar* received_;
        bool pending_{};
        bool stopped_{};
        QTreeWidgetItem* sending_{};
        std::map<protocol::TransferID, QTreeWidgetItem*> items_;
        std::map<QTreeWidgetItem*, std::shared_ptr<ChatFile>> files_;
    };
}

#endif
