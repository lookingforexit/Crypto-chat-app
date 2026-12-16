#ifndef CRYPTOCHAT_HISTORY_STORE_HPP
#define CRYPTOCHAT_HISTORY_STORE_HPP

#include <condition_variable>
#include <functional>
#include <future>
#include <mutex>
#include <queue>
#include <thread>
#include <QSqlDatabase>
#include "client/text_chat.hpp"

namespace client {
    struct HistoryScope {
        QString server;
        qint64 owner{};
        qint64 peer{};
    };

    struct HistoryEntry {
        QByteArray session;
        QByteArray transfer;
        bool outgoing{};
        QString text;
        QString name;
        QString state;
        QString time;
        std::shared_ptr<ChatFile> file;
        bool has_content = true;
    };

    class HistoryStore final {
    public:
        HistoryStore();
        ~HistoryStore();
        std::future<void> Save(HistoryScope scope, HistoryEntry entry);
        std::future<std::vector<HistoryEntry>> Load(HistoryScope scope);
        std::future<std::shared_ptr<ChatFile>> File(HistoryScope scope, HistoryEntry entry);

    private:
        void Submit(std::function<void(QSqlDatabase&)> job);
        void Run();
        std::mutex mutex_;
        std::condition_variable ready_;
        std::queue<std::function<void(QSqlDatabase&)>> jobs_;
        bool stopping_{};
        std::thread worker_;
    };
}

#endif
