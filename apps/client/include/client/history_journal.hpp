#ifndef CRYPTOCHAT_HISTORY_JOURNAL_HPP
#define CRYPTOCHAT_HISTORY_JOURNAL_HPP

#include <QStringList>
#include "client/history_store.hpp"

namespace client {
    struct PendingHistory {
        QString path;
        QByteArray data;
        HistoryScope scope;
        HistoryEntry entry;
    };

    class HistoryJournal final {
    public:
        explicit HistoryJournal(QString directory);
        PendingHistory Put(const HistoryScope& scope, const HistoryEntry& entry);
        PendingHistory Read(const QString& path) const;
        QStringList Pending() const;
        void Commit(const PendingHistory& pending);

    private:
        QString directory_;
    };
}

#endif
