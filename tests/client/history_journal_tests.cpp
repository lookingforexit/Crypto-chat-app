#include <gtest/gtest.h>
#include <QFile>
#include <QTemporaryDir>
#include "client/history_journal.hpp"

namespace {
    client::HistoryEntry Entry() {
        client::HistoryEntry entry;
        entry.session = QByteArray(16, 's');
        entry.transfer = QByteArray(16, 't');
        entry.outgoing = true;
        entry.text = QString::fromUtf8(QByteArray("text\0value", 10));
        entry.state = "Sending";

        return entry;
    }
}

TEST(HistoryJournal, StatusUpdatePreservesPayloadAcrossRestart) {
    QTemporaryDir directory;
    const client::HistoryScope scope{"server", 1, 2};
    client::HistoryJournal journal(directory.path());
    auto entry = Entry();
    const auto initial = journal.Put(scope, entry);
    entry.has_content = false;
    entry.text.clear();
    entry.state = "Delivered";
    const auto updated = journal.Put(scope, entry);
    journal.Commit(initial);
    client::HistoryJournal reopened(directory.path());
    ASSERT_EQ(reopened.Pending().size(), 1);
    const auto restored = reopened.Read(updated.path);
    EXPECT_EQ(restored.entry.text.toUtf8(), QByteArray("text\0value", 10));
    EXPECT_EQ(restored.entry.state, "Delivered");
    EXPECT_TRUE(restored.entry.outgoing);
    EXPECT_TRUE(restored.entry.has_content);
    reopened.Commit(restored);
    EXPECT_TRUE(reopened.Pending().empty());
    EXPECT_NO_THROW(reopened.Commit(restored));
}

TEST(HistoryJournal, RetriedInitialSaveDoesNotDowngradeDelivery) {
    QTemporaryDir directory;
    client::HistoryJournal journal(directory.path());
    auto entry = Entry();
    entry.state = "Delivered";
    journal.Put({"server", 1, 2}, entry);
    entry.state = "Sending";
    EXPECT_EQ(journal.Put({"server", 1, 2}, entry).entry.state, "Delivered");
}

TEST(HistoryJournal, ScopeAndTransferSeparateRecords) {
    QTemporaryDir directory;
    client::HistoryJournal journal(directory.path());
    auto entry = Entry();
    journal.Put({"server", 1, 2}, entry);
    journal.Put({"other", 1, 2}, entry);
    journal.Put({"server", 3, 2}, entry);
    journal.Put({"server", 1, 3}, entry);
    entry.transfer[0] = 'x';
    journal.Put({"server", 1, 2}, entry);
    entry.session[0] = 'x';
    journal.Put({"server", 1, 2}, entry);
    EXPECT_EQ(journal.Pending().size(), 6);
}

TEST(HistoryJournal, BinaryAndEmptyFilesSurviveRestart) {
    for (const auto bytes : {QByteArray("\0\1\xff", 3), QByteArray("", 0)}) {
        QTemporaryDir directory;
        client::HistoryJournal journal(directory.path());
        auto entry = Entry();
        entry.name = "data.bin";
        entry.file = std::make_shared<client::ChatFile>();
        entry.file->stream.write(bytes.constData(), bytes.size());
        entry.file->stream.flush();
        auto pending = journal.Put({"server", 1, 2}, entry);
        entry.file.reset();
        pending.entry.file.reset();
        client::HistoryJournal reopened(directory.path());
        const auto restored = reopened.Read(pending.path);
        ASSERT_TRUE(restored.entry.file);
        QFile input(restored.entry.file->Path());
        ASSERT_TRUE(input.open(QIODevice::ReadOnly));
        EXPECT_EQ(input.readAll(), bytes);
        EXPECT_EQ(restored.entry.file->name, "data.bin");
    }
}

TEST(HistoryJournal, StatusWithoutInitialMessageHasNoPayload) {
    QTemporaryDir directory;
    client::HistoryJournal journal(directory.path());
    auto entry = Entry();
    entry.has_content = false;
    entry.state = "Failed";
    const auto restored = journal.Put({"server", 1, 2}, entry);
    EXPECT_FALSE(restored.entry.has_content);
    EXPECT_TRUE(restored.entry.text.isEmpty());
    EXPECT_FALSE(restored.entry.file);
}

TEST(HistoryJournal, InvalidRecordIsNotCommitted) {
    QTemporaryDir directory;
    client::HistoryJournal journal(directory.path());
    auto entry = Entry();
    entry.state = "invalid";
    EXPECT_THROW(journal.Put({"server", 1, 2}, entry), std::runtime_error);
    EXPECT_TRUE(journal.Pending().empty());
    QFile file(directory.filePath("broken.json"));
    ASSERT_TRUE(file.open(QIODevice::WriteOnly));
    file.write("{");
    file.close();
    EXPECT_THROW(journal.Read(file.fileName()), std::runtime_error);
    EXPECT_TRUE(QFile::exists(file.fileName()));
}
