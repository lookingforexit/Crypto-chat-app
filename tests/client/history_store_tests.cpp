#include <gtest/gtest.h>
#include <QCoreApplication>
#include <QUuid>
#include "client/history_store.hpp"

namespace {
    void Application() {
        static int argc = 1;
        static char name[] = "history-tests";
        static char* argv[] = {name, nullptr};
        static QCoreApplication application(argc, argv);
    }
}

TEST(HistoryStore, RejectsInvalidScopeAndIdentifiers) {
    Application();
    client::HistoryStore store;
    EXPECT_THROW(store.Load({}), std::invalid_argument);
    EXPECT_THROW(store.Load({"server", 0, 2}), std::invalid_argument);
    EXPECT_THROW(store.Load({"server", 1, -2}), std::invalid_argument);
    EXPECT_THROW(store.Save({"server", 1, 2}, {}), std::invalid_argument);
    EXPECT_THROW(store.File({"server", 1, 2}, {}), std::invalid_argument);
    client::HistoryEntry entry;
    entry.session = QByteArray(16, 's');
    entry.transfer = QByteArray(16, 't');
    entry.state = "unknown";
    EXPECT_THROW(store.Save({"server", 1, 2}, entry), std::invalid_argument);
    entry.state = "Sending";
    entry.text = QString(client::kMaxTextSize + 1, 'a');
    EXPECT_THROW(store.Save({"server", 1, 2}, entry), std::invalid_argument);
}

TEST(HistoryStore, PostgreSqlRoundTripAndAccountIsolation) {
    if (qEnvironmentVariable("CHAT_HISTORY_TEST") != "1") {
        GTEST_SKIP() << "Set CHAT_HISTORY_TEST=1 with a test PostgreSQL database";
    }
    Application();
    client::HistoryStore store;
    const client::HistoryScope scope{QUuid::createUuid().toString(), 1, 2};
    client::HistoryEntry entry;
    entry.session = QByteArray(16, 's');
    entry.transfer = QByteArray(16, 't');
    entry.outgoing = true;
    entry.text = QString::fromUtf8(QByteArray("text\0value", 10));
    entry.state = "Sending";
    store.Save(scope, entry).get();
    entry.state = "Delivered";
    entry.has_content = false;
    entry.text.clear();
    store.Save(scope, entry).get();
    const auto entries = store.Load(scope).get();
    ASSERT_EQ(entries.size(), 1);
    EXPECT_EQ(entries[0].state, QStringLiteral("Delivered"));
    EXPECT_EQ(entries[0].text.toUtf8(), QByteArray("text\0value", 10));
    EXPECT_TRUE(store.Load({scope.server, 3, 2}).get().empty());
    EXPECT_TRUE(store.Load({scope.server, 1, 3}).get().empty());
    EXPECT_TRUE(store.Load({scope.server + "other", 1, 2}).get().empty());
    entry.has_content = true;
    entry.transfer = QByteArray(16, 'f');
    entry.state = "Received";
    entry.file = std::make_shared<client::ChatFile>();
    entry.name = "data.bin";
    entry.file->stream.write("\0\1\0", 3);
    entry.file->stream.flush();
    store.Save(scope, entry).get();
    const auto file = store.File(scope, entry).get();
    file->stream.seekg(0);
    const std::string bytes{std::istreambuf_iterator<char>(file->stream), {}};
    EXPECT_EQ(bytes, std::string("\0\1\0", 3));
    EXPECT_THROW(store.File({scope.server, 3, 2}, entry).get(), std::runtime_error);
    {
        client::HistoryStore reopened;
        const auto restored = reopened.Load(scope).get();
        EXPECT_EQ(restored.size(), 2);
        const auto restored_file = reopened.File(scope, entry).get();
        restored_file->stream.seekg(0);
        const std::string restored_bytes{std::istreambuf_iterator<char>(restored_file->stream), {}};
        EXPECT_EQ(restored_bytes, bytes);
    }
    entry.transfer = QByteArray(16, 'e');
    entry.file = std::make_shared<client::ChatFile>();
    store.Save(scope, entry).get();
    EXPECT_EQ(store.File(scope, entry).get()->stream.peek(), std::char_traits<char>::eof());
}
