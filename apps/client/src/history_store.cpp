#include <QFile>
#include <QStandardPaths>
#include <QDir>
#include <QSqlQuery>
#include <QUuid>
#include <QVariant>
#include "client/history_store.hpp"
#include "client/history_journal.hpp"
#include "crypto/sha256.hpp"

namespace client {
    namespace {
        void Check(bool value) {
            if (!value) {
                throw std::runtime_error("history database operation failed");
            }
        }

        void Connect(QSqlDatabase& database) {
            if (database.isOpen()) {

                return;
            }
            static thread_local auto retry = std::chrono::steady_clock::time_point{};
            if (std::chrono::steady_clock::now() < retry) {
                throw std::runtime_error("history database is unavailable");
            }
            if (!database.open()) {
                retry = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                throw std::runtime_error("unable to connect to history database");
            }
            try {
                QSqlQuery query(database);
                Check(query.exec("SET statement_timeout = 5000"));
                Check(query.exec("SET lock_timeout = 5000"));
                Check(query.exec("CREATE TABLE IF NOT EXISTS client_history ("
                    "server TEXT NOT NULL, owner BIGINT NOT NULL, peer BIGINT NOT NULL, "
                    "session BYTEA NOT NULL CHECK(octet_length(session)=16), transfer BYTEA NOT NULL CHECK(octet_length(transfer)=16), "
                    "outgoing BOOLEAN NOT NULL, message BYTEA NOT NULL, name TEXT NOT NULL, content BYTEA, state TEXT NOT NULL, "
                    "created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY(server,owner,peer,session,transfer))"));
            } catch (...) {
                database.close();
                retry = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                throw;
            }
        }

        void ValidateScope(const HistoryScope& scope) {
            if (scope.server.isEmpty() || scope.owner <= 0 || scope.peer <= 0) {
                throw std::invalid_argument("invalid history scope");
            }
        }

        void Scope(QSqlQuery& query, const HistoryScope& scope) {
            query.bindValue(":server", scope.server);
            query.bindValue(":owner", scope.owner);
            query.bindValue(":peer", scope.peer);
        }

        void Identity(QSqlQuery& query, const HistoryEntry& entry) {
            if (entry.session.size() != 16 || entry.transfer.size() != 16) {
                throw std::invalid_argument("invalid history message");
            }
            query.bindValue(":session", entry.session);
            query.bindValue(":transfer", entry.transfer);
        }

        QString JournalDirectory(const QSqlDatabase& database) {
            const auto configured = qEnvironmentVariable("CHAT_HISTORY_JOURNAL");
            if (!configured.isEmpty()) {

                return configured;
            }
            const auto identity = (database.hostName() + '\n' + QString::number(database.port()) + '\n' +
                database.databaseName() + '\n' + database.userName()).toUtf8();
            crypto::Sha256Context hash;
            hash.Update(std::as_bytes(std::span(identity.constData(), static_cast<std::size_t>(identity.size()))));
            const auto digest = hash.Finalize();
            const auto name = QByteArray(reinterpret_cast<const char*>(digest.data()), digest.size()).toHex();

            return QDir(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation)).filePath("history-pending/" + QString::fromLatin1(name));
        }

        void Write(QSqlDatabase& database, const HistoryScope& scope, const HistoryEntry& entry) {
            Connect(database);
            QByteArray content;
            if (entry.file) {
                QFile file(entry.file->Path());
                Check(file.open(QIODevice::ReadOnly));
                Check(file.size() <= static_cast<qint64>(kMaxFileSize));
                content = file.readAll();
                if (content.isNull()) {
                    content = QByteArray("", 0);
                }
                Check(content.size() == file.size());
            }
            QSqlQuery query(database);
            if (!entry.has_content) {
                Check(query.prepare("UPDATE client_history SET state=:state WHERE server=:server AND owner=:owner AND peer=:peer "
                    "AND session=:session AND transfer=:transfer"));
                Scope(query, scope);
                Identity(query, entry);
                query.bindValue(":state", entry.state);
                Check(query.exec());

                return;
            }
            Check(query.prepare("INSERT INTO client_history(server,owner,peer,session,transfer,outgoing,message,name,content,state) "
                "VALUES(:server,:owner,:peer,:session,:transfer,:outgoing,:message,:name,:content,:state) "
                "ON CONFLICT(server,owner,peer,session,transfer) DO UPDATE SET message=excluded.message,name=excluded.name,content=excluded.content, "
                "state=CASE WHEN excluded.state='Sending' AND client_history.state<>'Sending' THEN client_history.state ELSE excluded.state END"));
            Scope(query, scope);
            Identity(query, entry);
            query.bindValue(":outgoing", entry.outgoing);
            query.bindValue(":message", entry.text.isNull() ? QByteArray("", 0) : entry.text.toUtf8());
            query.bindValue(":name", entry.name.isNull() ? QStringLiteral("") : entry.name);
            query.bindValue(":content", entry.file ? QVariant(content) : QVariant());
            query.bindValue(":state", entry.state);
            Check(query.exec());
        }
    }

    HistoryStore::HistoryStore() : worker_([this] { Run(); }) {}

    HistoryStore::~HistoryStore() {
        {
            std::lock_guard lock(mutex_);
            stopping_ = true;
        }
        ready_.notify_one();
        worker_.join();
    }

    void HistoryStore::Submit(std::function<void(QSqlDatabase&)> job) {
        {
            std::lock_guard lock(mutex_);
            if (jobs_.size() >= 128) {
                throw std::runtime_error("too many history operations");
            }
            jobs_.push(std::move(job));
        }
        ready_.notify_one();
    }

    void HistoryStore::Run() {
        const auto connection = QUuid::createUuid().toString();
        {
            auto database = QSqlDatabase::addDatabase("QPSQL", connection);
            database.setHostName(qEnvironmentVariable("CHAT_HISTORY_HOST", "127.0.0.1"));
            database.setPort(qEnvironmentVariableIntValue("CHAT_HISTORY_PORT") == 0 ? 5252 : qEnvironmentVariableIntValue("CHAT_HISTORY_PORT"));
            database.setDatabaseName(qEnvironmentVariable("CHAT_HISTORY_DATABASE", "cryptochat"));
            database.setUserName(qEnvironmentVariable("CHAT_HISTORY_USER", "cryptochat"));
            database.setPassword(qEnvironmentVariable("CHAT_HISTORY_PASSWORD", "local-development-only"));
            database.setConnectOptions("connect_timeout=2");
            auto retry = std::chrono::steady_clock::now();
            std::size_t next = 0;
            for (;;) {
                std::function<void(QSqlDatabase&)> job;
                {
                    std::unique_lock lock(mutex_);
                    ready_.wait_for(lock, std::chrono::milliseconds(100), [&] { return stopping_ || !jobs_.empty(); });
                    if (jobs_.empty() && stopping_) {
                        break;
                    }
                    if (!jobs_.empty()) {
                        job = std::move(jobs_.front());
                        jobs_.pop();
                    }
                }
                if (job) {
                    job(database);
                }
                if (std::chrono::steady_clock::now() >= retry) {
                    try {
                        HistoryJournal journal(JournalDirectory(database));
                        const auto files = journal.Pending();
                        if (files.isEmpty()) {
                            retry = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                        } else {
                            const auto pending = journal.Read(files.at(static_cast<qsizetype>(next++ % static_cast<std::size_t>(files.size()))));
                            Write(database, pending.scope, pending.entry);
                            journal.Commit(pending);
                        }
                    } catch (...) {
                        database.close();
                        retry = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                    }
                }
            }
            database.close();
        }
        QSqlDatabase::removeDatabase(connection);
    }

    std::future<void> HistoryStore::Save(HistoryScope scope, HistoryEntry entry) {
        ValidateScope(scope);
        if (entry.session.size() != 16 || entry.transfer.size() != 16 || entry.text.toUtf8().size() > kMaxTextSize || (!entry.has_content && entry.state == "Sending") ||
            (entry.state != "Sending" && entry.state != "Delivered" && entry.state != "Received" && entry.state != "Failed" && entry.state != "Cancelled")) {
            throw std::invalid_argument("invalid history message");
        }
        auto task = std::make_shared<std::packaged_task<void(QSqlDatabase&)>>([scope = std::move(scope), entry = std::move(entry)](QSqlDatabase& database) {
            HistoryJournal journal(JournalDirectory(database));
            const auto pending = journal.Put(scope, entry);
            try {
                Write(database, pending.scope, pending.entry);
                journal.Commit(pending);
            } catch (...) {
                database.close();
                throw std::runtime_error("history saved locally; database retry pending");
            }
        });
        auto result = task->get_future();
        Submit([task](QSqlDatabase& database) { (*task)(database); });

        return result;
    }

    std::future<std::vector<HistoryEntry>> HistoryStore::Load(HistoryScope scope) {
        ValidateScope(scope);
        auto task = std::make_shared<std::packaged_task<std::vector<HistoryEntry>(QSqlDatabase&)>>([scope = std::move(scope)](QSqlDatabase& database) {
            Connect(database);
            QSqlQuery query(database);
            Check(query.prepare("SELECT session,transfer,outgoing,message,name,state,created_at::text FROM client_history "
                "WHERE server=:server AND owner=:owner AND peer=:peer ORDER BY created_at DESC,session,transfer LIMIT 100"));
            Scope(query, scope);
            Check(query.exec());
            std::vector<HistoryEntry> entries;
            while (query.next()) {
                entries.push_back({query.value(0).toByteArray(), query.value(1).toByteArray(), query.value(2).toBool(),
                    QString::fromUtf8(query.value(3).toByteArray()), query.value(4).toString(), query.value(5).toString(), query.value(6).toString(), {}});
            }

            return entries;
        });
        auto result = task->get_future();
        Submit([task](QSqlDatabase& database) { (*task)(database); });

        return result;
    }

    std::future<std::shared_ptr<ChatFile>> HistoryStore::File(HistoryScope scope, HistoryEntry entry) {
        ValidateScope(scope);
        if (entry.session.size() != 16 || entry.transfer.size() != 16) {
            throw std::invalid_argument("invalid history message");
        }
        auto task = std::make_shared<std::packaged_task<std::shared_ptr<ChatFile>(QSqlDatabase&)>>([scope = std::move(scope), entry = std::move(entry)](QSqlDatabase& database) {
            Connect(database);
            QSqlQuery query(database);
            Check(query.prepare("SELECT name,content FROM client_history WHERE server=:server AND owner=:owner AND peer=:peer "
                "AND session=:session AND transfer=:transfer AND content IS NOT NULL"));
            Scope(query, scope);
            Identity(query, entry);
            Check(query.exec());
            Check(query.next());
            const auto bytes = query.value(1).toByteArray();
            Check(bytes.size() <= static_cast<qsizetype>(kMaxFileSize));
            auto file = std::make_shared<ChatFile>();
            file->name = query.value(0).toString();
            file->stream.write(bytes.constData(), bytes.size());
            file->stream.flush();
            Check(static_cast<bool>(file->stream));

            return file;
        });
        auto result = task->get_future();
        Submit([task](QSqlDatabase& database) { (*task)(database); });

        return result;
    }
}
