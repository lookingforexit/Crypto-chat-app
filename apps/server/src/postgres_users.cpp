#include <QCoreApplication>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <queue>
#include <span>
#include <stdexcept>
#include <thread>
#include "server/password.hpp"
#include "server/postgres_users.hpp"

namespace server {
    namespace {
        QString Text(const std::string& value) {
            return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size()));
        }

        QByteArray Bytes(std::span<const std::byte> bytes) {
            return {reinterpret_cast<const char*>(bytes.data()), static_cast<qsizetype>(bytes.size())};
        }

        void Check(bool success) {
            if (!success) {
                throw std::runtime_error("database operation failed");
            }
        }

        class Connection final {
        public:
            explicit Connection(PostgresSettings settings) : settings_(std::move(settings)) {}
            ~Connection() { Disconnect(); }

            void Connect() {
                if (database_.isValid()) {
                    throw std::logic_error("database already connected");
                }
                if (QCoreApplication::instance() == nullptr) {
                    throw std::logic_error("Qt application wasnt created");
                }
                if (!QSqlDatabase::isDriverAvailable(QStringLiteral("QPSQL"))) {
                    throw std::runtime_error("PostgreSQL driver wasnt found");
                }

                static std::atomic_uint64_t next_id{1};
                name_ = QStringLiteral("cryptochat-users-") + QString::number(static_cast<qulonglong>(next_id.fetch_add(1)));
                database_ = QSqlDatabase::addDatabase(QStringLiteral("QPSQL"), name_);
                database_.setHostName(Text(settings_.host));
                database_.setPort(settings_.port);
                database_.setDatabaseName(Text(settings_.database));
                database_.setUserName(Text(settings_.user));
                database_.setPassword(Text(settings_.password));
                database_.setConnectOptions(QStringLiteral("connect_timeout=5"));

                try {
                    Check(database_.open());
                    QSqlQuery query(database_);
                    Check(query.exec(QStringLiteral("SET statement_timeout = 5000")));
                    Check(query.exec(QStringLiteral("SET lock_timeout = 5000")));
                    Check(query.exec(QStringLiteral("SELECT id, login, salt, password_hash FROM users LIMIT 0")));
                } catch (...) {
                    Disconnect();
                    throw;
                }
            }

            void Disconnect() {
                if (!name_.isEmpty()) {
                    database_.close();
                    database_ = QSqlDatabase{};
                    QSqlDatabase::removeDatabase(name_);
                    name_.clear();
                }
            }

            void RequireConnected() const {
                if (!database_.isOpen()) {
                    throw std::logic_error("database wasnt connected");
                }
            }

            std::optional<User> Register(const std::string& login, const std::string& password) {
                RequireConnected();
                const auto [salt, digest] = HashPassword(password);
                QSqlQuery query(database_);
                Check(query.prepare(QStringLiteral(
                    "INSERT INTO users (login, salt, password_hash) VALUES (:login, :salt, :hash) "
                    "ON CONFLICT (login) DO NOTHING RETURNING id, login")));
                query.bindValue(QStringLiteral(":login"), Text(login));
                query.bindValue(QStringLiteral(":salt"), Bytes(salt));
                query.bindValue(QStringLiteral(":hash"), Bytes(digest));
                Check(query.exec());
                if (!query.next()) {
                    Check(!query.lastError().isValid());

                    return std::nullopt;
                }

                return ReadUser(query);
            }

            std::optional<User> Authenticate(const std::string& login, const std::string& password) {
                RequireConnected();
                QSqlQuery query(database_);
                Check(query.prepare(QStringLiteral("SELECT id, login, salt, password_hash FROM users WHERE login = :login")));
                query.bindValue(QStringLiteral(":login"), Text(login));
                Check(query.exec());
                PasswordHash hash;
                std::optional<User> user;
                if (query.next()) {
                    user = ReadUser(query);
                    const auto salt = query.value(2).toByteArray();
                    const auto digest = query.value(3).toByteArray();
                    if (salt.size() != static_cast<qsizetype>(hash.salt.size()) ||
                        digest.size() != static_cast<qsizetype>(hash.digest.size())) {
                        throw std::runtime_error("invalid stored password");
                    }
                    std::ranges::copy(std::as_bytes(std::span(salt.constData(), hash.salt.size())), hash.salt.begin());
                    std::ranges::copy(std::as_bytes(std::span(digest.constData(), hash.digest.size())), hash.digest.begin());
                } else {
                    Check(!query.lastError().isValid());
                }
                query.finish();
                if (!VerifyPassword(password, hash)) {

                    return std::nullopt;
                }

                return user;
            }

            bool IsContact(UserID user, UserID peer) {
                RequireConnected();
                QSqlQuery query(database_);
                Check(query.prepare(QStringLiteral(
                    "SELECT 1 FROM contacts WHERE low_id = :low AND high_id = :high AND accepted = TRUE")));
                query.bindValue(QStringLiteral(":low"), static_cast<qlonglong>(std::min(user, peer)));
                query.bindValue(QStringLiteral(":high"), static_cast<qlonglong>(std::max(user, peer)));
                Check(query.exec());
                const bool found = query.next();
                Check(!query.lastError().isValid());

                return found;
            }

            network::ContactReply Contacts(UserID user, const network::ContactRequest& request) {
                RequireConnected();
                network::ContactReply reply{request.action};
                QSqlQuery query(database_);
                if (request.action == network::ContactAction::List) {
                    Check(query.prepare(QStringLiteral(
                        "SELECT u.id, u.login, c.accepted, c.requested_by FROM contacts c "
                        "JOIN users u ON u.id = CASE WHEN c.low_id = :user THEN c.high_id ELSE c.low_id END "
                        "WHERE (c.low_id = :user OR c.high_id = :user) AND u.id > :after "
                        "ORDER BY u.id LIMIT 101")));
                    query.bindValue(QStringLiteral(":user"), static_cast<qlonglong>(user));
                    query.bindValue(QStringLiteral(":after"), static_cast<qlonglong>(request.after));
                    Check(query.exec());
                    while (query.next()) {
                        if (reply.contacts.size() == network::kContactPageSize) {
                            reply.more = true;
                            break;
                        }
                        const auto peer = ReadUser(query);
                        const auto state = query.value(2).toBool() ? network::ContactState::Accepted
                            : query.value(3).toLongLong() == user ? network::ContactState::Outgoing : network::ContactState::Incoming;
                        reply.contacts.push_back({peer.id, peer.login, state});
                    }
                    Check(!query.lastError().isValid());

                    return reply;
                }

                Check(query.prepare(QStringLiteral("SELECT id, login FROM users WHERE login = :login")));
                query.bindValue(QStringLiteral(":login"), Text(request.login));
                Check(query.exec());
                if (!query.next()) {
                    Check(!query.lastError().isValid());
                    reply.status = network::ContactStatus::NotFound;

                    return reply;
                }
                const auto peer = ReadUser(query).id;
                query.finish();
                if (peer == user) {
                    reply.status = network::ContactStatus::Self;

                    return reply;
                }
                QString sql;
                switch (request.action) {
                    case network::ContactAction::Request:
                        sql = QStringLiteral(
                            "INSERT INTO contacts (low_id, high_id, requested_by) VALUES (:low, :high, :user) "
                            "ON CONFLICT (low_id, high_id) DO NOTHING RETURNING low_id");
                        break;
                    case network::ContactAction::Accept:
                        sql = QStringLiteral(
                            "UPDATE contacts SET accepted = TRUE WHERE low_id = :low AND high_id = :high "
                            "AND accepted = FALSE AND requested_by <> :user RETURNING low_id");
                        break;
                    case network::ContactAction::Reject:
                        sql = QStringLiteral(
                            "DELETE FROM contacts WHERE low_id = :low AND high_id = :high "
                            "AND accepted = FALSE AND requested_by <> :user RETURNING low_id");
                        break;
                    case network::ContactAction::Remove:
                        sql = QStringLiteral(
                            "DELETE FROM contacts WHERE low_id = :low AND high_id = :high "
                            "AND accepted = TRUE RETURNING low_id");
                        break;
                    default:
                        throw std::invalid_argument("invalid contact action");
                }
                Check(query.prepare(sql));
                query.bindValue(QStringLiteral(":low"), static_cast<qlonglong>(std::min(user, peer)));
                query.bindValue(QStringLiteral(":high"), static_cast<qlonglong>(std::max(user, peer)));
                if (request.action != network::ContactAction::Remove) {
                    query.bindValue(QStringLiteral(":user"), static_cast<qlonglong>(user));
                }
                Check(query.exec());
                if (!query.next()) {
                    Check(!query.lastError().isValid());
                    reply.status = network::ContactStatus::Conflict;
                }

                return reply;
            }

        private:
            static User ReadUser(const QSqlQuery& query) {
                bool valid = false;
                const auto id = query.value(0).toLongLong(&valid);
                const auto login = query.value(1).toString().toUtf8();
                if (!valid || id <= 0) {
                    throw std::runtime_error("invalid stored user");
                }

                return {.id = id, .login = std::string(login.constData(), login.size())};
            }

            PostgresSettings settings_;
            QString name_;
            QSqlDatabase database_;
        };
    }

    class PostgresUsers::Impl {
    public:
        explicit Impl(PostgresSettings settings)
            : worker_([this, settings = std::move(settings)]() mutable { Run(std::move(settings)); }) {}

        ~Impl() {
            {
                std::lock_guard lock(mutex_);
                stopping_ = true;
                tasks_ = {};
            }
            ready_.notify_one();
            worker_.join();
        }

        template<class Function>
        auto Submit(Function function) {
            using Result = std::invoke_result_t<Function, Connection&>;
            auto task = std::make_shared<std::packaged_task<Result(Connection&)>>(std::move(function));
            auto future = task->get_future();
            {
                std::lock_guard lock(mutex_);
                if (tasks_.size() >= 16) {
                    throw std::length_error("too many database requests");
                }
                tasks_.push([task](Connection& connection) { (*task)(connection); });
            }
            ready_.notify_one();

            return future;
        }

    private:
        void Run(PostgresSettings settings) {
            Connection connection(std::move(settings));
            for (;;) {
                std::function<void(Connection&)> task;
                {
                    std::unique_lock lock(mutex_);
                    ready_.wait(lock, [this] { return stopping_ || !tasks_.empty(); });
                    if (stopping_) {

                        return;
                    }
                    task = std::move(tasks_.front());
                    tasks_.pop();
                }
                task(connection);
            }
        }

        std::mutex mutex_;
        std::condition_variable ready_;
        std::queue<std::function<void(Connection&)>> tasks_;
        bool stopping_{};
        std::thread worker_;
    };

    PostgresUsers::PostgresUsers(PostgresSettings settings) {
        for (const auto* value : {&settings.host, &settings.database, &settings.user, &settings.password}) {
            if (value->empty() || value->size() > 1024 || value->find('\0') != std::string::npos) {
                throw std::invalid_argument("invalid database settings");
            }
        }
        if (settings.port == 0) {
            throw std::invalid_argument("invalid database port");
        }
        impl_ = std::make_unique<Impl>(std::move(settings));
    }

    PostgresUsers::~PostgresUsers() = default;

    std::future<void> PostgresUsers::Connect() {
        return impl_->Submit([](Connection& connection) { connection.Connect(); });
    }

    std::future<void> PostgresUsers::Disconnect() {
        return impl_->Submit([](Connection& connection) { connection.Disconnect(); });
    }

    std::future<std::optional<User>> PostgresUsers::Register(std::string login, std::string password) {
        login = NormalizeLogin(login);
        ValidatePassword(password);

        return impl_->Submit([login = std::move(login), password = std::move(password)](Connection& connection) {
            return connection.Register(login, password);
        });
    }

    std::future<std::optional<User>> PostgresUsers::Authenticate(std::string login, std::string password) {
        login = NormalizeLogin(login);
        ValidatePassword(password);

        return impl_->Submit([login = std::move(login), password = std::move(password)](Connection& connection) {
            return connection.Authenticate(login, password);
        });
    }
    std::future<network::ContactReply> PostgresUsers::Contacts(UserID user, network::ContactRequest request) {
        if (user <= 0) {
            throw std::invalid_argument("invalid contact user");
        }
        (void)network::EncodeContactRequest(request);
        if (request.action != network::ContactAction::List) {
            request.login = NormalizeLogin(request.login);
        }

        return impl_->Submit([user, request = std::move(request)](Connection& connection) {
            return connection.Contacts(user, request);
        });
    }

    std::future<bool> PostgresUsers::IsContact(UserID user, UserID peer) {
        if (user <= 0 || peer <= 0 || user == peer) {
            throw std::invalid_argument("invalid contact users");
        }

        return impl_->Submit([user, peer](Connection& connection) {
            return connection.IsContact(user, peer);
        });
    }

}
