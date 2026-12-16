#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QSaveFile>
#include "client/history_journal.hpp"
#include "crypto/sha256.hpp"

namespace client {
    namespace {
        void Check(bool value) {
            if (!value) {
                throw std::runtime_error("unable to access history journal");
            }
        }

        QByteArray ReadBytes(const QString& path) {
            QFile input(path);
            Check(input.open(QIODevice::ReadOnly));
            Check(input.size() <= (48 << 20));
            const auto data = input.readAll();
            Check(data.size() == input.size());

            return data;
        }

        QJsonObject Object(const QByteArray& bytes) {
            QJsonParseError error;
            const auto document = QJsonDocument::fromJson(bytes, &error);
            Check(error.error == QJsonParseError::NoError && document.isObject());

            return document.object();
        }

        PendingHistory Decode(QString path, QByteArray bytes) {
            const auto data = Object(bytes);
            PendingHistory result;
            result.path = std::move(path);
            result.data = std::move(bytes);
            result.scope = {.server = data["server"].toString(), .owner = data["owner"].toString().toLongLong(), .peer = data["peer"].toString().toLongLong()};
            auto& entry = result.entry;
            entry.session = QByteArray::fromHex(data["session"].toString().toLatin1());
            entry.transfer = QByteArray::fromHex(data["transfer"].toString().toLatin1());
            entry.outgoing = data["outgoing"].toBool();
            entry.text = data["text"].toString();
            entry.name = data["name"].toString();
            entry.state = data["state"].toString();
            entry.has_content = data["has_content"].toBool();
            Check(!result.scope.server.isEmpty() && result.scope.owner > 0 && result.scope.peer > 0);
            Check(entry.session.size() == 16 && entry.transfer.size() == 16 && entry.text.toUtf8().size() <= kMaxTextSize);
            Check(entry.state == "Sending" || entry.state == "Delivered" || entry.state == "Received" || entry.state == "Failed" || entry.state == "Cancelled");
            if (data["has_file"].toBool()) {
                const auto content = QByteArray::fromBase64Encoding(data["content"].toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
                Check(static_cast<bool>(content) && content.decoded.size() <= static_cast<qsizetype>(kMaxFileSize));
                entry.file = std::make_shared<ChatFile>();
                entry.file->name = entry.name;
                entry.file->stream.write(content.decoded.constData(), content.decoded.size());
                entry.file->stream.flush();
                Check(static_cast<bool>(entry.file->stream));
            }

            return result;
        }
    }

    HistoryJournal::HistoryJournal(QString directory) : directory_(std::move(directory)) {
        Check(QDir().mkpath(directory_));
    }

    PendingHistory HistoryJournal::Put(const HistoryScope& scope, const HistoryEntry& entry) {
        QJsonObject identity;
        identity["server"] = scope.server;
        identity["owner"] = QString::number(scope.owner);
        identity["peer"] = QString::number(scope.peer);
        identity["session"] = QString::fromLatin1(entry.session.toHex());
        identity["transfer"] = QString::fromLatin1(entry.transfer.toHex());
        const auto bytes = QJsonDocument(identity).toJson(QJsonDocument::Compact);
        crypto::Sha256Context hash;
        hash.Update(std::as_bytes(std::span(bytes.constData(), static_cast<std::size_t>(bytes.size()))));
        const auto digest = hash.Finalize();
        const auto key = QByteArray(reinterpret_cast<const char*>(digest.data()), digest.size()).toHex();
        const auto path = QDir(directory_).filePath(QString::fromLatin1(key) + ".json");
        QLockFile lock(path + ".lock");
        Check(lock.tryLock(5000));
        auto data = QFile::exists(path) ? Object(ReadBytes(path)) : identity;
        if (entry.has_content) {
            data["outgoing"] = entry.outgoing;
            data["text"] = entry.text;
            data["name"] = entry.name;
            data["has_content"] = true;
            data["has_file"] = static_cast<bool>(entry.file);
            if (entry.file) {
                QFile input(entry.file->Path());
                Check(input.open(QIODevice::ReadOnly) && input.size() <= static_cast<qint64>(kMaxFileSize));
                const auto content = input.readAll();
                Check(content.size() == input.size());
                data["content"] = QString::fromLatin1(content.toBase64());
            }
        }
        if (entry.state != "Sending" || data["state"].toString().isEmpty() || data["state"] == "Sending") {
            data["state"] = entry.state;
        }
        const auto encoded = QJsonDocument(data).toJson(QJsonDocument::Compact);
        auto result = Decode(path, encoded);
        QSaveFile output(path);
        Check(output.open(QIODevice::WriteOnly));
        Check(output.write(encoded) == encoded.size());
        Check(output.commit());

        return result;
    }

    PendingHistory HistoryJournal::Read(const QString& path) const {
        return Decode(path, ReadBytes(path));
    }

    QStringList HistoryJournal::Pending() const {
        QStringList result;
        for (const auto& name : QDir(directory_).entryList({"*.json"}, QDir::Files, QDir::Name)) {
            result.push_back(QDir(directory_).filePath(name));
        }

        return result;
    }

    void HistoryJournal::Commit(const PendingHistory& pending) {
        QLockFile lock(pending.path + ".lock");
        Check(lock.tryLock(5000));
        if (QFile::exists(pending.path) && ReadBytes(pending.path) == pending.data) {
            Check(QFile::remove(pending.path));
        }
    }
}
