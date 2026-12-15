#include <QSaveFile>
#include <QStringDecoder>
#include <QtEndian>
#include <array>
#include "client/chat_file.hpp"
#include "client/file_transfer.hpp"

namespace client {
    namespace {
        void Check(const std::atomic_bool* cancel) {
            if (cancel && cancel->load()) {
                throw OperationCancelled();
            }
        }

        void ValidateName(const QByteArray& name) {
            QStringDecoder decoder(QStringDecoder::Utf8, QStringConverter::Flag::Stateless);
            const QString decoded = decoder(name);
            if (name.isEmpty() || name.size() > 255 || decoder.hasError() || decoded == "." || decoded == ".." ||
                decoded.contains('/') || decoded.contains('\\') || decoded.contains(QChar(0))) {
                throw std::invalid_argument("invalid file name");
            }
            for (const auto character : decoded) {
                if (character.category() == QChar::Other_Control) {
                    throw std::invalid_argument("invalid file name");
                }
            }
        }

        void Copy(std::istream& input, std::ostream& output, std::uint64_t size, const std::atomic_bool* cancel) {
            std::array<char, 64 << 10> buffer{};
            while (size != 0) {
                Check(cancel);
                const auto count = static_cast<std::streamsize>(std::min<std::uint64_t>(size, buffer.size()));
                if (!input.read(buffer.data(), count) || !output.write(buffer.data(), count)) {
                    throw std::runtime_error("unable to copy file");
                }
                size -= static_cast<std::uint64_t>(count);
            }
            Check(cancel);
        }
    }

    ChatFile::ChatFile() {
        if (!directory_.isValid()) {
            throw std::runtime_error("unable to create temporary directory");
        }
        const auto path = QFile::encodeName(directory_.filePath("data"));
        stream.open(path.constData(), std::ios::in | std::ios::out | std::ios::binary | std::ios::trunc);
        if (!stream) {
            throw std::runtime_error("unable to open temporary file");
        }
    }

    ChatFile::~ChatFile() {
        stream.close();
    }

    QString ChatFile::Path() const {
        return directory_.filePath("data");
    }

    void ChatFile::Save(const QString& path) {
        QSaveFile output(path);
        if (!output.open(QIODevice::WriteOnly)) {
            throw std::runtime_error("unable to save file");
        }
        stream.clear();
        stream.seekg(0);
        std::array<char, 64 << 10> buffer{};
        while (stream.read(buffer.data(), buffer.size()) || stream.gcount() != 0) {
            if (output.write(buffer.data(), stream.gcount()) != stream.gcount()) {
                throw std::runtime_error("unable to save file");
            }
        }
        if (!stream.eof() || !output.commit()) {
            throw std::runtime_error("unable to save file");
        }
    }

    std::shared_ptr<ChatFile> EncodeFile(const QString& path, const std::atomic_bool* cancel) {
        const auto name = QFileInfo(path).fileName().toUtf8();
        ValidateName(name);
        if (!QFileInfo(path).isFile()) {
            throw std::invalid_argument("invalid file path");
        }
        const auto encoded = QFile::encodeName(path);
        std::ifstream input(encoded.constData(), std::ios::binary | std::ios::ate);
        const auto end = input.tellg();
        if (end < 0 || static_cast<std::uint64_t>(end) > kMaxFileSize) {
            throw std::length_error("file is too big or unreadable");
        }
        input.seekg(0);
        auto result = std::make_shared<ChatFile>();
        result->name = QString::fromUtf8(name);
        std::array<char, 11> header{};
        header[0] = 1;
        qToBigEndian<quint16>(static_cast<quint16>(name.size()), header.data() + 1);
        qToBigEndian<quint64>(static_cast<quint64>(end), header.data() + 3);
        result->stream.write(header.data(), header.size());
        result->stream.write(name.constData(), name.size());
        Copy(input, result->stream, static_cast<std::uint64_t>(end), cancel);
        result->stream.put(1);
        result->stream.seekg(0);
        if (!result->stream) {
            throw std::runtime_error("unable to prepare file");
        }

        return result;
    }

    std::shared_ptr<ChatFile> DecodeFile(std::istream& input, const std::atomic_bool* cancel) {
        std::array<char, 11> header{};
        if (!input.read(header.data(), header.size()) || header[0] != 1) {
            throw std::invalid_argument("invalid file payload");
        }
        const auto length = qFromBigEndian<quint16>(header.data() + 1);
        const auto size = qFromBigEndian<quint64>(header.data() + 3);
        if (length == 0 || length > 255 || size > kMaxFileSize) {
            throw std::invalid_argument("invalid file size");
        }
        QByteArray name(length, '\0');
        if (!input.read(name.data(), length)) {
            throw std::invalid_argument("invalid file name");
        }
        ValidateName(name);
        auto result = std::make_shared<ChatFile>();
        result->name = QString::fromUtf8(name);
        Copy(input, result->stream, size, cancel);
        if (input.get() != 1 || input.peek() != std::char_traits<char>::eof()) {
            throw std::invalid_argument("invalid file payload");
        }
        result->stream.flush();
        if (!result->stream) {
            throw std::runtime_error("unable to receive file");
        }

        return result;
    }
}
