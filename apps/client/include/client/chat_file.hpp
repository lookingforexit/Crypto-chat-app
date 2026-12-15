#ifndef CRYPTOCHAT_CHAT_FILE_HPP
#define CRYPTOCHAT_CHAT_FILE_HPP

#include <QTemporaryDir>
#include <fstream>
#include <atomic>
#include <memory>

namespace client {
    inline constexpr std::uint64_t kMaxFileSize = 32u << 20;

    class ChatFile final {
    public:
        ChatFile();
        ~ChatFile();
        std::fstream stream;
        QString name;
        void Save(const QString& path);
        [[nodiscard]]
        QString Path() const;

    private:
        QTemporaryDir directory_;
    };

    std::shared_ptr<ChatFile> EncodeFile(const QString& path, const std::atomic_bool* cancel);
    std::shared_ptr<ChatFile> DecodeFile(std::istream& input, const std::atomic_bool* cancel);
}

#endif
