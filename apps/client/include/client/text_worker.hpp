#ifndef CRYPTOCHAT_TEXT_WORKER_HPP
#define CRYPTOCHAT_TEXT_WORKER_HPP

#include <condition_variable>
#include <mutex>
#include <thread>
#include <variant>
#include "client/text_chat.hpp"

namespace client {
    class TextWorker final {
    public:
        TextWorker(std::shared_ptr<SecureChatSession> session, protocol::SessionID id);
        ~TextWorker();
        void Send(QByteArray text);
        void SendFile(QString path);
        void Handle(network::Message message);
        void Cancel();
        [[nodiscard]]
        TextUpdates TakeUpdates();

    private:
        void Run();
        void Submit(std::variant<QByteArray, QString, network::Message> command);

        std::shared_ptr<SecureChatSession> session_;
        TextChat chat_;
        std::mutex mutex_;
        std::condition_variable ready_;
        std::deque<std::variant<QByteArray, QString, network::Message>> commands_;
        TextUpdates updates_;
        std::atomic_bool cancel_{};
        bool failed_{};
        bool stopping_{};
        std::thread worker_;
    };
}

#endif
