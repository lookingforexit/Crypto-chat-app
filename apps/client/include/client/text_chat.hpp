#ifndef CRYPTOCHAT_TEXT_CHAT_HPP
#define CRYPTOCHAT_TEXT_CHAT_HPP

#include <chrono>
#include <deque>
#include <sstream>
#include "client/chat_file.hpp"
#include "client/secure_chat_session.hpp"
#include "network/session_message.hpp"

namespace client {
    inline constexpr qsizetype kMaxTextSize = 64 << 10;

    enum class TextState { Sending, Receiving, WaitingReceipt, Delivered, Received, Cancelled, Failed };

    struct TextEvent {
        protocol::TransferID id{};
        TextState state{};
        bool outgoing{};
        QByteArray text{};
        std::uint64_t done{};
        std::uint64_t total{};
        std::shared_ptr<ChatFile> file{};
        std::string error{};
    };

    struct CryptoProgress {
        std::uint64_t done{};
        std::uint64_t total{};
    };

    struct TextUpdates {
        std::vector<network::Message> messages;
        std::vector<TextEvent> events;
        std::string error;
        std::optional<CryptoProgress> encryption;
        std::optional<CryptoProgress> decryption;
    };

    [[nodiscard]]
    QByteArray EncodeText(QByteArrayView text);
    [[nodiscard]]
    QByteArray DecodeText(QByteArrayView data);

    class TextChat final {
    public:
        TextChat(SecureChatSession& session, protocol::SessionID id,
                 std::function<void(bool, std::uint64_t, std::uint64_t)> progress = {});
        void Send(const QByteArray& text, const std::atomic_bool* cancel = nullptr);
        void SendFile(const QString& path, const std::atomic_bool* cancel = nullptr);
        void Handle(const network::Message& message, const std::atomic_bool* cancel = nullptr);
        void CancelAll();
        void Tick(std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());
        [[nodiscard]]
        TextUpdates TakeUpdates();
        [[nodiscard]]
        bool Sending() const;

    private:
        struct Outgoing {
            protocol::TransferID id{};
            std::shared_ptr<ChatFile> stream;
            std::uint64_t total{};
            std::uint64_t published{};
            std::optional<protocol::TransferChunk> pending;
            bool receipt{};
            std::chrono::steady_clock::time_point deadline;
        };
        struct Incoming {
            std::shared_ptr<ChatFile> stream;
            std::uint64_t total{};
            std::chrono::steady_clock::time_point deadline;
        };
        struct Finished {
            protocol::TransferID id{};
            bool received{};
        };

        void Control(const std::vector<std::byte>& data);
        void Next();
        void CompleteSending();
        void Receive(const network::ChunkDelivery& delivery, const std::atomic_bool* cancel);
        void Cancel(const protocol::TransferID& id, TextState state);
        void Remember(const protocol::TransferID& id, bool received);
        void Receipt(const protocol::TransferID& id);

        SecureChatSession& session_;
        protocol::SessionID id_;
        std::optional<Outgoing> outgoing_;
        std::map<protocol::TransferID, Incoming> incoming_;
        std::deque<Finished> finished_;
        TextUpdates updates_;
        std::function<void(bool, std::uint64_t, std::uint64_t)> progress_;
    };
}

#endif
