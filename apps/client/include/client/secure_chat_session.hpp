#ifndef CRYPTOCHAT_SECURE_CHAT_SESSION_HPP
#define CRYPTOCHAT_SECURE_CHAT_SESSION_HPP

#include <map>
#include <memory>
#include <set>
#include <functional>

#include "client/file_transfer.hpp"
#include "protocol/control_message.hpp"
#include "protocol/key_exchange_session.hpp"

namespace client {
    using TransferProgress = std::function<void(std::uint64_t, std::uint64_t)>;

    class SecureChatSession final {
    public:
        SecureChatSession(
            protocol::Role role,
            protocol::SessionParams params,
            protocol::SessionID session_id,
            std::uint64_t max_ciphertext_size = 64u << 20
        );

        SecureChatSession(const SecureChatSession& other) = delete;
        SecureChatSession& operator=(const SecureChatSession& other) = delete;
        SecureChatSession(SecureChatSession&& other) = delete;
        SecureChatSession& operator=(SecureChatSession&& other) = delete;

        [[nodiscard]]
        std::vector<std::byte> CreateRequest();
        [[nodiscard]]
        std::vector<std::byte> AcceptRequest(std::span<const std::byte> data);
        void AcceptResponse(std::span<const std::byte> data);

        [[nodiscard]]
        protocol::ExchangeState State() const noexcept;
        [[nodiscard]]
        bool IsClosed() const noexcept;

        [[nodiscard]]
        std::vector<std::byte> PrepareTransfer(
            std::istream& input,
            std::iostream& ciphertext,
            const std::atomic_bool* cancel = nullptr,
            const TransferProgress& progress = {}
        );
        [[nodiscard]]
        std::optional<protocol::TransferChunk> NextChunk(
            const protocol::TransferID& id,
            const std::atomic_bool* cancel = nullptr
        );
        void FinishSending(const protocol::TransferID& id);
        void FinishReceiving(const protocol::TransferID& id);
        [[nodiscard]]
        std::vector<std::byte> CancelTransfer(const protocol::TransferID& id);

        [[nodiscard]]
        std::vector<protocol::ControlMessage> AcceptControl(std::span<const std::byte> data);
        [[nodiscard]]
        std::vector<std::byte> ResendControl(std::uint64_t sequence) const;
        [[nodiscard]]
        std::optional<std::uint64_t> MissingControlSequence() const noexcept;
        [[nodiscard]]
        std::optional<std::vector<std::byte>> CreateResendRequest();
        [[nodiscard]]
        std::vector<std::vector<std::byte>> TakeResentControls();

        void StartReceive(const protocol::TransferID& id, std::iostream& ciphertext);
        bool AcceptChunk(const protocol::TransferChunk& chunk, const std::atomic_bool* cancel = nullptr);
        [[nodiscard]]
        std::uint64_t ReceivedBytes(const protocol::TransferID& id) const;
        void DecryptTransfer(
            const protocol::TransferID& id,
            std::ostream& output,
            const std::atomic_bool* cancel = nullptr,
            const TransferProgress& progress = {}
        );

    private:
        struct IncomingTransfer {
            protocol::SecureMessage message;
            std::iostream* ciphertext{};
            std::unique_ptr<CiphertextReceiver> receiver;
            bool decrypted{};
        };

        void RequireOpen() const;
        void RequireReady() const;
        void Close();
        void HandleResendRequest(const protocol::ControlMessage& msg);
        void ValidateOffer(
            const protocol::SecureMessage& message,
            const std::set<protocol::TransferID>& incoming,
            const std::set<protocol::TransferID>& outgoing,
            std::optional<std::uint64_t> last_sequence
        ) const;
        void ApplyControl(const protocol::ControlMessage& msg);
        std::vector<std::byte> SendControl(const protocol::ControlPayload& payload);
        std::vector<std::byte> MakeIV() const;
        std::unique_ptr<crypto::cipher::SymmetricCipher> MakeCipher() const;

    private:
        protocol::SessionParams params_;
        protocol::SessionID session_id_;
        protocol::KeyExchangeSession exchange_;
        std::uint64_t max_ciphertext_size_;
        std::uint64_t next_message_{};
        std::uint64_t next_send_control_{};
        std::uint64_t next_receive_control_{};
        std::uint64_t next_resend_request_{};
        bool closed_{};
        std::optional<std::uint64_t> last_resend_request_;
        std::set<std::uint64_t> received_resend_requests_;
        std::vector<std::vector<std::byte>> resent_controls_;
        std::optional<std::uint64_t> last_received_message_;
        std::map<protocol::TransferID, std::unique_ptr<CiphertextReader>> outgoing_;
        std::map<protocol::TransferID, IncomingTransfer> incoming_;
        std::map<std::uint64_t, std::vector<std::byte>> sent_controls_;
        std::map<std::uint64_t, protocol::ControlMessage> pending_controls_;
    };
}

#endif
