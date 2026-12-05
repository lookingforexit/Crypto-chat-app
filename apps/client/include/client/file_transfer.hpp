#ifndef CRYPTOCHAT_FILE_TRANSFER_HPP
#define CRYPTOCHAT_FILE_TRANSFER_HPP

#include "protocol/secure_message.hpp"

#include <istream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <atomic>
#include <vector>

namespace client {
    class OperationCancelled final : public std::runtime_error {
    public:
        OperationCancelled() : std::runtime_error("operation cancelled") {}
    };

    // Streams belong to the caller and must outlive these objects. Use binary,
    // seekable streams, exclusively, from one worker thread. Input must remain
    // unchanged until sending completes. No encryption or networking here.
    // Optional cancel flag must outlive the call; checked between I/O operations.
    class CiphertextReader final {
    public:
        CiphertextReader(std::istream& input,
                         protocol::SecureMessageHeader header,
                         std::span<const std::byte> mac_key,
                         const std::atomic_bool* cancel = nullptr);
        CiphertextReader(const CiphertextReader&) = delete;
        CiphertextReader& operator=(const CiphertextReader&) = delete;

        [[nodiscard]] const protocol::SecureMessage& Message() const noexcept;
        [[nodiscard]] std::optional<protocol::TransferChunk> Next(const std::atomic_bool* cancel = nullptr);

    private:
        std::istream& input_;
        protocol::SecureMessage message_;
        std::uint64_t offset_{};
        bool empty_sent_{};
    };

    class CiphertextReceiver final {
    public:
        // Output must be an empty binary read/write stream (not append mode).
        // Caller validates session/sequence/IV policy and supplies a size limit.
        // Partial output remains owned by the caller, including on cancellation.
        CiphertextReceiver(std::iostream& output,
                           protocol::SecureMessage message,
                           std::uint64_t max_ciphertext_size);
        CiphertextReceiver(const CiphertextReceiver&) = delete;
        CiphertextReceiver& operator=(const CiphertextReceiver&) = delete;

        // Fixed-size chunks except the last. Identical duplicates return false;
        // conflicting duplicates and malformed chunks throw without marking them.
        bool Accept(const protocol::TransferChunk& chunk, const std::atomic_bool* cancel = nullptr);
        [[nodiscard]] std::uint64_t ReceivedBytes() const noexcept;
        [[nodiscard]] bool Complete() const noexcept;
        [[nodiscard]] bool Verified() const noexcept;

        // Call only after Complete(). Plaintext must not be released before this
        // succeeds. The caller must not alter output between verification/decrypt.
        void Verify(std::span<const std::byte> mac_key, const std::atomic_bool* cancel = nullptr);

    private:
        std::iostream& output_;
        protocol::SecureMessage message_;
        std::vector<bool> received_;
        std::uint64_t received_bytes_{};
        std::size_t received_chunks_{};
        bool verified_{};
        bool io_failed_{};
    };
}

#endif // CRYPTOCHAT_FILE_TRANSFER_HPP
