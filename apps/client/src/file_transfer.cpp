#include "client/file_transfer.hpp"
#include "crypto/key_derivation.hpp"

#include <algorithm>
#include <array>
#include <limits>

namespace client {
    namespace {
        void CheckStop(const std::atomic_bool* cancel) {
            if (cancel != nullptr && cancel->load(std::memory_order_relaxed)) throw OperationCancelled();
        }

        void ValidateSize(std::uint64_t size) {
            if (size > static_cast<std::uint64_t>(std::numeric_limits<std::streamoff>::max())) {
                throw std::length_error("ciphertext exceeds stream offset range");
            }
        }

        void Rewind(std::istream& input) {
            input.clear();
            input.seekg(0, std::ios::beg);
            if (!input) throw std::runtime_error("unable to rewind ciphertext");
        }

        std::uint64_t StreamSize(std::istream& input) {
            input.clear();
            input.seekg(0, std::ios::end);
            const auto end = input.tellg();
            if (!input || end == std::streampos(-1)) {
                throw std::runtime_error("ciphertext stream is not seekable");
            }
            Rewind(input);
            return static_cast<std::uint64_t>(static_cast<std::streamoff>(end));
        }

        void ReadExact(std::istream& input, std::span<std::byte> data) {
            input.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
            if (!input || input.gcount() != static_cast<std::streamsize>(data.size())) {
                throw std::runtime_error("unable to read ciphertext bytes");
            }
        }

        std::array<std::byte, 32> ComputeTag(std::istream& input,
                                            const protocol::SecureMessageHeader& header,
                                            std::span<const std::byte> key,
                                            const std::atomic_bool* cancel) {
            CheckStop(cancel);
            if (key.size() != 32) throw std::invalid_argument("MAC key must contain 32 bytes");
            if (StreamSize(input) != header.ciphertext_size) {
                throw std::invalid_argument("ciphertext size does not match metadata");
            }
            crypto::HmacSha256Context mac(key);
            mac.Update(protocol::EncodeAuthenticatedHeader(header));
            std::array<std::byte, 64u << 10> buffer{};
            auto remaining = header.ciphertext_size;
            while (remaining != 0) {
                CheckStop(cancel);
                const auto size = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, buffer.size()));
                const auto bytes = std::span(buffer).first(size);
                ReadExact(input, bytes);
                mac.Update(bytes);
                remaining -= size;
            }
            CheckStop(cancel);
            Rewind(input);
            return mac.Finalize();
        }
    }

    CiphertextReader::CiphertextReader(std::istream& input,
                                       protocol::SecureMessageHeader header,
                                       std::span<const std::byte> mac_key,
                                       const std::atomic_bool* cancel)
        : input_(input), message_{std::move(header), {}} {
        CheckStop(cancel);
        message_.header.ciphertext_size = StreamSize(input_);
        ValidateSize(message_.header.ciphertext_size);
        message_.tag = ComputeTag(input_, message_.header, mac_key, cancel);
    }

    const protocol::SecureMessage& CiphertextReader::Message() const noexcept { return message_; }

    std::optional<protocol::TransferChunk> CiphertextReader::Next(const std::atomic_bool* cancel) {
        CheckStop(cancel);
        const auto size = message_.header.ciphertext_size;
        if (size == 0 && empty_sent_) return std::nullopt;
        if (size != 0 && offset_ == size) return std::nullopt;
        const auto count = static_cast<std::size_t>(
            std::min<std::uint64_t>(size - offset_, protocol::kMaxChunkDataSize));
        protocol::TransferChunk chunk{message_.header.transfer_id, size, offset_, {}};
        chunk.data.resize(count);
        // Seek by offset so a failed/cancelled read does not skip a fragment.
        Rewind(input_);
        input_.seekg(static_cast<std::streamoff>(offset_), std::ios::beg);
        if (!input_) throw std::runtime_error("unable to seek ciphertext");
        if (count != 0) ReadExact(input_, chunk.data);
        CheckStop(cancel);
        offset_ += count;
        empty_sent_ = size == 0;
        return chunk;
    }

    CiphertextReceiver::CiphertextReceiver(std::iostream& output,
                                           protocol::SecureMessage message,
                                           std::uint64_t max_ciphertext_size)
        : output_(output), message_(std::move(message)) {
        const auto size = message_.header.ciphertext_size;
        if (size > max_ciphertext_size) throw std::length_error("transfer exceeds receive limit");
        ValidateSize(size);
        (void)protocol::EncodeAuthenticatedHeader(message_.header);
        if (StreamSize(output_) != 0) throw std::invalid_argument("receive stream must be empty");
        const auto count = size == 0 ? 1 : (size - 1) / protocol::kMaxChunkDataSize + 1;
        if (count > received_.max_size()) throw std::length_error("too many transfer chunks");
        received_.resize(static_cast<std::size_t>(count));
    }

    bool CiphertextReceiver::Accept(const protocol::TransferChunk& chunk, const std::atomic_bool* cancel) {
        CheckStop(cancel);
        if (verified_) throw std::logic_error("transfer is already verified");
        if (io_failed_) throw std::logic_error("receive stream previously failed");
        protocol::ValidateTransferChunk(chunk);
        const auto& header = message_.header;
        if (chunk.transfer_id != header.transfer_id || chunk.total_size != header.ciphertext_size) {
            throw std::invalid_argument("fragment belongs to another transfer");
        }
        if (chunk.offset % protocol::kMaxChunkDataSize != 0) {
            throw std::invalid_argument("fragment offset is not aligned");
        }
        const auto expected = std::min<std::uint64_t>(
            header.ciphertext_size - chunk.offset, protocol::kMaxChunkDataSize);
        if (chunk.data.size() != expected) throw std::invalid_argument("invalid fragment size");
        const auto index = static_cast<std::size_t>(chunk.offset / protocol::kMaxChunkDataSize);
        try {
            if (received_[index]) {
                std::vector<std::byte> previous(chunk.data.size());
                output_.clear();
                output_.seekg(static_cast<std::streamoff>(chunk.offset), std::ios::beg);
                if (!output_) throw std::runtime_error("unable to seek received fragment");
                if (!previous.empty()) ReadExact(output_, previous);
                if (previous != chunk.data) throw std::invalid_argument("conflicting duplicate fragment");
                return false;
            }
            output_.clear();
            output_.seekp(static_cast<std::streamoff>(chunk.offset), std::ios::beg);
            if (!output_) throw std::runtime_error("unable to seek output ciphertext");
            if (!chunk.data.empty()) {
                output_.write(reinterpret_cast<const char*>(chunk.data.data()),
                              static_cast<std::streamsize>(chunk.data.size()));
            }
            output_.flush();
            if (!output_) throw std::runtime_error("unable to write ciphertext fragment");
        } catch (const std::runtime_error&) {
            io_failed_ = true;
            throw;
        }
        received_[index] = true;
        ++received_chunks_;
        received_bytes_ += chunk.data.size();
        return true;
    }

    std::uint64_t CiphertextReceiver::ReceivedBytes() const noexcept { return received_bytes_; }
    bool CiphertextReceiver::Complete() const noexcept { return received_chunks_ == received_.size(); }
    bool CiphertextReceiver::Verified() const noexcept { return verified_; }

    void CiphertextReceiver::Verify(std::span<const std::byte> mac_key, const std::atomic_bool* cancel) {
        CheckStop(cancel);
        if (io_failed_) throw std::logic_error("receive stream previously failed");
        if (!Complete()) throw std::logic_error("transfer has missing fragments");
        verified_ = false;
        const auto tag = ComputeTag(output_, message_.header, mac_key, cancel);
        unsigned difference = 0;
        for (std::size_t i = 0; i < tag.size(); ++i) {
            difference |= std::to_integer<unsigned>(tag[i] ^ message_.tag[i]);
        }
        if (difference != 0) throw std::invalid_argument("ciphertext authentication failed");
        verified_ = true;
    }
}
