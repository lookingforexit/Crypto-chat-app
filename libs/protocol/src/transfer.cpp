#include "protocol/transfer.hpp"

#include <algorithm>
#include <stdexcept>

namespace protocol {
    namespace {
        inline constexpr std::size_t kHeaderSize = TransferID{}.size() + 2 * sizeof(std::uint64_t);

        void AppendUint64(std::vector<std::byte>& output, std::uint64_t value) {
            for (std::size_t i = sizeof(value); i > 0; --i) {
                const auto shift = (i - 1) << 3;

                output.push_back(static_cast<std::byte>((value >> shift) & 0xFF));
            }
        }

        std::uint64_t ReadUint64(std::span<const std::byte> bytes) {
            std::uint64_t value = 0;

            for (const auto byte : bytes) {
                value = (value << 8) | std::to_integer<std::uint64_t>(byte);
            }

            return value;
        }

        void ValidateChunkBounds(
            std::uint64_t total_size,
            std::uint64_t offset,
            std::size_t data_size
        ) {
            if (data_size > kMaxChunkDataSize) {
                throw std::invalid_argument(
                    "transfer chunk is too big"
                );
            }

            if (offset > total_size) {
                throw std::invalid_argument("transfer chunk offset bigger total size");
            }

            const auto size = data_size;
            if (size > total_size - offset) {
                throw std::invalid_argument("transfer chunk bigger total size");
            }

            if (total_size != 0 && data_size == 0) {
                throw std::invalid_argument("not empty transfer has empty chunk");
            }
        }

    }

    void ValidateTransferChunk(const TransferChunk& chunk) {
        ValidateChunkBounds(chunk.total_size, chunk.offset, chunk.data.size());
    }

    std::vector<std::byte> EncodeTransferChunk(const TransferChunk& chunk) {
        ValidateTransferChunk(chunk);

        std::vector<std::byte> result;
        result.reserve(kHeaderSize + chunk.data.size());

        result.insert(result.end(), chunk.transfer_id.begin(), chunk.transfer_id.end());

        AppendUint64(result, chunk.total_size);
        AppendUint64(result, chunk.offset);

        result.insert(result.end(), chunk.data.begin(), chunk.data.end());

        return result;
    }

    TransferChunk DecodeTransferChunk(std::span<const std::byte> bytes) {
        if (bytes.size() < kHeaderSize) {
            throw std::invalid_argument("invalid transfer chunk header");
        }

        if (bytes.size() > kHeaderSize + kMaxChunkDataSize) {
            throw std::invalid_argument("encoded transfer chunk is too big");
        }

        TransferChunk chunk{};

        std::copy_n(bytes.begin(), chunk.transfer_id.size(), chunk.transfer_id.begin());

        std::size_t position = chunk.transfer_id.size();

        chunk.total_size = ReadUint64(bytes.subspan(position, sizeof(std::uint64_t)));

        position += sizeof(std::uint64_t);

        chunk.offset = ReadUint64(bytes.subspan(position, sizeof(std::uint64_t)));

        position += sizeof(std::uint64_t);

        const auto payload = bytes.subspan(position);

        ValidateChunkBounds(chunk.total_size, chunk.offset, payload.size());

        chunk.data.assign(payload.begin(), payload.end());

        return chunk;
    }
}