#ifndef CRYPTOCHAT_TRANSFER_HPP
#define CRYPTOCHAT_TRANSFER_HPP

#include <span>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace protocol {
    using TransferID = std::array<std::byte, 16>;

    inline constexpr std::size_t kMaxChunkDataSize = 1 << 10;

    struct TransferChunk {
        TransferID transfer_id{};
        std::uint64_t total_size{};
        std::uint64_t offset{};
        std::vector<std::byte> data;
    };

    void ValidateTransferChunk(const TransferChunk& chunk);

    [[nodiscard]]
    std::vector<std::byte> EncodeTransferChunk(const TransferChunk& chunk);
    [[nodiscard]]
    TransferChunk DecodeTransferChunk(std::span<const std::byte> bytes);
}

#endif //CRYPTOCHAT_TRANSFER_HPP
