#ifndef CRYPTOCHAT_SHA256_HPP
#define CRYPTOCHAT_SHA256_HPP

#include <array>
#include <span>

namespace crypto {
    std::array<std::byte, 32> Sha256(std::span<const std::byte> data);
}

#endif //CRYPTOCHAT_SHA256_HPP
