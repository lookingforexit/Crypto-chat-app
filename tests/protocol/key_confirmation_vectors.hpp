// Independent HMAC answers computed with Python hashlib/hmac.
// ID bytes 00..0f; MAC key bytes 00..1f. Wire format: role, ID, tag.
#pragma once
#include <array>
#include <string_view>
inline constexpr std::array<std::string_view,2> confirmation_vectors{
    "00000102030405060708090a0b0c0d0e0f3b414b0229429acf454e37f77e631e53aa4842202b345f70cc4e9e02afddf78f",
    "01000102030405060708090a0b0c0d0e0f6889578a5a0fe03eda365555c4d22e934faebda197c1068846ffa4a31f658d99",
};
