#include "protocol/control_message.hpp"
#include "crypto/key_derivation.hpp"

#include <gtest/gtest.h>
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {
    std::array<std::byte, 32> Key() {
        std::array<std::byte, 32> key{};

        for (std::size_t i = 0; i < key.size(); ++i) {
            key[i] = static_cast<std::byte>(i);
        }

        return key;
    }

    protocol::ControlMessage Message(bool offer, bool with_iv = true) {
        protocol::ControlMessage msg{};
        protocol::TransferID id{};

        for (std::size_t i = 0; i < id.size(); ++i) {
            msg.session_id[i] = static_cast<std::byte>(i);
            id[i] = static_cast<std::byte>(i + 16);
        }

        msg.sequence = 0x0102030405060708;

        if (offer) {
            protocol::SecureMessage secure{};
            secure.header.session_id = msg.session_id;
            secure.header.transfer_id = id;
            secure.header.sequence = 12;
            secure.header.ciphertext_size = std::uint64_t{1} << 40;

            if (with_iv) {
                secure.header.iv.resize(16, std::byte{0x23});
            }

            secure.tag.fill(std::byte{0x45});
            msg.payload = protocol::TransferOffer{secure};
        } else {
            msg.payload = protocol::TransferCancel{id};
        }

        return msg;
    }

    std::string Hex(std::span<const std::byte> data) {
        std::string result;

        for (const auto byte : data) {
            const auto value = std::to_integer<unsigned>(byte);
            result += "0123456789abcdef"[value >> 4];
            result += "0123456789abcdef"[value & 15];
        }

        return result;
    }

    void Sign(std::vector<std::byte>& data) {
        constexpr std::string_view label = "CryptoChat/control-msg";
        crypto::HmacSha256Context mac(Key());
        mac.Update(std::as_bytes(std::span(label.data(), label.size())));
        mac.Update(std::span(data).first(data.size() - 32));
        const auto tag = mac.Finalize();
        std::ranges::copy(tag, data.end() - 32);
    }
}

TEST(ControlMessage, CancelIndependentWireAnswer) {
    const auto msg = Message(false);
    const auto encoded = protocol::EncodeControlMessage(msg, Key());

    EXPECT_EQ(Hex(encoded),
        "01000102030405060708090a0b0c0d0e0f0102030405060708"
        "101112131415161718191a1b1c1d1e1f"
        "b152596475876713b9912a2e554d1dfc315bbf8d6d8c128ab0b970bd0f844fe8");
}

TEST(ControlMessage, RoundTripOfferAndCancel) {
    for (const bool offer : {false, true}) {
        for (const bool with_iv : {false, true}) {
            for (const auto sequence : {std::uint64_t{0}, std::numeric_limits<std::uint64_t>::max()}) {
                auto msg = Message(offer, with_iv);
                msg.sequence = sequence;
                const auto bytes = protocol::EncodeControlMessage(msg, Key());
                const auto decoded = protocol::DecodeControlMessage(bytes, msg.session_id, Key());

                EXPECT_EQ(bytes.size(), offer ? (with_iv ? 154u : 138u) : 73u);
                EXPECT_EQ(decoded.session_id, msg.session_id);
                EXPECT_EQ(decoded.sequence, sequence);
                EXPECT_EQ(decoded.payload.index(), msg.payload.index());
                EXPECT_EQ(protocol::EncodeControlMessage(decoded, Key()), bytes);

                if (offer) {
                    EXPECT_EQ(protocol::EncodeSecureMessage(std::get<protocol::TransferOffer>(decoded.payload).message),
                              protocol::EncodeSecureMessage(std::get<protocol::TransferOffer>(msg.payload).message));
                } else {
                    EXPECT_EQ(std::get<protocol::TransferCancel>(decoded.payload).transfer_id,
                              std::get<protocol::TransferCancel>(msg.payload).transfer_id);
                }
            }
        }
    }
}

TEST(ControlMessage, RejectsEveryChangedBit) {
    for (const bool offer : {false, true}) {
        const auto msg = Message(offer);
        const auto encoded = protocol::EncodeControlMessage(msg, Key());

        for (std::size_t i = 0; i < encoded.size(); ++i) {
            for (unsigned bit = 0; bit < 8; ++bit) {
                SCOPED_TRACE(testing::Message() << "offer=" << offer << " byte=" << i << " bit=" << bit);
                auto changed = encoded;
                changed[i] ^= static_cast<std::byte>(1u << bit);

                EXPECT_THROW((void)protocol::DecodeControlMessage(changed, msg.session_id, Key()), std::invalid_argument);
            }
        }
    }
}

TEST(ControlMessage, RejectsTruncationsAndTrailingBytes) {
    for (const bool offer : {false, true}) {
        const auto msg = Message(offer);
        auto bytes = protocol::EncodeControlMessage(msg, Key());

        for (std::size_t size = 0; size < bytes.size(); ++size) {
            EXPECT_THROW((void)protocol::DecodeControlMessage(std::span(bytes).first(size), msg.session_id, Key()),
                         std::invalid_argument);
        }

        bytes.push_back(std::byte{});
        EXPECT_THROW((void)protocol::DecodeControlMessage(bytes, msg.session_id, Key()), std::invalid_argument);
    }
}

TEST(ControlMessage, RejectsWrongKeyAndSession) {
    for (const bool offer : {false, true}) {
        const auto msg = Message(offer);
        const auto bytes = protocol::EncodeControlMessage(msg, Key());
        auto wrong_key = Key();
        wrong_key[0] ^= std::byte{1};
        auto wrong_session = msg.session_id;
        wrong_session[0] ^= std::byte{1};

        EXPECT_THROW((void)protocol::DecodeControlMessage(bytes, msg.session_id, wrong_key), std::invalid_argument);
        EXPECT_THROW((void)protocol::DecodeControlMessage(bytes, wrong_session, Key()), std::invalid_argument);

        for (const std::size_t size : {0u, 16u, 31u, 33u, 64u}) {
            const std::vector<std::byte> key(size);
            EXPECT_THROW((void)protocol::EncodeControlMessage(msg, key), std::invalid_argument);
            EXPECT_THROW((void)protocol::DecodeControlMessage(bytes, msg.session_id, key), std::invalid_argument);
        }
    }
}

TEST(ControlMessage, RejectsAuthenticatedInvalidTypeAndPayload) {
    const auto msg = Message(false);
    const auto encoded = protocol::EncodeControlMessage(msg, Key());

    for (unsigned type = 3; type < 256; ++type) {
        auto bytes = encoded;
        bytes[0] = static_cast<std::byte>(type);
        Sign(bytes);
        EXPECT_THROW((void)protocol::DecodeControlMessage(bytes, msg.session_id, Key()), std::invalid_argument);
    }

    auto extra = encoded;
    extra.insert(extra.end() - 32, std::byte{});
    Sign(extra);
    EXPECT_THROW((void)protocol::DecodeControlMessage(extra, msg.session_id, Key()), std::invalid_argument);

    auto wrong_type = encoded;
    wrong_type[0] = std::byte{};
    Sign(wrong_type);
    EXPECT_THROW((void)protocol::DecodeControlMessage(wrong_type, msg.session_id, Key()), std::invalid_argument);

    auto offer = Message(true);
    auto bytes = protocol::EncodeControlMessage(offer, Key());
    bytes[25] ^= std::byte{1};
    Sign(bytes);
    EXPECT_THROW((void)protocol::DecodeControlMessage(bytes, offer.session_id, Key()), std::invalid_argument);

    bytes = protocol::EncodeControlMessage(offer, Key());
    bytes[25 + 48] = std::byte{15};
    Sign(bytes);
    EXPECT_THROW((void)protocol::DecodeControlMessage(bytes, offer.session_id, Key()), std::invalid_argument);
}

TEST(ControlMessage, RejectsInconsistentOfferOnEncode) {
    auto msg = Message(true);
    auto& offer = std::get<protocol::TransferOffer>(msg.payload);
    offer.message.header.session_id[0] ^= std::byte{1};
    EXPECT_THROW((void)protocol::EncodeControlMessage(msg, Key()), std::invalid_argument);

    offer.message.header.session_id = msg.session_id;
    offer.message.header.iv.resize(15);
    EXPECT_THROW((void)protocol::EncodeControlMessage(msg, Key()), std::invalid_argument);
}

TEST(ControlMessage, DecoderOwnsPayloadAndDoesNotTrackReplay) {
    const auto msg = Message(true);
    auto bytes = protocol::EncodeControlMessage(msg, Key());
    const auto decoded = protocol::DecodeControlMessage(bytes, msg.session_id, Key());
    EXPECT_NO_THROW((void)protocol::DecodeControlMessage(bytes, msg.session_id, Key()));
    std::fill(bytes.begin(), bytes.end(), std::byte{});
    EXPECT_EQ(protocol::EncodeControlMessage(decoded, Key()), protocol::EncodeControlMessage(msg, Key()));
}

TEST(ControlMessage, ResendIndependentAnswerAndRoundTrip) {
    auto msg = Message(false);
    msg.sequence = 7;
    msg.payload = protocol::ResendRequest{2, 4};
    const auto bytes = protocol::EncodeControlMessage(msg, Key());
    EXPECT_EQ(Hex(bytes),
        "02000102030405060708090a0b0c0d0e0f0000000000000007"
        "00000000000000020000000000000004"
        "1ccf0cda2cc887bab5575f70ec550c7842123e331a76576cdad14b685318a899");
    const auto decoded = protocol::DecodeControlMessage(bytes, msg.session_id, Key());
    const auto request = std::get<protocol::ResendRequest>(decoded.payload);
    EXPECT_EQ(decoded.sequence, 7u);
    EXPECT_EQ(request.first_sequence, 2u);
    EXPECT_EQ(request.last_sequence, 4u);
}

TEST(ControlMessage, ResendRangeBoundaries) {
    auto msg = Message(false);
    const auto max = std::numeric_limits<std::uint64_t>::max();

    for (const auto request : {protocol::ResendRequest{0, 0}, {0, 63}, {max - 63, max}, {max, max}}) {
        msg.payload = request;
        const auto bytes = protocol::EncodeControlMessage(msg, Key());
        EXPECT_NO_THROW((void)protocol::DecodeControlMessage(bytes, msg.session_id, Key()));
    }

    for (const auto request : {protocol::ResendRequest{1, 0}, {0, 64}, {0, max}}) {
        msg.payload = request;
        EXPECT_THROW((void)protocol::EncodeControlMessage(msg, Key()), std::invalid_argument);
    }
}

TEST(ControlMessage, ResendRejectsEveryChangedBitAndTruncation) {
    auto msg = Message(false);
    msg.payload = protocol::ResendRequest{1, 3};
    const auto encoded = protocol::EncodeControlMessage(msg, Key());

    for (std::size_t i = 0; i < encoded.size(); ++i) {
        EXPECT_THROW((void)protocol::DecodeControlMessage(std::span(encoded).first(i), msg.session_id, Key()),
                     std::invalid_argument);

        for (unsigned bit = 0; bit < 8; ++bit) {
            auto changed = encoded;
            changed[i] ^= static_cast<std::byte>(1u << bit);
            EXPECT_THROW((void)protocol::DecodeControlMessage(changed, msg.session_id, Key()), std::invalid_argument);
        }
    }
}

TEST(ControlMessage, ResendRejectsAuthenticatedInvalidRangeAndSize) {
    auto msg = Message(false);
    msg.payload = protocol::ResendRequest{0, 0};
    auto bytes = protocol::EncodeControlMessage(msg, Key());
    bytes[40] = std::byte{64};
    Sign(bytes);
    EXPECT_THROW((void)protocol::DecodeControlMessage(bytes, msg.session_id, Key()), std::invalid_argument);
    bytes[40] = std::byte{};
    bytes[32] = std::byte{1};
    Sign(bytes);
    EXPECT_THROW((void)protocol::DecodeControlMessage(bytes, msg.session_id, Key()), std::invalid_argument);
    bytes = protocol::EncodeControlMessage(msg, Key());
    bytes.insert(bytes.end() - 32, std::byte{});
    Sign(bytes);
    EXPECT_THROW((void)protocol::DecodeControlMessage(bytes, msg.session_id, Key()), std::invalid_argument);
}
