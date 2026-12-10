#include <gtest/gtest.h>
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <string_view>
#include "server/password.hpp"

namespace {
    server::PasswordHash KnownHash() {
        server::PasswordHash hash;
        hash.iterations = 17;
        for (std::size_t i = 0; i < hash.salt.size(); ++i) {
            hash.salt[i] = static_cast<std::byte>(i);
        }
        constexpr std::string_view expected = "eff533ceb53d38acfc3e5c4ade60474c74505c544b05d30da3dc58e8e2d7e43b";
        constexpr std::string_view digits = "0123456789abcdef";
        for (std::size_t i = 0; i < hash.digest.size(); ++i) {
            hash.digest[i] = static_cast<std::byte>((digits.find(expected[i * 2]) << 4) | digits.find(expected[i * 2 + 1]));
        }

        return hash;
    }
}

TEST(UserLogin, NormalizesAsciiCaseAndKeepsAllowedCharacters) {
    EXPECT_EQ(server::NormalizeLogin("ALIce_123"), "alice_123");
    EXPECT_EQ(server::NormalizeLogin("alice_123"), "alice_123");
    EXPECT_EQ(server::NormalizeLogin("123"), "123");
    EXPECT_EQ(server::NormalizeLogin(std::string(32, 'A')), std::string(32, 'a'));
}

TEST(UserLogin, RejectsInvalidSizes) {
    for (const std::size_t size : {0, 1, 2, 33, 1024}) {
        EXPECT_THROW((void)server::NormalizeLogin(std::string(size, 'a')), std::invalid_argument);
    }
}

TEST(UserLogin, ChecksEveryByteWithoutLocaleDependentRules) {
    for (unsigned value = 0; value <= 255; ++value) {
        std::string login = "abc";
        login[1] = static_cast<char>(value);
        const bool allowed = (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
                             (value >= '0' && value <= '9') || value == '_';
        if (allowed) {
            EXPECT_NO_THROW((void)server::NormalizeLogin(login));
        } else {
            EXPECT_THROW((void)server::NormalizeLogin(login), std::invalid_argument);
        }
    }
}

TEST(UserPassword, ValidatesLengthWithoutTruncatingBinaryData) {
    for (const std::size_t size : {0, 1, 7, 1025}) {
        EXPECT_THROW(server::ValidatePassword(std::string(size, 'x')), std::invalid_argument);
    }
    for (const std::size_t size : {8, 64, 65, 1024}) {
        EXPECT_NO_THROW(server::ValidatePassword(std::string(size, '\0')));
    }
    EXPECT_NO_THROW(server::ValidatePassword(std::string_view("pass\0word", 9)));
}

TEST(UserPassword, VerifiesIndependentHashAndRejectsWrongPassword) {
    const auto hash = KnownHash();
    EXPECT_TRUE(server::VerifyPassword("password123", hash));
    EXPECT_FALSE(server::VerifyPassword("Password123", hash));
    EXPECT_FALSE(server::VerifyPassword("password124", hash));
    EXPECT_FALSE(server::VerifyPassword(std::string_view("pass\0ord123", 11), hash));
}

TEST(UserPassword, EveryDigestAndSaltByteAffectsVerification) {
    const auto original = KnownHash();
    for (std::size_t i = 0; i < original.digest.size(); ++i) {
        auto hash = original;
        hash.digest[i] ^= std::byte{1};
        EXPECT_FALSE(server::VerifyPassword("password123", hash));
    }
    for (std::size_t i = 0; i < original.salt.size(); ++i) {
        auto hash = original;
        hash.salt[i] ^= std::byte{1};
        EXPECT_FALSE(server::VerifyPassword("password123", hash));
    }
}

TEST(UserPassword, RejectsInvalidIterationCountBeforeHashing) {
    for (const auto iterations : {0u, 1'000'001u, std::numeric_limits<std::uint32_t>::max()}) {
        auto hash = KnownHash();
        hash.iterations = iterations;
        EXPECT_THROW((void)server::VerifyPassword("password123", hash), std::invalid_argument);
    }
}

TEST(UserPassword, RejectsInvalidPasswordBeforeHashing) {
    for (const auto& password : {std::string{}, std::string(7, 'x'), std::string(1025, 'x')}) {
        EXPECT_THROW((void)server::HashPassword(password), std::invalid_argument);
        EXPECT_THROW((void)server::VerifyPassword(password, KnownHash()), std::invalid_argument);
    }
}

TEST(UserPassword, RegistrationHashUsesFreshSaltAndDefaultWorkFactor) {
    const auto first = server::HashPassword("password123");
    const auto second = server::HashPassword("password123");
    EXPECT_EQ(first.iterations, 600'000);
    EXPECT_EQ(second.iterations, 600'000);
    EXPECT_NE(first.salt, second.salt);
    EXPECT_NE(first.digest, second.digest);
    EXPECT_TRUE(server::VerifyPassword("password123", first));
}
