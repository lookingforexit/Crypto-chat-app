#include <gtest/gtest.h>
#include <QCryptographicHash>
#include <algorithm>
#include <stdexcept>
#include <string_view>
#include "server/password.hpp"

namespace {
    server::PasswordHash KnownHash() {
        server::PasswordHash hash;
        for (std::size_t i = 0; i < hash.salt.size(); ++i) {
            hash.salt[i] = static_cast<std::byte>(i);
        }
        constexpr std::string_view expected = "579d36234c826e2476cc3b437def749d4eb67f61605b1f6d8ba5d96f8b7c833c";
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

TEST(UserPassword, RejectsInvalidPasswordBeforeHashing) {
    for (const auto& password : {std::string{}, std::string(7, 'x'), std::string(1025, 'x')}) {
        EXPECT_THROW((void)server::HashPassword(password), std::invalid_argument);
        EXPECT_THROW((void)server::VerifyPassword(password, KnownHash()), std::invalid_argument);
    }
}

TEST(UserPassword, RegistrationHashUsesFreshSalt) {
    const auto first = server::HashPassword("password123");
    const auto second = server::HashPassword("password123");
    EXPECT_NE(first.salt, second.salt);
    EXPECT_NE(first.digest, second.digest);
    EXPECT_TRUE(server::VerifyPassword("password123", first));
}

TEST(UserPassword, VerifiesIndependentHashesAcrossBlockBoundaries) {
    struct Vector {
        std::size_t size;
        std::string_view digest;
    };
    const Vector vectors[] = {
        {8, "818638ad150c9042a99f4e43bfd0f1b48bc7691645acb2cf9bc774869cd62b09"},
        {39, "43f42518b1626766f6ff26eddb47293d69d77d44f2bd3847c9292f6b77f3a838"},
        {40, "8f18dcfb2b5d10d3dbf29ccbbfe8de4bbbf47b52c0df7607689a9dd492ca1d58"},
        {47, "3c299b4272d9f526d3df9ae442c69ca4204edd4604473db6b088b24ea9b66e69"},
        {48, "388627e71933b05590f35761af3b5d930af54c7ab40ad2a285037de2397cf35d"},
        {55, "56af7062036e0acb4dced0142e16eebcf17e664547c7aee6788a8c45fa6670ff"},
        {56, "e385875ae83f7650371f3dd39c326715dd46bb4f1916cdecc6ee7ff60776a056"},
        {63, "00096467149c3eb20676839e13801896f6b3acdf7e30bc4a02a866139750f0fe"},
        {64, "8ba7e89f0562e842eca3a0fa08d0fdc1815f0d32166ee1d9f5aad4a911cf616c"},
        {65, "fb1abb96dda3c35a9b1fbfc438e648e8d996f7e3d3c9c369160add8f4b291762"},
        {1024, "bf4f186a5815e04e803d9512d1a6e74c444b1f493701e56cdb22f36b10d39ac1"},
    };
    constexpr std::string_view digits = "0123456789abcdef";
    for (const auto& vector : vectors) {
        auto hash = KnownHash();
        for (std::size_t i = 0; i < hash.digest.size(); ++i) {
            hash.digest[i] = static_cast<std::byte>((digits.find(vector.digest[i * 2]) << 4) |
                                                  digits.find(vector.digest[i * 2 + 1]));
        }
        const std::string password(vector.size, '\0');
        EXPECT_TRUE(server::VerifyPassword(password, hash));
        auto changed = password;
        changed.back() = 'x';
        EXPECT_FALSE(server::VerifyPassword(changed, hash));
    }
}

TEST(UserPassword, RegistrationHashUsesSaltBeforePassword) {
    const std::string password("pass\0word", 9);
    const auto hash = server::HashPassword(password);
    QByteArray input(reinterpret_cast<const char*>(hash.salt.data()), static_cast<qsizetype>(hash.salt.size()));
    input.append(password.data(), static_cast<qsizetype>(password.size()));
    const auto expected = QCryptographicHash::hash(input, QCryptographicHash::Sha256);
    const QByteArray actual(reinterpret_cast<const char*>(hash.digest.data()), static_cast<qsizetype>(hash.digest.size()));
    EXPECT_EQ(actual, expected);
    EXPECT_TRUE(server::VerifyPassword(password, hash));
}
