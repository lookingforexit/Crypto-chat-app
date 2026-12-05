#include "client/file_transfer.hpp"
#include "crypto/context.hpp"
#include "crypto/rc6.hpp"
#include "crypto/camellia.hpp"

#include <gtest/gtest.h>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>
#include <cstdlib>

namespace {
    class FileTransferTest : public testing::Test {
    protected:
        std::filesystem::path dir;
        std::array<std::byte, 32> key{};
        void SetUp() override {
            auto pattern = (std::filesystem::temp_directory_path() / "crypto-transfer-XXXXXX").string();
            const auto path = mkdtemp(pattern.data());
            ASSERT_NE(path, nullptr);
            dir = path;
            key.fill(std::byte{0x37});
        }
        void TearDown() override {
            std::error_code error;
            std::filesystem::remove_all(dir, error);
        }
        std::fstream Output(const char* name = "received") {
            return std::fstream(dir / name, std::ios::binary | std::ios::in | std::ios::out | std::ios::trunc);
        }
        static protocol::SecureMessageHeader Header() {
            protocol::SecureMessageHeader header{};
            header.session_id[0] = std::byte{1};
            header.transfer_id[0] = std::byte{2};
            header.sequence = 9;
            header.iv.resize(16, std::byte{3});
            return header;
        }
        static std::string Data(std::size_t size) {
            std::string result(size, '\0');
            for (std::size_t i = 0; i < size; ++i) result[i] = static_cast<char>(i % 251);
            return result;
        }
        static std::vector<protocol::TransferChunk> ReadAll(client::CiphertextReader& reader) {
            std::vector<protocol::TransferChunk> chunks;
            while (auto chunk = reader.Next()) chunks.push_back(std::move(*chunk));
            return chunks;
        }
    };
}

TEST_F(FileTransferTest, BoundariesShuffledAndRepeatedChunks) {
    for (const auto size : {0u, 1u, 1023u, 1024u, 1025u, 65535u, 65536u, 65537u}) {
        SCOPED_TRACE(size);
        const auto original = Data(size);
        std::istringstream input(original);
        client::CiphertextReader reader(input, Header(), key);
        EXPECT_EQ(reader.Message().header.ciphertext_size, size);
        auto chunks = ReadAll(reader);
        EXPECT_FALSE(reader.Next());
        auto output = Output();
        client::CiphertextReceiver receiver(output, reader.Message(), size);
        EXPECT_FALSE(receiver.Complete());
        std::mt19937 random(42);
        std::shuffle(chunks.begin(), chunks.end(), random);
        for (const auto& chunk : chunks) {
            const auto wire = protocol::EncodeTransferChunk(chunk);
            const auto decoded = protocol::DecodeTransferChunk(wire);
            EXPECT_TRUE(receiver.Accept(decoded));
            const auto count = receiver.ReceivedBytes();
            EXPECT_FALSE(receiver.Accept(decoded));
            EXPECT_EQ(receiver.ReceivedBytes(), count);
        }
        EXPECT_TRUE(receiver.Complete());
        EXPECT_FALSE(receiver.Verified());
        receiver.Verify(key);
        EXPECT_TRUE(receiver.Verified());
        std::string restored(size, '\0');
        output.read(restored.data(), static_cast<std::streamsize>(restored.size()));
        EXPECT_EQ(restored, original);
        EXPECT_THROW(receiver.Accept(chunks.front()), std::logic_error);
    }
}

TEST_F(FileTransferTest, RejectsMissingChunksAndConflictingDuplicates) {
    std::istringstream input(Data(3000));
    client::CiphertextReader reader(input, Header(), key);
    auto chunks = ReadAll(reader);
    auto output = Output();
    client::CiphertextReceiver receiver(output, reader.Message(), 3000);
    receiver.Accept(chunks[0]);
    receiver.Accept(chunks[2]);
    EXPECT_FALSE(receiver.Complete());
    EXPECT_THROW(receiver.Verify(key), std::logic_error);
    auto corrupt = chunks[0];
    corrupt.data[0] ^= std::byte{1};
    EXPECT_THROW(receiver.Accept(corrupt), std::invalid_argument);
    EXPECT_EQ(receiver.ReceivedBytes(), 1976u);
    receiver.Accept(chunks[1]);
    EXPECT_NO_THROW(receiver.Verify(key));
}

TEST_F(FileTransferTest, InvalidChunksDoNotAdvanceReceiver) {
    std::istringstream input(Data(2049));
    client::CiphertextReader reader(input, Header(), key);
    const auto chunks = ReadAll(reader);
    auto output = Output();
    client::CiphertextReceiver receiver(output, reader.Message(), 2049);
    for (int change = 0; change < 5; ++change) {
        auto chunk = chunks.front();
        switch (change) {
            case 0: chunk.transfer_id[0] ^= std::byte{1}; break;
            case 1: ++chunk.total_size; break;
            case 2: ++chunk.offset; break;
            case 3: chunk.data.pop_back(); break;
            case 4: chunk.offset = 4096; break;
        }
        EXPECT_THROW(receiver.Accept(chunk), std::invalid_argument);
        EXPECT_EQ(receiver.ReceivedBytes(), 0u);
    }
    for (const auto& chunk : chunks) receiver.Accept(chunk);
    EXPECT_NO_THROW(receiver.Verify(key));
}

TEST_F(FileTransferTest, AuthenticationRejectsCiphertextMetadataTagAndWrongKey) {
    for (int change = 0; change < 7; ++change) {
        std::istringstream input(Data(2050));
        client::CiphertextReader reader(input, Header(), key);
        auto chunks = ReadAll(reader);
        auto message = reader.Message();
        auto wrong_key = key;
        switch (change) {
            case 0: chunks[1].data[0] ^= std::byte{1}; break;
            case 1: message.header.session_id[0] ^= std::byte{1}; break;
            case 2: ++message.header.sequence; break;
            case 3: message.header.iv[0] ^= std::byte{1}; break;
            case 4: message.tag[0] ^= std::byte{1}; break;
            case 5: wrong_key[0] ^= std::byte{1}; break;
            case 6:
                message.header.transfer_id[0] ^= std::byte{1};
                for (auto& chunk : chunks) chunk.transfer_id = message.header.transfer_id;
                break;
        }
        auto output = Output();
        client::CiphertextReceiver receiver(output, message, 2050);
        for (const auto& chunk : chunks) receiver.Accept(chunk);
        EXPECT_TRUE(receiver.Complete());
        EXPECT_THROW(receiver.Verify(wrong_key), std::invalid_argument);
        EXPECT_FALSE(receiver.Verified());
    }
}

TEST_F(FileTransferTest, LimitsAndExistingOutputAreCheckedBeforeWriting) {
    std::istringstream input(Data(1025));
    client::CiphertextReader reader(input, Header(), key);
    auto output = Output();
    EXPECT_THROW((client::CiphertextReceiver(output, reader.Message(), 1024)), std::length_error);
    output << "keep";
    output.flush();
    EXPECT_THROW((client::CiphertextReceiver(output, reader.Message(), 1025)), std::invalid_argument);
    EXPECT_EQ(std::filesystem::file_size(dir / "received"), 4u);
    auto invalid = reader.Message();
    invalid.header.ciphertext_size = std::numeric_limits<std::uint64_t>::max();
    EXPECT_THROW((client::CiphertextReceiver(output, invalid, invalid.header.ciphertext_size)), std::length_error);
}

TEST_F(FileTransferTest, CancellationDoesNotConsumeNextChunkOrAdvanceReceiver) {
    std::atomic_bool cancelled{true};
    std::istringstream input(Data(1025));
    EXPECT_THROW((client::CiphertextReader(input, Header(), key, &cancelled)), client::OperationCancelled);
    client::CiphertextReader reader(input, Header(), key);
    EXPECT_THROW((void)reader.Next(&cancelled), client::OperationCancelled);
    auto first = reader.Next();
    ASSERT_TRUE(first);
    EXPECT_EQ(first->offset, 0u);
    auto output = Output();
    client::CiphertextReceiver receiver(output, reader.Message(), 1025);
    EXPECT_THROW(receiver.Accept(*first, &cancelled), client::OperationCancelled);
    EXPECT_EQ(receiver.ReceivedBytes(), 0u);
    receiver.Accept(*first);
    receiver.Accept(*reader.Next());
    EXPECT_THROW(receiver.Verify(key, &cancelled), client::OperationCancelled);
    EXPECT_FALSE(receiver.Verified());
    EXPECT_NO_THROW(receiver.Verify(key));
}

TEST_F(FileTransferTest, ReadFailureAndWriteFailureAreReported) {
    std::istringstream input(Data(1025));
    client::CiphertextReader reader(input, Header(), key);
    auto chunk = reader.Next();
    input.str("");
    EXPECT_THROW((void)reader.Next(), std::runtime_error);
    auto output = Output();
    client::CiphertextReceiver receiver(output, reader.Message(), 1025);
    output.close();
    EXPECT_THROW(receiver.Accept(*chunk), std::runtime_error);
    EXPECT_EQ(receiver.ReceivedBytes(), 0u);
    EXPECT_THROW(receiver.Accept(*chunk), std::logic_error);
}

TEST_F(FileTransferTest, InvalidMACKeyIsRejected) {
    for (const auto length : {0u, 16u, 31u, 33u}) {
        std::istringstream input(Data(10));
        std::vector<std::byte> invalid(length);
        EXPECT_THROW((client::CiphertextReader(input, Header(), invalid)), std::invalid_argument);
    }
}

TEST_F(FileTransferTest, EncryptTransferVerifyDecryptForBothCiphersAndEveryMode) {
    const auto original = Data(70003);
    { std::ofstream file(dir / "plain", std::ios::binary); file.write(original.data(), original.size()); }
    for (const bool camellia : {false, true}) {
        for (const auto mode : {crypto::modes::CipherMode::ECB, crypto::modes::CipherMode::CBC,
                crypto::modes::CipherMode::PCBC, crypto::modes::CipherMode::CFB,
                crypto::modes::CipherMode::OFB, crypto::modes::CipherMode::CTR,
                crypto::modes::CipherMode::RandomDelta}) {
            SCOPED_TRACE(testing::Message() << "camellia=" << camellia << " mode=" << static_cast<int>(mode));
            auto header = Header();
            if (mode == crypto::modes::CipherMode::ECB) header.iv.clear();
            std::unique_ptr<crypto::cipher::SymmetricCipher> cipher;
            if (camellia) cipher = std::make_unique<crypto::cipher::Camellia>();
            else cipher = std::make_unique<crypto::cipher::RC6>();
            crypto::context::SymmetricCipherContext context(std::move(cipher), key, mode,
                crypto::padding::PaddingMode::PKCS7, header.iv);
            context.EncryptFileAsync(dir / "plain", dir / "cipher").get();
            std::ifstream encrypted(dir / "cipher", std::ios::binary);
            client::CiphertextReader reader(encrypted, header, key);
            const auto message = protocol::DecodeSecureMessage(protocol::EncodeSecureMessage(reader.Message()));
            auto chunks = ReadAll(reader);
            std::reverse(chunks.begin(), chunks.end());
            {
                auto output = Output();
                client::CiphertextReceiver receiver(output, message, 100000);
                for (const auto& chunk : chunks) receiver.Accept(chunk);
                receiver.Verify(key);
                ASSERT_TRUE(receiver.Verified());
            }
            context.DecryptFileAsync(dir / "received", dir / "restored").get();
            std::ifstream restored(dir / "restored", std::ios::binary);
            EXPECT_EQ(std::string(std::istreambuf_iterator<char>(restored), {}), original);
        }
    }
}
