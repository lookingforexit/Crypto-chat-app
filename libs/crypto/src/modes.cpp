#include "crypto/modes.hpp"

#include <cstddef>
#include <exception>
#include <format>
#include <span>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <algorithm>
#include <istream>
#include <ostream>
#include <array>
#include "crypto/cipher.hpp"
#include "crypto/padding.hpp"

namespace crypto::modes {
    namespace {
        void ValidateBlockSize(std::size_t block_size) {
            if (block_size == 0) {
                throw std::invalid_argument("invalid block size");
            }
        }

        void ValidateBlockAlignedData(
            std::span<const std::byte> data,
            std::size_t block_size,
            std::string_view mode_name
        ) {
            ValidateBlockSize(block_size);

            if (data.empty() || data.size() % block_size != 0) {
                throw std::invalid_argument(std::format("invalid data size for {} mode", mode_name));
            }
        }

        void ValidateIVSize(std::span<const std::byte> iv, std::size_t expected_size, std::string_view mode_name) {
            if (iv.size() != expected_size) {
                throw std::invalid_argument(std::format("invalid IV size for {} mode", mode_name));
            }
        }

        void ValidateOutputBlockSize(std::span<const std::byte> block, std::size_t block_size, std::string_view mode_name) {
            if (block.size() != block_size) {
                throw std::logic_error(std::format("invalid output block size for {} mode", mode_name));
            }
        }

        std::vector<std::byte> XORBlocks(std::span<const std::byte> lhs, std::span<const std::byte> rhs) {
            if (lhs.size() != rhs.size()) {
                throw std::invalid_argument("blocks have different sizes");
            }

            std::vector<std::byte> output(lhs.size());
            for (std::size_t i = 0; i < output.size(); ++i) {
                output[i] = lhs[i] ^ rhs[i];
            }

            return output;
        }

        void AppendBlock(std::vector<std::byte>& vector, std::span<const std::byte> block) {
            vector.insert(vector.end(), block.begin(), block.end());
        }

        std::vector<std::byte> MakeCounterBlock(std::span<const std::byte> iv, std::uint64_t counter) {
            std::vector counter_block(iv.begin(), iv.end());

            for (std::size_t i = counter_block.size(); i > 0 && counter != 0; --i) {
                const auto index = i - 1;

                const auto sum = static_cast<std::uint8_t>(counter_block[index]) +
                    static_cast<std::uint8_t>(counter & 0xFF);

                counter_block[index] = static_cast<std::byte>(sum & 0xFF);
                counter = (counter >> 8) + (sum >> 8);
            }

            return counter_block;
        }

        std::vector<std::byte> MakeRandomDeltaState(
            std::span<const std::byte> iv,
            std::span<const std::byte> delta,
            std::size_t block_index
        ) {
            std::vector state(iv.begin(), iv.end());

            for (std::size_t delta_pos = 0; delta_pos < delta.size(); ++delta_pos) {
                const auto delta_index = delta.size() - delta_pos - 1;

                auto multiplier = block_index;
                auto carry = std::uint64_t{0};

                for (std::size_t multiplier_pos = 0; multiplier != 0 || carry != 0; ++multiplier_pos) {
                    const auto state_pos = delta_pos + multiplier_pos;
                    if (state_pos >= state.size()) {
                        break;
                    }

                    const auto state_index = state.size() - state_pos - 1;
                    const auto product = static_cast<std::uint64_t>(delta[delta_index]) * (multiplier & 0xFF) +
                        static_cast<std::uint64_t>(state[state_index]) + carry;

                    state[state_index] = static_cast<std::byte>(product & 0xFF);

                    carry = product >> 8;
                    multiplier >>= 8;
                }
            }

            return state;
        }

        template<typename Func>
        std::vector<std::byte> ProcessBlocksParallel(
            std::span<const std::byte> data,
            std::size_t block_size,
            std::string_view mode_name,
            Func process_block
        ) {
            ValidateBlockAlignedData(data, block_size, mode_name);

            const auto blocks_count = data.size() / block_size;

            std::vector<std::byte> result(data.size());

            const auto all_threads = std::thread::hardware_concurrency();
            const auto threads_count = std::min<std::size_t>((blocks_count + 255) / 256, std::max(1u, all_threads));

            if (threads_count < 2 || blocks_count < 2) {
                for (std::size_t block_i = 0; block_i < blocks_count; ++block_i) {
                    const auto offset = block_i * block_size;
                    const auto block = std::span{data.data() + offset, block_size};
                    const auto result_block = process_block(block, block_i);
                    ValidateOutputBlockSize(result_block, block_size, mode_name);
                    std::ranges::copy(result_block, result.begin() + static_cast<std::ptrdiff_t>(offset));
                }

                return result;
            }

            std::vector<std::exception_ptr> exceptions(threads_count);
            std::vector<std::thread> threads;
            threads.reserve(threads_count);

            const auto blocks_per_thread = (blocks_count + threads_count - 1) / threads_count;

            try {
                for (std::size_t thread_i = 0; thread_i < threads_count; ++thread_i) {
                    const auto first_block = thread_i * blocks_per_thread;
                    const auto last_block = std::min(blocks_count, first_block + blocks_per_thread);

                    threads.emplace_back([&, thread_i, first_block, last_block]() {
                        try {
                            for (std::size_t block_i = first_block; block_i < last_block; ++block_i) {
                                const auto offset = block_i * block_size;
                                const auto block = std::span{data.data() + offset, block_size};
                                const auto result_block = process_block(block, block_i);
                                ValidateOutputBlockSize(result_block, block_size, mode_name);
                                std::ranges::copy(result_block, result.begin() + static_cast<std::ptrdiff_t>(offset));
                            }
                        } catch (...) {
                            exceptions[thread_i] = std::current_exception();
                        }
                    });
                }
            } catch (...) {
                for (auto& thread : threads) {
                    thread.join();
                }
                throw;
            }

            for (auto& thread : threads) {
                thread.join();
            }

            for (const auto& exception : exceptions) {
                if (exception) {
                    std::rethrow_exception(exception);
                }
            }

            return result;
        }

        class BlockProcessor {
        public:
            BlockProcessor(const cipher::SymmetricCipher& cipher, CipherMode mode,
                           std::span<const std::byte> iv, bool decrypt)
                : cipher_(cipher), mode_(mode), iv_(iv.begin(), iv.end()),
                  feedback_(iv.begin(), iv.end()), decrypt_(decrypt) {
                ValidateBlockSize(cipher_.BlockSize());
                if (mode_ != CipherMode::ECB) {
                    ValidateIVSize(iv_, cipher_.BlockSize(), "cipher");
                }
                if (mode_ == CipherMode::RandomDelta && (cipher_.BlockSize() & 1)) {
                    throw std::invalid_argument("random delta requires even block size");
                }
            }

            std::vector<std::byte> Transform(std::span<const std::byte> data) {
                if (data.empty()) {
                    return {};
                }
                const auto size = cipher_.BlockSize();
                ValidateBlockAlignedData(data, size, "cipher");
                const bool parallel = mode_ == CipherMode::ECB || mode_ == CipherMode::CTR ||
                    mode_ == CipherMode::RandomDelta ||
                    (decrypt_ && (mode_ == CipherMode::CBC || mode_ == CipherMode::CFB));
                std::vector<std::byte> result;
                if (parallel) {
                    result = ProcessBlocksParallel(data, size, "cipher",
                        [&](std::span<const std::byte> block, std::size_t index) {
                            const auto previous = index == 0 ? std::span<const std::byte>(feedback_) :
                                data.subspan((index - 1) * size, size);
                            return TransformBlock(block, index_ + index, previous);
                        });
                    if (mode_ == CipherMode::CBC || mode_ == CipherMode::CFB) {
                        feedback_.assign(data.end() - static_cast<std::ptrdiff_t>(size), data.end());
                    }
                } else {
                    result.reserve(data.size());
                    for (std::size_t offset = 0; offset < data.size(); offset += size) {
                        AppendBlock(result, TransformBlock(data.subspan(offset, size),
                                                          index_ + offset / size, feedback_));
                    }
                }
                index_ += data.size() / size;
                return result;
            }

        private:
            [[nodiscard]]
            std::vector<std::byte> ApplyCipher(std::span<const std::byte> block, bool decrypt) const {
                auto result = decrypt ? cipher_.DecryptBlock(block) : cipher_.EncryptBlock(block);
                ValidateOutputBlockSize(result, cipher_.BlockSize(), "cipher");
                return result;
            }

            std::vector<std::byte> TransformBlock(std::span<const std::byte> block,
                                                  std::size_t index,
                                                  std::span<const std::byte> previous) {
                switch (mode_) {
                    case CipherMode::ECB:
                        return ApplyCipher(block, decrypt_);
                    case CipherMode::CBC:
                        if (decrypt_) {
                            return XORBlocks(ApplyCipher(block, true), previous);
                        }
                        feedback_ = ApplyCipher(XORBlocks(block, feedback_), false);
                        return feedback_;
                    case CipherMode::PCBC: {
                        auto result = decrypt_ ? XORBlocks(ApplyCipher(block, true), feedback_) :
                            ApplyCipher(XORBlocks(block, feedback_), false);
                        feedback_ = XORBlocks(block, result);
                        return result;
                    }
                    case CipherMode::CFB:
                        if (decrypt_) {
                            return XORBlocks(block, ApplyCipher(previous, false));
                        }
                        feedback_ = XORBlocks(block, ApplyCipher(feedback_, false));
                        return feedback_;
                    case CipherMode::OFB:
                        feedback_ = ApplyCipher(feedback_, false);
                        return XORBlocks(block, feedback_);
                    case CipherMode::CTR:
                        return XORBlocks(block, ApplyCipher(MakeCounterBlock(iv_, index), false));
                    case CipherMode::RandomDelta: {
                        const auto delta = std::span<const std::byte>(iv_).subspan(iv_.size() / 2);
                        return XORBlocks(block, ApplyCipher(MakeRandomDeltaState(iv_, delta, index), false));
                    }
                }
                throw std::invalid_argument("invalid cipher mode");
            }

            const cipher::SymmetricCipher& cipher_;
            CipherMode mode_;
            std::vector<std::byte> iv_;
            std::vector<std::byte> feedback_;
            bool decrypt_;
            std::size_t index_ = 0;
        };

        void WriteChunk(std::ostream& output, std::span<const std::byte> data) {
            if (!data.empty()) {
                output.write(reinterpret_cast<const char*>(data.data()),
                             static_cast<std::streamsize>(data.size()));
            }
            if (!output) {
                throw std::runtime_error("unable to write output stream");
            }
        }

        std::vector<std::byte> ReadChunk(std::istream& input, std::size_t size) {
            std::vector<std::byte> data(size);
            input.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(size));
            if (input.bad() || (input.fail() && !input.eof())) {
                throw std::runtime_error("unable to read input stream");
            }
            data.resize(static_cast<std::size_t>(input.gcount()));
            return data;
        }

        class Mode final : public CipherModeStrategy {
        public:
            Mode(CipherMode mode, std::span<const std::byte> iv)
                : mode_(mode), iv_(iv.begin(), iv.end()) {}

            [[nodiscard]]
            std::vector<std::byte> Encrypt(const cipher::SymmetricCipher& cipher,
                std::span<const std::byte> data, padding::PaddingMode padding_mode) const override {
                BlockProcessor processor(cipher, mode_, iv_, false);
                return processor.Transform(padding::AddPadding(data, cipher.BlockSize(), padding_mode));
            }

            [[nodiscard]]
            std::vector<std::byte> Decrypt(const cipher::SymmetricCipher& cipher,
                std::span<const std::byte> data, padding::PaddingMode padding_mode) const override {
                BlockProcessor processor(cipher, mode_, iv_, true);
                return padding::RemovePadding(processor.Transform(data), cipher.BlockSize(), padding_mode);
            }

            void EncryptStream(const cipher::SymmetricCipher& cipher, std::istream& input,
                std::ostream& output, padding::PaddingMode padding_mode,
                const std::function<void(std::uint64_t)>& progress) const override {
                std::uint64_t processed = 0;
                if (progress) {
                    progress(0);
                }
                BlockProcessor processor(cipher, mode_, iv_, false);
                const auto block_size = cipher.BlockSize();
                const auto chunk_size = std::max<std::size_t>(1, 65536 / block_size) * block_size;
                for (;;) {
                    auto data = ReadChunk(input, chunk_size);
                    const auto input_size = data.size();
                    const bool last = data.size() < chunk_size;
                    if (last) {
                        data = padding::AddPadding(data, block_size, padding_mode);
                    }
                    WriteChunk(output, processor.Transform(data));
                    processed += input_size;
                    if (progress) {
                        progress(processed);
                    }
                    if (last) {
                        break;
                    }
                }
                output.flush();
                if (!output) {
                    throw std::runtime_error("unable to flush output stream");
                }
            }

            void DecryptStream(const cipher::SymmetricCipher& cipher, std::istream& input,
                std::ostream& output, padding::PaddingMode padding_mode,
                const std::function<void(std::uint64_t)>& progress) const override {
                std::uint64_t processed = 0;
                if (progress) {
                    progress(0);
                }
                BlockProcessor processor(cipher, mode_, iv_, true);
                const auto block_size = cipher.BlockSize();
                const auto chunk_size = std::max<std::size_t>(1, 65536 / block_size) * block_size;
                auto data = ReadChunk(input, chunk_size);
                std::size_t pending_zeros = 0;
                bool wrote_data = false;
                const bool had_data = !data.empty();
                for (;;) {
                    auto next = input.eof() ? std::vector<std::byte>{} : ReadChunk(input, chunk_size);
                    const bool last = next.empty();
                    auto plain = processor.Transform(data);
                    if (padding_mode == padding::PaddingMode::Zeros) {
                        auto end = plain.size();
                        while (end > 0 && plain[end - 1] == std::byte{0}) {
                            --end;
                        }
                        if (end != 0) {
                            constexpr std::array<std::byte, 4096> zeros{};
                            while (pending_zeros != 0) {
                                const auto count = std::min(pending_zeros, zeros.size());
                                WriteChunk(output, std::span(zeros).first(count));
                                pending_zeros -= count;
                            }
                            WriteChunk(output, std::span(plain).first(end));
                            wrote_data = true;
                        }
                        pending_zeros += plain.size() - end;
                        if (last && had_data && !wrote_data) {
                            constexpr std::array single_zero{std::byte{0}};
                            WriteChunk(output, single_zero);
                        }
                    } else {
                        if (last) {
                            plain = padding::RemovePadding(plain, block_size, padding_mode);
                        }
                        WriteChunk(output, plain);
                    }
                    processed += data.size();
                    if (progress) {
                        progress(processed);
                    }
                    if (last) {
                        break;
                    }
                    data = std::move(next);
                }
                output.flush();
                if (!output) {
                    throw std::runtime_error("unable to flush output stream");
                }
            }

        private:
            CipherMode mode_;
            std::vector<std::byte> iv_;
        };
    }

    std::unique_ptr<CipherModeStrategy> MakeCipherModeStrategy(
        CipherMode cipher_mode, std::span<const std::byte> iv,
        const std::vector<std::vector<std::byte>>& extra_parameters
    ) {
        if (!extra_parameters.empty()) {
            throw std::invalid_argument("cipher mode does not support extra parameters");
        }
        if (cipher_mode == CipherMode::ECB && !iv.empty()) {
            throw std::invalid_argument("ecb mode does not use IV");
        }
        switch (cipher_mode) {
            case CipherMode::ECB:
            case CipherMode::CBC:
            case CipherMode::PCBC:
            case CipherMode::CFB:
            case CipherMode::OFB:
            case CipherMode::CTR:
            case CipherMode::RandomDelta:
                return std::make_unique<Mode>(cipher_mode, iv);
        }
        throw std::invalid_argument("invalid cipher mode");
    }
}
