#include "client/secure_chat_session.hpp"

#include <algorithm>
#include <limits>
#include <ranges>
#include <streambuf>

#include "crypto/camellia.hpp"
#include "crypto/rc6.hpp"

namespace client {
    namespace {
        inline constexpr std::size_t kMaxActiveTransfers = 8;
        inline constexpr std::size_t kControlWindow = protocol::kMaxResendCount;

        void CheckCancel(const std::atomic_bool* cancel) {
            if (cancel != nullptr && cancel->load(std::memory_order_relaxed)) {
                throw OperationCancelled();
            }
        }

        std::uint64_t StreamSize(std::istream& input) {
            input.clear();
            input.seekg(0, std::ios::end);
            const auto size = input.tellg();

            if (!input || size < std::streampos(0)) {
                throw std::runtime_error("invalid transfer stream");
            }

            input.seekg(0, std::ios::beg);

            if (!input) {
                throw std::runtime_error("invalid transfer stream");
            }

            return static_cast<std::uint64_t>(static_cast<std::streamoff>(size));
        }

        class TransferBuffer final : public std::streambuf {
        public:
            TransferBuffer(std::istream& input, const std::atomic_bool* cancel)
                : input_(input.rdbuf()), cancel_(cancel) {}

        protected:
            std::streamsize xsgetn(char* output, std::streamsize count) override {
                std::streamsize total = 0;

                while (total < count) {
                    CheckCancel(cancel_);
                    const auto size = std::min<std::streamsize>(count - total, 64 << 10);
                    const auto read = input_->sgetn(output + total, size);
                    total += read;

                    if (read != size) {
                        break;
                    }
                }

                return total;
            }

            int_type underflow() override {
                CheckCancel(cancel_);
                return input_->sgetc();
            }

            int_type uflow() override {
                CheckCancel(cancel_);
                return input_->sbumpc();
            }

        private:
            std::streambuf* input_;
            const std::atomic_bool* cancel_;
        };
    }

    SecureChatSession::SecureChatSession(
        protocol::Role role,
        protocol::SessionParams params,
        protocol::SessionID session_id,
        std::uint64_t max_ciphertext_size
    )
        : params_(params), session_id_(session_id), exchange_(role, params),
          max_ciphertext_size_(max_ciphertext_size) {
        if (max_ciphertext_size_ < 16 || max_ciphertext_size_ > (std::uint64_t{1} << 32)) {
            throw std::invalid_argument("invalid transfer size limit");
        }
    }

    std::vector<std::byte> SecureChatSession::CreateRequest() {
        RequireOpen();
        return exchange_.CreateRequest();
    }

    std::vector<std::byte> SecureChatSession::AcceptRequest(std::span<const std::byte> data) {
        RequireOpen();
        return exchange_.AcceptRequest(data);
    }

    void SecureChatSession::AcceptResponse(std::span<const std::byte> data) {
        RequireOpen();
        exchange_.AcceptResponse(data);
    }

    protocol::ExchangeState SecureChatSession::State() const noexcept {
        return exchange_.State();
    }

    bool SecureChatSession::IsClosed() const noexcept {
        return closed_;
    }

    void SecureChatSession::RequireOpen() const {
        if (closed_) {
            throw std::logic_error("session is closed");
        }
    }

    void SecureChatSession::Close() {
        closed_ = true;
        outgoing_.clear();
        incoming_.clear();
        sent_controls_.clear();
        pending_controls_.clear();
        received_resend_requests_.clear();
        resent_controls_.clear();
    }

    void SecureChatSession::RequireReady() const {
        RequireOpen();
        if (State() != protocol::ExchangeState::Ready) {
            throw std::logic_error("session isnt ready");
        }
    }

    std::unique_ptr<crypto::cipher::SymmetricCipher> SecureChatSession::MakeCipher() const {
        if (params_.algorithm == crypto::Algorithm::RC6) {
            return std::make_unique<crypto::cipher::RC6>();
        }

        return std::make_unique<crypto::cipher::Camellia>();
    }

    std::vector<std::byte> SecureChatSession::MakeIV() const {
        if (params_.cipher_mode == crypto::modes::CipherMode::ECB) {
            return {};
        }

        auto iv = crypto::GenerateRandomBytes(16);

        if (params_.cipher_mode == crypto::modes::CipherMode::RandomDelta) {
            iv.back() |= std::byte{1};
        }

        return iv;
    }

    std::vector<std::byte> SecureChatSession::SendControl(
        const protocol::ControlPayload& payload
    ) {
        if (next_send_control_ == std::numeric_limits<std::uint64_t>::max()) {
            throw std::overflow_error("control sequence overflowed");
        }

        protocol::ControlMessage msg{session_id_, next_send_control_, payload};
        auto data = protocol::EncodeControlMessage(msg);
        sent_controls_.emplace(next_send_control_, data);
        ++next_send_control_;

        if (sent_controls_.size() > kControlWindow) {
            sent_controls_.erase(sent_controls_.begin());
        }

        return data;
    }

    std::vector<std::byte> SecureChatSession::PrepareTransfer(
        std::istream& input,
        std::iostream& ciphertext,
        const std::atomic_bool* cancel,
        const TransferProgress& progress
    ) {
        RequireReady();
        CheckCancel(cancel);

        if (outgoing_.size() >= kMaxActiveTransfers) {
            throw std::length_error("too many outgoing transfers");
        }

        if (next_message_ == std::numeric_limits<std::uint64_t>::max()) {
            throw std::overflow_error("message sequence overflowed");
        }

        if (input.rdbuf() == ciphertext.rdbuf() || StreamSize(ciphertext) != 0) {
            throw std::invalid_argument("invalid ciphertext output");
        }

        ciphertext.seekp(0, std::ios::beg);

        if (!ciphertext) {
            throw std::runtime_error("invalid ciphertext output");
        }

        const auto input_size = StreamSize(input);

        if (input_size > max_ciphertext_size_ - 16) {
            throw std::length_error("transfer is too big");
        }

        protocol::SecureMessageHeader header{};
        header.session_id = session_id_;
        header.sequence = next_message_++;
        header.iv = MakeIV();
        const auto id = crypto::GenerateRandomBytes(header.transfer_id.size());
        std::ranges::copy(id, header.transfer_id.begin());

        if (outgoing_.contains(header.transfer_id) || incoming_.contains(header.transfer_id)) {
            throw std::runtime_error("transfer id collision");
        }

        auto cipher = MakeCipher();
        cipher->SetKey(exchange_.Keys().encryption);
        auto mode = crypto::modes::MakeCipherModeStrategy(params_.cipher_mode, header.iv);
        TransferBuffer buffer(input, cancel);
        std::istream source(&buffer);
        source.exceptions(std::ios::badbit);
        if (progress && input_size != 0) {
            progress(0, input_size);
        }
        mode->EncryptStream(*cipher, source, ciphertext, params_.padding_mode, [&](std::uint64_t done) {
            CheckCancel(cancel);
            if (progress && done < input_size) {
                progress(done, input_size);
            }
        });
        ciphertext.flush();

        if (!ciphertext) {
            throw std::runtime_error("unable to write ciphertext");
        }

        CheckCancel(cancel);
        auto reader = std::make_unique<CiphertextReader>(ciphertext, header, cancel);

        if (reader->Message().header.ciphertext_size > max_ciphertext_size_) {
            throw std::length_error("transfer is too big");
        }

        if (progress) {
            progress(input_size, input_size);
        }
        CheckCancel(cancel);
        protocol::TransferOffer offer{reader->Message()};
        outgoing_.emplace(header.transfer_id, std::move(reader));

        try {
            return SendControl(offer);
        } catch (...) {
            outgoing_.erase(header.transfer_id);
            throw;
        }
    }

    std::optional<protocol::TransferChunk> SecureChatSession::NextChunk(
        const protocol::TransferID& id,
        const std::atomic_bool* cancel
    ) {
        RequireReady();
        const auto found = outgoing_.find(id);

        if (found == outgoing_.end()) {
            throw std::invalid_argument("unknown outgoing transfer");
        }

        return found->second->Next(cancel);
    }

    void SecureChatSession::FinishSending(const protocol::TransferID& id) {
        RequireReady();

        if (outgoing_.erase(id) == 0) {
            throw std::invalid_argument("unknown outgoing transfer");
        }
    }

    std::vector<std::byte> SecureChatSession::CancelTransfer(const protocol::TransferID& id) {
        RequireReady();

        if (!outgoing_.contains(id) && !incoming_.contains(id)) {
            throw std::invalid_argument("unknown transfer");
        }

        auto data = SendControl(protocol::TransferCancel{id});
        outgoing_.erase(id);
        incoming_.erase(id);

        return data;
    }

    void SecureChatSession::ValidateOffer(
        const protocol::SecureMessage& message,
        const std::set<protocol::TransferID>& incoming,
        const std::set<protocol::TransferID>& outgoing,
        std::optional<std::uint64_t> last_sequence
    ) const {
        const auto& header = message.header;

        if (header.ciphertext_size > max_ciphertext_size_ || header.ciphertext_size % 16 != 0) {
            throw std::invalid_argument("invalid ciphertext size");
        }

        const auto expected_iv_size = params_.cipher_mode == crypto::modes::CipherMode::ECB ? 0u : 16u;

        if (header.iv.size() != expected_iv_size) {
            throw std::invalid_argument("invalid session IV size");
        }

        if (params_.cipher_mode == crypto::modes::CipherMode::RandomDelta &&
            (std::to_integer<unsigned>(header.iv.back()) & 1) == 0) {
            throw std::invalid_argument("invalid random delta IV");
        }

        if (last_sequence && header.sequence <= *last_sequence) {
            throw std::invalid_argument("repeated message sequence");
        }

        if (incoming.contains(header.transfer_id) || outgoing.contains(header.transfer_id)) {
            throw std::invalid_argument("repeated transfer id");
        }

        if (incoming.size() >= kMaxActiveTransfers) {
            throw std::length_error("too many incoming transfers");
        }
    }

    void SecureChatSession::ApplyControl(const protocol::ControlMessage& msg) {
        if (const auto* offer = std::get_if<protocol::TransferOffer>(&msg.payload)) {
            incoming_.emplace(offer->message.header.transfer_id, IncomingTransfer{offer->message, nullptr, {}});
            last_received_message_ = offer->message.header.sequence;
        } else {
            const auto& id = std::get<protocol::TransferCancel>(msg.payload).transfer_id;
            incoming_.erase(id);
            outgoing_.erase(id);
        }
    }

    std::vector<protocol::ControlMessage> SecureChatSession::AcceptControl(std::span<const std::byte> data) {
        RequireReady();
        auto msg = protocol::DecodeControlMessage(data, session_id_);

        if (std::holds_alternative<protocol::ResendRequest>(msg.payload)) {
            HandleResendRequest(msg);
            return {};
        }

        if (msg.sequence < next_receive_control_) {
            return {};
        }

        if (msg.sequence == std::numeric_limits<std::uint64_t>::max() ||
            msg.sequence - next_receive_control_ >= kControlWindow) {
            throw std::invalid_argument("control sequence outside window");
        }

        const auto found = pending_controls_.find(msg.sequence);

        if (found != pending_controls_.end()) {
            const auto previous = protocol::EncodeControlMessage(found->second);

            if (!std::ranges::equal(previous, data)) {
                throw std::invalid_argument("conflicting control msg");
            }
        } else {
            pending_controls_.emplace(msg.sequence, std::move(msg));
        }

        std::set<protocol::TransferID> incoming;
        std::set<protocol::TransferID> outgoing;

        for (const auto &key: incoming_ | std::views::keys) {
            incoming.insert(key);
        }

        for (const auto &key: outgoing_ | std::views::keys) {
            outgoing.insert(key);
        }

        auto last_sequence = last_received_message_;
        auto sequence = next_receive_control_;
        std::vector<protocol::ControlMessage> processed;
        processed.reserve(pending_controls_.size());

        while (true) {
            const auto next = pending_controls_.find(sequence);

            if (next == pending_controls_.end()) {
                break;
            }

            if (const auto* offer = std::get_if<protocol::TransferOffer>(&next->second.payload)) {
                try {
                    ValidateOffer(offer->message, incoming, outgoing, last_sequence);
                } catch (const std::logic_error&) {
                    pending_controls_.erase(next);
                    throw;
                }

                incoming.insert(offer->message.header.transfer_id);
                last_sequence = offer->message.header.sequence;
            } else {
                const auto& id = std::get<protocol::TransferCancel>(next->second.payload).transfer_id;
                incoming.erase(id);
                outgoing.erase(id);
            }

            processed.push_back(next->second);
            ++sequence;
        }

        for (const auto& control : processed) {
            ApplyControl(control);
            pending_controls_.erase(next_receive_control_);
            ++next_receive_control_;
        }

        return processed;
    }

    std::vector<std::byte> SecureChatSession::ResendControl(std::uint64_t sequence) const {
        RequireReady();
        const auto found = sent_controls_.find(sequence);

        if (found == sent_controls_.end()) {
            throw std::out_of_range("control msg isnt available");
        }

        return found->second;
    }

    std::optional<std::uint64_t> SecureChatSession::MissingControlSequence() const noexcept {
        if (!pending_controls_.empty() && pending_controls_.begin()->first > next_receive_control_) {
            return next_receive_control_;
        }

        return std::nullopt;
    }

    std::optional<std::vector<std::byte>> SecureChatSession::CreateResendRequest() {
        RequireReady();
        const auto missing = MissingControlSequence();

        if (!missing) {
            return std::nullopt;
        }

        if (next_resend_request_ == std::numeric_limits<std::uint64_t>::max()) {
            throw std::overflow_error("resend sequence exhausted");
        }

        protocol::ControlMessage msg{
            .session_id = session_id_, .sequence = next_resend_request_,
            .payload = protocol::ResendRequest{
                .first_sequence = *missing,
                .last_sequence = pending_controls_.begin()->first - 1
            }
        };
        auto data = protocol::EncodeControlMessage(msg);
        ++next_resend_request_;

        return data;
    }

    void SecureChatSession::HandleResendRequest(const protocol::ControlMessage& msg) {
        if (msg.sequence == std::numeric_limits<std::uint64_t>::max()) {
            throw std::invalid_argument("invalid resend sequence");
        }

        if (received_resend_requests_.contains(msg.sequence) ||
            (last_resend_request_ && msg.sequence <= *last_resend_request_ &&
             *last_resend_request_ - msg.sequence >= kControlWindow)) {
            return;
        }

        const auto&[first_sequence, last_sequence] = std::get<protocol::ResendRequest>(msg.payload);
        const auto count = last_sequence - first_sequence + 1;
        std::vector<std::vector<std::byte>> records;
        records.reserve(count);

        for (auto sequence = first_sequence;; ++sequence) {
            const auto found = sent_controls_.find(sequence);

            if (found == sent_controls_.end()) {
                Close();
                throw std::runtime_error("control msg isnt available");
            }

            records.push_back(found->second);

            if (sequence == last_sequence) {
                break;
            }
        }

        if (count > kControlWindow - resent_controls_.size()) {
            throw std::length_error("too many resend replies");
        }

        resent_controls_.reserve(resent_controls_.size() + count);
        received_resend_requests_.insert(msg.sequence);

        for (auto& record : records) {
            resent_controls_.push_back(std::move(record));
        }

        if (!last_resend_request_ || msg.sequence > *last_resend_request_) {
            last_resend_request_ = msg.sequence;
        }

        while (!received_resend_requests_.empty() &&
               *last_resend_request_ - *received_resend_requests_.begin() >= kControlWindow) {
            received_resend_requests_.erase(received_resend_requests_.begin());
        }
    }

    std::vector<std::vector<std::byte>> SecureChatSession::TakeResentControls() {
        RequireReady();
        std::vector<std::vector<std::byte>> result;
        result.swap(resent_controls_);

        return result;
    }

    void SecureChatSession::StartReceive(const protocol::TransferID& id, std::iostream& ciphertext) {
        RequireReady();
        const auto found = incoming_.find(id);

        if (found == incoming_.end()) {
            throw std::invalid_argument("unknown incoming transfer");
        }

        auto& transfer = found->second;

        if (transfer.receiver) {
            throw std::logic_error("transfer already started");
        }

        transfer.receiver = std::make_unique<CiphertextReceiver>(ciphertext, transfer.message, max_ciphertext_size_);
        transfer.ciphertext = &ciphertext;
    }

    bool SecureChatSession::AcceptChunk(const protocol::TransferChunk& chunk, const std::atomic_bool* cancel) {
        RequireReady();
        const auto found = incoming_.find(chunk.transfer_id);

        if (found == incoming_.end() || !found->second.receiver) {
            throw std::invalid_argument("incoming transfer wasnt started");
        }

        return found->second.receiver->Accept(chunk, cancel);
    }

    std::uint64_t SecureChatSession::ReceivedBytes(const protocol::TransferID& id) const {
        RequireReady();
        const auto found = incoming_.find(id);

        if (found == incoming_.end() || !found->second.receiver) {
            throw std::invalid_argument("incoming transfer wasnt started");
        }

        return found->second.receiver->ReceivedBytes();
    }

    void SecureChatSession::DecryptTransfer(
        const protocol::TransferID& id,
        std::ostream& output,
        const std::atomic_bool* cancel,
        const TransferProgress& progress
    ) {
        RequireReady();
        const auto found = incoming_.find(id);

        if (found == incoming_.end() || !found->second.receiver) {
            throw std::invalid_argument("incoming transfer wasnt started");
        }

        auto&[message, ciphertext, receiver, decrypted] = found->second;
        if (decrypted) {
            throw std::invalid_argument("transfer is already decrypted");
        }

        if (output.rdbuf() == ciphertext->rdbuf()) {
            throw std::invalid_argument("invalid plaintext output");
        }

        if (!receiver->Complete()) {
            throw std::logic_error("transfer has missing fragments");
        }
        ciphertext->clear();
        ciphertext->seekg(0, std::ios::beg);
        if (!*ciphertext) {
            throw std::runtime_error("unable to rewind ciphertext");
        }
        auto cipher = MakeCipher();
        cipher->SetKey(exchange_.Keys().encryption);
        auto mode = crypto::modes::MakeCipherModeStrategy(params_.cipher_mode, message.header.iv);
        TransferBuffer buffer(*ciphertext, cancel);
        std::istream source(&buffer);
        source.exceptions(std::ios::badbit);
        const auto total = message.header.ciphertext_size;
        if (progress && total != 0) {
            progress(0, total);
        }
        mode->DecryptStream(*cipher, source, output, params_.padding_mode, [&](std::uint64_t done) {
            CheckCancel(cancel);
            if (progress && done < total) {
                progress(done, total);
            }
        });
        output.flush();

        if (!output) {
            throw std::runtime_error("unable to write plaintext");
        }

        CheckCancel(cancel);
        if (progress) {
            progress(total, total);
        }
        CheckCancel(cancel);
        decrypted = true;
    }

    void SecureChatSession::FinishReceiving(const protocol::TransferID& id) {
        RequireReady();
        const auto found = incoming_.find(id);
        if (found == incoming_.end() || !found->second.decrypted) {
            throw std::logic_error("transfer isnt decrypted");
        }
        incoming_.erase(found);
    }
}
