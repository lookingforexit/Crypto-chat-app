#include <QStringDecoder>
#include <QtEndian>
#include <algorithm>
#include "client/text_chat.hpp"

namespace client {
    namespace {
        constexpr std::uint64_t kMaxTextCiphertext = static_cast<std::uint64_t>(kMaxTextSize) + 32;

        void ValidateText(QByteArrayView text) {
            if (text.empty() || text.size() > kMaxTextSize) {
                throw std::invalid_argument("invalid text size");
            }
            QStringDecoder decoder(QStringDecoder::Utf8, QStringConverter::Flag::Stateless);
            (void)QString(decoder(text));
            if (decoder.hasError()) {
                throw std::invalid_argument("invalid text encoding");
            }
        }

        auto Deadline() {
            return std::chrono::steady_clock::now() + std::chrono::seconds(30);
        }

        std::span<const std::byte> Bytes(const QByteArray& data) {
            return std::as_bytes(std::span(data.constData(), static_cast<std::size_t>(data.size())));
        }
    }

    QByteArray EncodeText(QByteArrayView text) {
        ValidateText(text);
        QByteArray data(5, '\0');
        qToBigEndian<quint32>(static_cast<quint32>(text.size()), data.data() + 1);
        data.append(text.data(), text.size());
        data.append('\1');

        return data;
    }

    QByteArray DecodeText(QByteArrayView data) {
        if (data.size() < 7 || data.size() > kMaxTextSize + 6 || data[0] != 0 || data.back() != 1 ||
            qFromBigEndian<quint32>(data.data() + 1) != data.size() - 6) {
            throw std::invalid_argument("invalid text payload");
        }
        const auto text = data.sliced(5, data.size() - 6);
        ValidateText(text);

        return text.toByteArray();
    }

    TextChat::TextChat(SecureChatSession& session, protocol::SessionID id,
                       std::function<void(bool, std::uint64_t, std::uint64_t)> progress)
        : session_(session), id_(id), progress_(std::move(progress)) {
        if (session_.State() != protocol::ExchangeState::Ready || session_.IsClosed()) {
            throw std::logic_error("chat isnt ready");
        }
    }

    void TextChat::Control(const std::vector<std::byte>& data) {
        updates_.messages.push_back({network::MessageType::Control, network::EncodeSessionMessage(network::MessageType::Control,
            {id_, QByteArray(reinterpret_cast<const char*>(data.data()), static_cast<qsizetype>(data.size()))})});
    }

    void TextChat::Send(const QByteArray& text, const std::atomic_bool* cancel) {
        if (outgoing_) {
            throw std::logic_error("message is already sending");
        }
        const auto payload = EncodeText(text);
        std::istringstream input(std::string(payload.constData(), static_cast<std::size_t>(payload.size())));
        auto stream = std::make_shared<ChatFile>();
        const auto offer = session_.PrepareTransfer(input, stream->stream, cancel, [&](std::uint64_t done, std::uint64_t total) {
                if (progress_) {
                    progress_(true, done, total);
                }
            });
        const auto message = protocol::DecodeControlMessage(offer, id_);
        const auto& header = std::get<protocol::TransferOffer>(message.payload).message.header;
        outgoing_.emplace(Outgoing{header.transfer_id, std::move(stream), header.ciphertext_size, 0, {}, false, Deadline()});
        updates_.events.push_back({header.transfer_id, TextState::Sending, true, text, 0, header.ciphertext_size});
        Control(offer);
        Next();
    }

    void TextChat::SendFile(const QString& path, const std::atomic_bool* cancel) {
        if (outgoing_) {
            throw std::logic_error("message is already sending");
        }
        auto input = EncodeFile(path, cancel);
        auto file = DecodeFile(input->stream, cancel);
        input->stream.clear();
        input->stream.seekg(0);
        auto stream = std::make_shared<ChatFile>();
        const auto offer = session_.PrepareTransfer(input->stream, stream->stream, cancel, [&](std::uint64_t done, std::uint64_t total) {
                if (progress_) {
                    progress_(true, done, total);
                }
            });
        const auto message = protocol::DecodeControlMessage(offer, id_);
        const auto& header = std::get<protocol::TransferOffer>(message.payload).message.header;
        outgoing_.emplace(Outgoing{header.transfer_id, std::move(stream), header.ciphertext_size, 0, {}, false, Deadline()});

        updates_.events.push_back({.id = header.transfer_id, .state = TextState::Sending, .outgoing = true, .total = header.ciphertext_size, .file = std::move(file)});
        Control(offer);
        Next();
    }

    void TextChat::Next() {
        auto& transfer = *outgoing_;
        transfer.pending = session_.NextChunk(transfer.id);
        if (transfer.pending) {
            updates_.messages.push_back({.type = network::MessageType::PublishChunk, .payload = network::EncodeChunkMessage({id_, *transfer.pending})});
        } else {
            updates_.events.push_back({.id = transfer.id, .state = TextState::WaitingReceipt, .outgoing = true, .text = {}, .done = transfer.total, .total = transfer.total});
            CompleteSending();
        }
    }

    void TextChat::CompleteSending() {
        if (outgoing_ && outgoing_->receipt && !outgoing_->pending && outgoing_->published == outgoing_->total) {
            const auto id = outgoing_->id;
            session_.FinishSending(id);
            updates_.events.push_back({.id = id, .state = TextState::Delivered, .outgoing = true, .text = {}, .done = outgoing_->total, .total = outgoing_->total});
            Remember(id, false);
            outgoing_.reset();
        }
    }

    void TextChat::Remember(const protocol::TransferID& id, bool received) {
        finished_.push_back({.id = id, .received = received});
        if (finished_.size() > 64) {
            finished_.pop_front();
        }
    }

    void TextChat::Receipt(const protocol::TransferID& id) {
        updates_.messages.push_back({.type = network::MessageType::TransferReceived,
            .payload = network::EncodeSessionMessage(network::MessageType::TransferReceived,
                                                     {.session_id = id_, .data = QByteArray(reinterpret_cast<const char*>(id.data()), static_cast<qsizetype>(id.size()))})});
    }

    void TextChat::Receive(const network::ChunkDelivery& delivery, const std::atomic_bool* cancel) {
        if (delivery.session_id != id_) {
            throw std::invalid_argument("text session mismatch");
        }
        const auto& id = delivery.chunk.transfer_id;
        const auto found = incoming_.find(id);
        if (found == incoming_.end()) {
            const auto finished = std::ranges::find_if(finished_, [&](const Finished& item) { return item.id == id; });
            if (finished == finished_.end()) {
                throw std::invalid_argument("unknown text transfer");
            }
            updates_.messages.push_back({.type = network::MessageType::AckChunk, .payload = network::EncodeChunkAck({id_, delivery.delivery_id})});
            if (finished->received) {
                Receipt(id);
            }

            return;
        }
        (void)session_.AcceptChunk(delivery.chunk);
        const auto received = session_.ReceivedBytes(id);
        found->second.deadline = Deadline();
        updates_.messages.push_back({.type = network::MessageType::AckChunk, .payload = network::EncodeChunkAck({.session_id = id_, .delivery_id = delivery.delivery_id})});
        updates_.events.push_back({.id = id, .state = TextState::Receiving, .outgoing = false, .text = {}, .done = received, .total = found->second.total});
        if (received != found->second.total) {

            return;
        }
        ChatFile plaintext;
        try {
            session_.DecryptTransfer(id, plaintext.stream, cancel, [&](std::uint64_t done, std::uint64_t total) {
                if (progress_) {
                    progress_(false, done, total);
                }
            });
        } catch (const OperationCancelled&) {
            Cancel(id, TextState::Cancelled);

            return;
        }
        plaintext.stream.clear();
        plaintext.stream.seekg(0);
        if (plaintext.stream.peek() == 1) {
            std::shared_ptr<ChatFile> file;
            try {
                file = DecodeFile(plaintext.stream, cancel);
            } catch (const OperationCancelled&) {
                Cancel(id, TextState::Cancelled);

                return;
            }
            updates_.events.push_back({.id = id, .state = TextState::Received, .outgoing = false, .done = received, .total = received, .file = std::move(file)});
        } else {
            if (received > kMaxTextCiphertext) {
                throw std::length_error("text ciphertext is too big");
            }
            const std::string bytes{std::istreambuf_iterator<char>(plaintext.stream), {}};
            const auto text = DecodeText(QByteArrayView(bytes.data(), static_cast<qsizetype>(bytes.size())));
            updates_.events.push_back({.id = id, .state = TextState::Received, .outgoing = false, .text = text, .done = received, .total = received});
        }
        session_.FinishReceiving(id);
        Receipt(id);
        Remember(id, true);
        incoming_.erase(found);
    }

    void TextChat::Handle(const network::Message& message, const std::atomic_bool* cancel) {
        if (message.type == network::MessageType::DeliverChunk) {
            Receive(network::DecodeChunkDelivery(message.payload), cancel);

            return;
        }
        if (message.type == network::MessageType::ChunkPublished) {
            const auto receipt = network::DecodeChunkPublished(message.payload);
            if (receipt.session_id != id_) {
                throw std::invalid_argument("text session mismatch");
            }
            if (!outgoing_ || receipt.transfer_id != outgoing_->id) {
                if (std::ranges::none_of(finished_, [&](const Finished& item) { return item.id == receipt.transfer_id; })) {
                    throw std::invalid_argument("unknown text publication");
                }

                return;
            }
            auto& transfer = *outgoing_;
            if (!transfer.pending || transfer.pending->offset != receipt.offset) {
                throw std::invalid_argument("unexpected text publication");
            }
            transfer.published += transfer.pending->data.size();
            transfer.deadline = Deadline();
            updates_.events.push_back({.id = transfer.id, .state = TextState::Sending, .outgoing = true, .text = {}, .done = transfer.published, .total = transfer.total});
            Next();

            return;
        }
        if (message.type == network::MessageType::TransferReceived) {
            const auto [session_id, data] = network::DecodeSessionMessage(message.type, message.payload);
            if (session_id != id_) {
                throw std::invalid_argument("text session mismatch");
            }
            protocol::TransferID id;
            std::ranges::copy(Bytes(data), id.begin());
            if (outgoing_ && outgoing_->id == id) {
                outgoing_->receipt = true;
                CompleteSending();
            } else if (std::ranges::none_of(finished_, [&](const Finished& item) { return item.id == id; })) {
                throw std::invalid_argument("unknown text receipt");
            }

            return;
        }
        if (message.type != network::MessageType::Control) {
            throw std::invalid_argument("invalid text message type");
        }
        const auto [session_id, data] = network::DecodeSessionMessage(message.type, message.payload);
        if (session_id != id_) {
            throw std::invalid_argument("text session mismatch");
        }
        const auto processed = session_.AcceptControl(Bytes(data));
        for (const auto& entry : processed) {
            if (const auto* offer = std::get_if<protocol::TransferOffer>(&entry.payload)) {
                const auto& header = offer->message.header;
                if (header.ciphertext_size == 0 || header.ciphertext_size > kMaxFileSize + 288) {
                    throw std::length_error("text ciphertext is too big");
                }
                if (std::ranges::any_of(processed, [&](const protocol::ControlMessage& pending) {
                    const auto* cancelled = std::get_if<protocol::TransferCancel>(&pending.payload);

                    return cancelled && cancelled->transfer_id == header.transfer_id;
                })) {
                    Remember(header.transfer_id, false);
                    updates_.events.push_back({.id = header.transfer_id, .state = TextState::Cancelled, .outgoing = false});
                    continue;
                }
                auto stream = std::make_shared<ChatFile>();
                session_.StartReceive(header.transfer_id, stream->stream);
                incoming_.emplace(header.transfer_id, Incoming{std::move(stream), header.ciphertext_size, Deadline()});
                updates_.events.push_back({.id = header.transfer_id, .state = TextState::Receiving, .outgoing = false, .text = {}, .done = 0, .total = header.ciphertext_size});
            } else if (const auto* cancelled = std::get_if<protocol::TransferCancel>(&entry.payload)) {
                const auto& id = cancelled->transfer_id;
                if (outgoing_ && outgoing_->id == id) {
                    updates_.events.push_back({.id = id, .state = TextState::Cancelled, .outgoing = true});
                    outgoing_.reset();
                    Remember(id, false);
                }
                if (incoming_.erase(id) != 0) {
                    updates_.events.push_back({.id = id, .state = TextState::Cancelled, .outgoing = false});
                    Remember(id, false);
                }
            }
        }
        for (const auto& session_data : session_.TakeResentControls()) {
            Control(session_data);
        }
        if (const auto resend = session_.CreateResendRequest()) {
            Control(*resend);
        }
    }

    void TextChat::Cancel(const protocol::TransferID& id, TextState state) {
        Control(session_.CancelTransfer(id));
        if (outgoing_ && outgoing_->id == id) {
            updates_.events.push_back({.id = id, .state = state, .outgoing = true});
            outgoing_.reset();
        } else {
            updates_.events.push_back({.id = id, .state = state, .outgoing = false});
            incoming_.erase(id);
        }
        Remember(id, false);
    }

    void TextChat::CancelAll() {
        if (outgoing_) {
            const auto id = outgoing_->id;
            Cancel(id, TextState::Cancelled);
        }
        while (!incoming_.empty()) {
            const auto id = incoming_.begin()->first;
            Cancel(id, TextState::Cancelled);
        }
    }

    void TextChat::Tick(std::chrono::steady_clock::time_point now) {
        if (outgoing_ && now >= outgoing_->deadline) {
            const auto id = outgoing_->id;
            Cancel(id, TextState::Failed);
        }
        for (auto it = incoming_.begin(); it != incoming_.end();) {
            const auto id = it->first;
            const bool expired = now >= it->second.deadline;
            ++it;
            if (expired) {
                Cancel(id, TextState::Failed);
            }
        }
    }

    TextUpdates TextChat::TakeUpdates() {
        auto result = std::move(updates_);
        updates_ = {};

        return result;
    }

    bool TextChat::Sending() const {
        return outgoing_.has_value();
    }
}
