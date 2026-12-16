#include <iterator>
#include "client/text_worker.hpp"

namespace client {
    namespace {
        SecureChatSession& RequireSession(const std::shared_ptr<SecureChatSession>& session) {
            if (!session) {
                throw std::invalid_argument("invalid text session");
            }

            return *session;
        }
    }

    TextWorker::TextWorker(std::shared_ptr<SecureChatSession> session, protocol::SessionID id)
        : session_(std::move(session)), chat_(RequireSession(session_), id, [this](bool encrypt, std::uint64_t done, std::uint64_t total) {
            std::lock_guard lock(mutex_);
            (encrypt ? updates_.encryption : updates_.decryption) = CryptoProgress{done, total};
        }), worker_([this] { Run(); }) {}

    TextWorker::~TextWorker() {
        {
            std::lock_guard lock(mutex_);
            stopping_ = true;
        }
        cancel_.store(true);
        ready_.notify_one();
        worker_.join();
    }

    void TextWorker::Submit(std::variant<QByteArray, QString, network::Message> command) {
        {
            std::lock_guard lock(mutex_);
            if (failed_) {
                throw std::logic_error("text worker stopped");
            }
            if (commands_.size() >= 128) {
                throw std::length_error("too many text commands");
            }
            commands_.push_back(std::move(command));
        }
        ready_.notify_one();
    }

    void TextWorker::Send(QByteArray text) {
        (void)EncodeText(text);
        Submit(std::move(text));
    }

    void TextWorker::SendFile(QString path) {
        Submit(std::move(path));
    }

    void TextWorker::Handle(network::Message message) {
        Submit(std::move(message));
    }

    void TextWorker::Cancel() {
        cancel_.store(true);
        ready_.notify_one();
    }

    TextUpdates TextWorker::TakeUpdates() {
        std::lock_guard lock(mutex_);
        auto result = std::move(updates_);
        updates_ = {};

        return result;
    }

    void TextWorker::Run() {
        for (;;) {
            std::optional<std::variant<QByteArray, QString, network::Message>> command;
            {
                std::unique_lock lock(mutex_);
                ready_.wait_for(lock, std::chrono::milliseconds(100), [&] { return stopping_ || cancel_.load() || !commands_.empty(); });
                if (stopping_) {

                    return;
                }
                if (!commands_.empty()) {
                    command = std::move(commands_.front());
                    commands_.pop_front();
                }
            }
            std::string error;
            bool cancelled_send = false;
            std::string send_error;
            try {
                if (command) {
                    if (const auto* text = std::get_if<QByteArray>(&*command)) {
                        try {
                            chat_.Send(*text, &cancel_);
                        } catch (const OperationCancelled&) {
                            cancelled_send = true;
                        } catch (const std::exception& exception) {
                            if (chat_.Sending()) {
                                throw;
                            }
                            send_error = exception.what();
                        }
                    } else if (const auto* path = std::get_if<QString>(&*command)) {
                        try {
                            chat_.SendFile(*path, &cancel_);
                        } catch (const OperationCancelled&) {
                            cancelled_send = true;
                        } catch (const std::exception& exception) {
                            if (chat_.Sending()) {
                                throw;
                            }
                            send_error = exception.what();
                        }
                    } else {
                        chat_.Handle(std::get<network::Message>(*command), &cancel_);
                    }
                }
                if (cancel_.exchange(false)) {
                    chat_.CancelAll();
                }
                chat_.Tick();
            } catch (const std::exception& exception) {
                error = exception.what();
            }
            auto output = chat_.TakeUpdates();
            if (!send_error.empty()) {
                output.events.push_back({.id = {}, .state = TextState::Failed, .outgoing = true, .error = std::move(send_error)});
            }
            if (cancelled_send) {
                output.events.push_back({.id = {}, .state = TextState::Cancelled, .outgoing = true});
            }
            {
                std::lock_guard lock(mutex_);
                if (updates_.messages.size() + output.messages.size() > 256 || updates_.events.size() + output.events.size() > 512) {
                    error = "too many pending text updates";
                }
                if (!error.empty()) {
                    updates_.error = std::move(error);
                    failed_ = true;

                    return;
                }
                updates_.messages.insert(updates_.messages.end(), std::make_move_iterator(output.messages.begin()), std::make_move_iterator(output.messages.end()));
                updates_.events.insert(updates_.events.end(), std::make_move_iterator(output.events.begin()), std::make_move_iterator(output.events.end()));
            }
        }
    }
}
