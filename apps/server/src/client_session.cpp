#include <stdexcept>
#include <chrono>
#include "server/client_session.hpp"

namespace server {
    ClientSession::ClientSession(SessionServer& sessions, UserStore& users, ContactStore& contacts, ClientID client)
        : sessions_(sessions), auth_(users), contacts_(contacts), client_(client) {}

    std::optional<network::Message> ClientSession::Handle(const network::Message& message) {
        if (!greeted_) {
            if (message.type != network::MessageType::Hello || !message.payload.isEmpty()) {
                throw std::invalid_argument("invalid client hello");
            }
            sessions_.Handle(client_, message);
            greeted_ = true;

            return std::nullopt;
        }
        if (message.type == network::MessageType::RegisterRequest || message.type == network::MessageType::LoginRequest) {

            return auth_.Handle(message);
        }
        if (!auth_.CurrentUser()) {
            throw std::logic_error("user isnt authenticated");
        }
        if (message.type == network::MessageType::ContactRequest) {
            const auto request = network::DecodeContactRequest(message.payload);
            const auto reply = [&](network::ContactStatus status) {
                return network::Message{network::MessageType::ContactReply,
                    network::EncodeContactReply({request.action, status})};
            };
            if (pending_contacts_.valid()) {

                return reply(network::ContactStatus::Busy);
            }
            try {
                auto pending = contacts_.Contacts(auth_.CurrentUser()->id, request);
                if (!pending.valid()) {
                    throw std::runtime_error("invalid contact store result");
                }
                pending_contacts_ = std::move(pending);
                contact_action_ = request.action;

                return std::nullopt;
            } catch (const std::invalid_argument&) {

                return reply(network::ContactStatus::InvalidInput);
            } catch (const std::length_error&) {

                return reply(network::ContactStatus::Busy);
            } catch (const std::exception&) {

                return reply(network::ContactStatus::ServerError);
            }
        }
        sessions_.Handle(client_, message);

        return std::nullopt;
    }

    std::optional<network::Message> ClientSession::Poll() {
        if (auto reply = auth_.Poll()) {

            return reply;
        }
        if (!pending_contacts_.valid() || pending_contacts_.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {

            return std::nullopt;
        }
        auto pending = std::move(pending_contacts_);
        try {
            auto reply = pending.get();
            if (reply.action != contact_action_) {
                throw std::runtime_error("unexpected contact result");
            }

            return network::Message{network::MessageType::ContactReply, network::EncodeContactReply(reply)};
        } catch (const std::exception&) {

            return network::Message{network::MessageType::ContactReply,
                network::EncodeContactReply({contact_action_, network::ContactStatus::ServerError})};
        }
    }

    const std::optional<User>& ClientSession::CurrentUser() const noexcept {
        return auth_.CurrentUser();
    }
}
