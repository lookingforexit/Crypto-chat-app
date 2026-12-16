#include <stdexcept>
#include "client/room_client.hpp"

namespace client {
    network::Message RoomClient::Wrap(const std::vector<std::byte>& data) const {
        return {network::MessageType::KeyExchange, network::EncodeSessionMessage(network::MessageType::KeyExchange,
            {room_->session_id, QByteArray(reinterpret_cast<const char*>(data.data()), static_cast<qsizetype>(data.size()))})};
    }

    std::optional<network::Message> RoomClient::Apply(const network::RoomEvent& event) {
        (void)network::EncodeRoomEvent(event);
        if (event.status != network::RoomStatus::Success) {

            return std::nullopt;
        }
        if (event.state == network::RoomState::Closed) {
            Close(event.id);

            return std::nullopt;
        }
        if (event.state == network::RoomState::Waiting || event.state == network::RoomState::Invited) {
            if (room_ || (event.state == network::RoomState::Waiting && event.role != protocol::Role::Initiator) ||
                (event.state == network::RoomState::Invited && event.role != protocol::Role::Responder)) {
                throw std::logic_error("unexpected room invitation");
            }
            room_ = event;

            return std::nullopt;
        }
        if (!room_ || event.id != room_->id || event.role != room_->role ||
            event.peer != room_->peer || event.login != room_->login ||
            event.params.algorithm != room_->params.algorithm || event.params.key_size != room_->params.key_size ||
            event.params.cipher_mode != room_->params.cipher_mode || event.params.padding_mode != room_->params.padding_mode) {
            throw std::invalid_argument("unexpected room params");
        }
        if (event.state == network::RoomState::Disconnected || event.state == network::RoomState::WaitingPeer) {
            if (event.session_id != room_->session_id) {
                throw std::invalid_argument("unexpected room session");
            }
            session_.reset();
            room_ = event;

            return std::nullopt;
        }
        if (session_ || (last_session_ && *last_session_ == event.session_id)) {
            throw std::invalid_argument("unexpected room session");
        }
        auto session = std::make_shared<SecureChatSession>(event.role, event.params, event.session_id);
        last_session_ = event.session_id;
        room_ = event;
        session_ = std::move(session);
        if (event.role == protocol::Role::Initiator) {

            return Wrap(session_->CreateRequest());
        }

        return std::nullopt;
    }

    std::optional<network::Message> RoomClient::Exchange(const network::SessionMessage& message) {
        if (!room_ || !session_ || message.session_id != room_->session_id) {
            throw std::invalid_argument("unexpected room key exchange");
        }
        const auto bytes = std::as_bytes(std::span(message.data.constData(), static_cast<std::size_t>(message.data.size())));
        if (room_->role == protocol::Role::Responder) {

            return Wrap(session_->AcceptRequest(bytes));
        }
        session_->AcceptResponse(bytes);

        return std::nullopt;
    }

    void RoomClient::Close(const protocol::SessionID& id) {
        if (room_ && room_->id == id) {
            Reset();
        }
    }

    void RoomClient::Reset() {
        session_.reset();
        room_.reset();
        last_session_.reset();
    }

    bool RoomClient::IsReady() const {
        return session_ && session_->State() == protocol::ExchangeState::Ready;
    }

    const std::optional<network::RoomEvent>& RoomClient::Current() const {
        return room_;
    }

    SecureChatSession& RoomClient::Session() {
        if (!IsReady()) {
            throw std::logic_error("room isnt ready");
        }

        return *session_;
    }
    std::shared_ptr<SecureChatSession> RoomClient::SharedSession() {
        (void)Session();

        return session_;
    }

}
