#include <algorithm>
#include <stdexcept>
#include "server/room_server.hpp"

namespace server {
    RoomServer::RoomServer(SessionServer& sessions, ContactStore& contacts) : sessions_(sessions), contacts_(contacts) {}

    void RoomServer::Bind(ClientID client, const User& user) {
        if (client == 0 || user.id <= 0) {
            throw std::invalid_argument("invalid room user");
        }
        const auto [found, inserted] = users_.try_emplace(client, user);
        if (!inserted && found->second.id != user.id) {
            throw std::logic_error("connection user changed");
        }
    }

    bool RoomServer::Busy(ClientID client) const {
        std::size_t count = 0;
        for (const auto& [owner, pending] : pending_) {
            count += owner == client || pending.peer == client;
        }
        for (const auto& [id, room] : rooms_) {
            count += room.clients[0] == client || room.clients[1] == client;
        }

        return count >= 8;
    }

    bool RoomServer::Exists(ClientID first, ClientID second) const {
        for (const auto& [owner, pending] : pending_) {
            if ((owner == first && pending.peer == second) || (owner == second && pending.peer == first)) {

                return true;
            }
        }
        return std::ranges::any_of(rooms_, [&](const auto& entry) {
            const auto& clients = entry.second.clients;

            return (clients[0] == first && clients[1] == second) || (clients[0] == second && clients[1] == first);
        });
    }

    void RoomServer::Error(ClientID client, network::RoomStatus status, const protocol::SessionID& id) {
        events_.push_back({client, {network::MessageType::RoomEvent,
            network::EncodeRoomEvent({network::RoomState::Waiting, status, id})}, false});
    }

    void RoomServer::Notify(const Room& room, std::size_t participant, network::RoomState state) {
        const auto& peer = room.users[1 - participant];
        network::RoomEvent event{state, network::RoomStatus::Success, room.id,
            participant == 0 ? protocol::Role::Initiator : protocol::Role::Responder, peer.id, peer.login, room.params, room.session_id};
        events_.push_back({room.clients[participant], {network::MessageType::RoomEvent, network::EncodeRoomEvent(event)}, false});
    }

    void RoomServer::Close(const protocol::SessionID& id) {
        const auto found = rooms_.find(id);
        if (found == rooms_.end()) {

            return;
        }
        const auto& room = found->second;
        if (room.opened) {
            sessions_.CloseSession(room.session_id);
        }
        std::erase_if(events_, [&](const ServerEvent& event) {
            const auto decoded = network::DecodeRoomEvent(event.message.payload);

            return decoded.status == network::RoomStatus::Success && decoded.id == id;
        });
        for (std::size_t i = 0; i < room.clients.size(); ++i) {
            if (users_.contains(room.clients[i])) {
                Notify(room, i, network::RoomState::Closed);
            }
        }
        rooms_.erase(found);
    }

    void RoomServer::Leave(Room& room, ClientID client, bool both) {
        if (room.opened) {
            sessions_.CloseSession(room.session_id);
        }
        room.opened = false;
        room.ready = false;
        room.paused = true;
        room.permission = {};
        if (both) {
            room.attached = {false, false};
        } else {
            room.attached[room.clients[0] == client ? 0 : 1] = false;
        }
        std::erase_if(events_, [&](const ServerEvent& event) {
            const auto decoded = network::DecodeRoomEvent(event.message.payload);

            return decoded.status == network::RoomStatus::Success && decoded.id == room.id;
        });
        for (std::size_t i = 0; i < 2; ++i) {
            Notify(room, i, room.attached[i] ? network::RoomState::WaitingPeer : network::RoomState::Disconnected);
        }
    }

    void RoomServer::RemoveClient(ClientID client) {
        users_.erase(client);
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (it->first == client || it->second.peer == client) {
                if (it->first != client) {
                    Error(it->first, network::RoomStatus::Offline);
                }
                it = pending_.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = rooms_.begin(); it != rooms_.end();) {
            const auto id = it->first;
            const bool participant = it->second.clients[0] == client || it->second.clients[1] == client;
            ++it;
            if (participant) {
                Close(id);
            }
        }
        std::erase_if(events_, [client](const ServerEvent& event) { return event.client == client; });
    }

    void RoomServer::Handle(ClientID client, const network::RoomRequest& request) {
        if (!users_.contains(client)) {
            throw std::logic_error("user isnt authenticated");
        }
        (void)network::EncodeRoomRequest(request);
        if (request.action == network::RoomAction::Create) {
            if (pending_.contains(client) || Busy(client) || rooms_.size() + pending_.size() >= 32) {
                Error(client, network::RoomStatus::Busy);

                return;
            }
            ClientID peer = 0;
            for (const auto& [id, user] : users_) {
                if (user.id == request.peer && user.id != users_.at(client).id) {
                    if (peer != 0) {
                        Error(client, network::RoomStatus::Busy);

                        return;
                    }
                    peer = id;
                }
            }
            if (peer == 0 || Busy(peer) || Exists(client, peer)) {
                Error(client, peer == 0 ? network::RoomStatus::Offline : network::RoomStatus::Busy);

                return;
            }
            try {
                auto permission = contacts_.IsContact(users_.at(client).id, request.peer);
                if (!permission.valid()) {
                    throw std::runtime_error("invalid contact result");
                }
                pending_.emplace(client, Pending{peer, request.params, std::move(permission),
                    std::chrono::steady_clock::now() + std::chrono::seconds(10)});
            } catch (const std::exception&) {
                Error(client, network::RoomStatus::ServerError);
            }

            return;
        }
        const auto found = rooms_.find(request.id);
        if (found == rooms_.end() || (found->second.clients[0] != client && found->second.clients[1] != client)) {
            Error(client, network::RoomStatus::NotFound, request.id);

            return;
        }
        auto& room = found->second;
        if (request.action == network::RoomAction::Close) {
            Close(request.id);

            return;
        }
        if (request.action == network::RoomAction::Leave || request.action == network::RoomAction::LeaveBoth) {
            Leave(room, client, request.action == network::RoomAction::LeaveBoth);

            return;
        }
        const auto participant = room.clients[0] == client ? 0u : 1u;
        if (room.attached[participant] || room.opened || room.permission.valid()) {
            Error(client, network::RoomStatus::Busy, request.id);

            return;
        }
        room.attached[participant] = true;
        if (room.paused) {
            for (std::size_t i = 0; i < 2; ++i) {
                Notify(room, i, room.attached[i] ? network::RoomState::WaitingPeer : network::RoomState::Disconnected);
            }
            if (!room.attached[0] || !room.attached[1]) {

                return;
            }
        }
        try {
            room.permission = contacts_.IsContact(room.users[0].id, room.users[1].id);
            if (!room.permission.valid()) {
                throw std::runtime_error("invalid contact result");
            }
            room.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        } catch (const std::exception&) {
            Close(request.id);
            Error(client, network::RoomStatus::ServerError, request.id);
        }
    }

    void RoomServer::Tick(std::chrono::steady_clock::time_point now) {
        for (auto it = pending_.begin(); it != pending_.end();) {
            auto& pending = it->second;
            if (now < pending.deadline && pending.permission.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
                ++it;
                continue;
            }
            const auto client = it->first;
            try {
                if (now >= pending.deadline) {
                    Error(client, network::RoomStatus::ServerError);
                } else if (!pending.permission.get()) {
                    Error(client, network::RoomStatus::NotContact);
                } else {
                    Room room;
                    do {
                        const auto bytes = crypto::GenerateRandomBytes(room.id.size());
                        std::ranges::copy(bytes, room.id.begin());
                    } while (rooms_.contains(room.id));
                    room.session_id = room.id;
                    room.clients = {client, pending.peer};
                    room.users = {users_.at(client), users_.at(pending.peer)};
                    room.params = pending.params;
                    room.deadline = now + std::chrono::seconds(60);
                    Notify(room, 0, network::RoomState::Waiting);
                    Notify(room, 1, network::RoomState::Invited);
                    const auto id = room.id;
                    rooms_.emplace(id, std::move(room));
                }
            } catch (const std::exception&) {
                Error(client, network::RoomStatus::ServerError);
            }
            it = pending_.erase(it);
        }
        for (auto it = rooms_.begin(); it != rooms_.end();) {
            auto& room = it->second;
            const auto id = it->first;
            ++it;
            if (room.ready) {
                if (!sessions_.IsReady(room.session_id)) {
                    Close(id);
                }
                continue;
            }
            if (room.paused && !room.permission.valid() && !room.opened) {
                continue;
            }
            if (now >= room.deadline) {
                Close(id);
                continue;
            }
            try {
                if (room.permission.valid() && room.permission.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
                    if (!room.permission.get()) {
                        const auto client = room.clients[1];
                        Close(id);
                        Error(client, network::RoomStatus::NotContact, id);
                        continue;
                    }
                    if (room.paused) {
                        protocol::SessionID next;
                        do {
                            const auto bytes = crypto::GenerateRandomBytes(next.size());
                            std::ranges::copy(bytes, next.begin());
                        } while (next == room.session_id || rooms_.contains(next) ||
                            std::ranges::any_of(rooms_, [&](const auto& entry) { return entry.second.session_id == next; }));
                        room.session_id = next;
                    }
                    sessions_.OpenSession(room.session_id, room.clients[0], room.clients[1]);
                    room.paused = false;
                    room.opened = true;
                }
                if (room.opened && sessions_.IsReady(room.session_id)) {
                    room.ready = true;
                    Notify(room, 1, network::RoomState::Ready);
                    Notify(room, 0, network::RoomState::Ready);
                }
            } catch (const std::exception&) {
                const auto client = room.clients[1];
                Close(id);
                Error(client, network::RoomStatus::ServerError, id);
            }
        }
    }

    std::vector<ServerEvent> RoomServer::TakeEvents() {
        auto events = std::move(events_);
        events_.clear();

        return events;
    }
}
