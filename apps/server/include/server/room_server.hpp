#ifndef CRYPTOCHAT_ROOM_SERVER_HPP
#define CRYPTOCHAT_ROOM_SERVER_HPP

#include <map>
#include "network/room_message.hpp"
#include "server/contact_store.hpp"
#include "server/session_server.hpp"

namespace server {
    class RoomServer final {
    public:
        RoomServer(SessionServer& sessions, ContactStore& contacts);
        void Bind(ClientID client, const User& user);
        void RemoveClient(ClientID client);
        void Handle(ClientID client, const network::RoomRequest& request);
        void Tick(std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());
        [[nodiscard]]
        std::vector<ServerEvent> TakeEvents();

    private:
        struct Room {
            protocol::SessionID id{};
            protocol::SessionID session_id{};
            std::array<bool, 2> attached{true, false};
            bool paused{};
            protocol::SessionParams params{};
            std::array<ClientID, 2> clients{};
            std::array<User, 2> users{};
            std::future<bool> permission;
            bool opened{};
            bool ready{};
            std::chrono::steady_clock::time_point deadline;
        };
        struct Pending {
            ClientID peer{};
            protocol::SessionParams params{};
            std::future<bool> permission;
            std::chrono::steady_clock::time_point deadline;
        };

        bool Busy(ClientID client) const;
        bool Exists(ClientID first, ClientID second) const;
        void Error(ClientID client, network::RoomStatus status, const protocol::SessionID& id = {});
        void Notify(const Room& room, std::size_t participant, network::RoomState state);
        void Close(const protocol::SessionID& id);
        void Leave(Room& room, ClientID client, bool both);

        SessionServer& sessions_;
        ContactStore& contacts_;
        std::map<ClientID, User> users_;
        std::map<ClientID, Pending> pending_;
        std::map<protocol::SessionID, Room> rooms_;
        std::vector<ServerEvent> events_;
    };
}

#endif
