#ifndef CRYPTOCHAT_POSTGRES_USERS_HPP
#define CRYPTOCHAT_POSTGRES_USERS_HPP

#include <cstdint>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include "server/user_store.hpp"
#include "server/contact_store.hpp"

namespace server {
    struct PostgresSettings {
        std::string host = "127.0.0.1";
        std::uint16_t port = 5252;
        std::string database = "cryptochat";
        std::string user = "cryptochat";
        std::string password = "local-development-only";
    };

    class PostgresUsers final : public UserStore, public ContactStore {
    public:
        explicit PostgresUsers(PostgresSettings settings = {});
        ~PostgresUsers() override;
        PostgresUsers(const PostgresUsers&) = delete;
        PostgresUsers& operator=(const PostgresUsers&) = delete;

        [[nodiscard]]
        std::future<void> Connect();
        [[nodiscard]]
        std::future<void> Disconnect();
        [[nodiscard]]
        std::future<std::optional<User>> Register(std::string login, std::string password) override;
        [[nodiscard]]
        std::future<std::optional<User>> Authenticate(std::string login, std::string password) override;

        [[nodiscard]]
        std::future<network::ContactReply> Contacts(UserID user, network::ContactRequest request) override;

        [[nodiscard]]
        std::future<bool> IsContact(UserID user, UserID peer) override;

    private:
        class Impl;
        std::unique_ptr<Impl> impl_;
    };
}

#endif
