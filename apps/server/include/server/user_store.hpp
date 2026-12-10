#ifndef CRYPTOCHAT_USER_STORE_HPP
#define CRYPTOCHAT_USER_STORE_HPP

#include <cstdint>
#include <future>
#include <optional>
#include <string>

namespace server {
    using UserID = std::int64_t;

    struct User {
        UserID id{};
        std::string login;
    };

    class UserStore {
    public:
        virtual ~UserStore() = default;
        virtual std::future<std::optional<User>> Register(std::string login, std::string password) = 0;
        virtual std::future<std::optional<User>> Authenticate(std::string login, std::string password) = 0;
    };
}

#endif
