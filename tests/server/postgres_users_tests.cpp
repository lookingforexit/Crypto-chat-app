#include <gtest/gtest.h>
#include <stdexcept>
#include "server/postgres_users.hpp"

TEST(PostgresUsers, RejectsInvalidSettings) {
    for (unsigned field = 0; field < 4; ++field) {
        for (const auto& value : {std::string{}, std::string(1025, 'x'), std::string("a\0b", 3)}) {
            server::PostgresSettings settings;
            std::string* fields[]{&settings.host, &settings.database, &settings.user, &settings.password};
            *fields[field] = value;
            EXPECT_THROW((void)server::PostgresUsers(settings), std::invalid_argument);
        }
    }
    server::PostgresSettings settings;
    settings.port = 0;
    EXPECT_THROW((void)server::PostgresUsers(settings), std::invalid_argument);
}

TEST(PostgresUsers, ValidatesRequestsBeforeEnqueue) {
    server::PostgresUsers users;
    for (const auto& login : {std::string{}, std::string("ab"), std::string("bad login"), std::string("' OR 1=1 --")}) {
        EXPECT_THROW((void)users.Register(login, "password123"), std::invalid_argument);
        EXPECT_THROW((void)users.Authenticate(login, "password123"), std::invalid_argument);
    }
    for (const auto& password : {std::string{}, std::string(7, 'x'), std::string(1025, 'x')}) {
        EXPECT_THROW((void)users.Register("alice", password), std::invalid_argument);
        EXPECT_THROW((void)users.Authenticate("alice", password), std::invalid_argument);
    }
}

TEST(PostgresUsers, RequiresConnectionAndPropagatesWorkerErrors) {
    server::PostgresUsers users;
    EXPECT_THROW((void)users.Register("ALICE", "password123").get(), std::logic_error);
    EXPECT_THROW((void)users.Authenticate("alice", "password123").get(), std::logic_error);
    EXPECT_NO_THROW(users.Disconnect().get());
    EXPECT_NO_THROW(users.Disconnect().get());
    EXPECT_THROW((void)users.Register("bob", "password456").get(), std::logic_error);
}

TEST(PostgresUsers, IndependentWorkersCanBeCreatedAndDestroyed) {
    for (unsigned i = 0; i < 8; ++i) {
        server::PostgresUsers first;
        server::PostgresUsers second;
        auto one = first.Register("alice", "password123");
        auto two = second.Authenticate("alice", "password123");
        EXPECT_THROW((void)one.get(), std::logic_error);
        EXPECT_THROW((void)two.get(), std::logic_error);
    }
}

TEST(PostgresContacts, ValidatesActorActionLoginAndCursorBeforeEnqueue) {
    server::PostgresUsers users;
    EXPECT_THROW((void)users.Contacts(0, {}), std::invalid_argument);
    EXPECT_THROW((void)users.Contacts(-1, {}), std::invalid_argument);
    EXPECT_THROW((void)users.Contacts(1, {static_cast<network::ContactAction>(5)}), std::invalid_argument);
    EXPECT_THROW((void)users.Contacts(1, {network::ContactAction::List, {}, -1}), std::invalid_argument);
    for (const auto login : {"", "ab", "bad login", "' OR 1=1 --"}) {
        EXPECT_THROW((void)users.Contacts(1, {network::ContactAction::Request, login}), std::invalid_argument);
    }
}

TEST(PostgresContacts, OperationsRequireConnectedDatabase) {
    server::PostgresUsers users;
    EXPECT_THROW((void)users.Contacts(1, {}).get(), std::logic_error);
    for (const auto action : {network::ContactAction::Request, network::ContactAction::Accept,
         network::ContactAction::Reject, network::ContactAction::Remove}) {
        EXPECT_THROW((void)users.Contacts(1, {action, "ALICE"}).get(), std::logic_error);
    }
}

TEST(PostgresRooms, AcceptedContactLookupValidatesParticipantsAndNeedsConnection) {
    server::PostgresUsers users;
    EXPECT_THROW((void)users.IsContact(0, 1), std::invalid_argument);
    EXPECT_THROW((void)users.IsContact(1, -1), std::invalid_argument);
    EXPECT_THROW((void)users.IsContact(1, 1), std::invalid_argument);
    EXPECT_THROW((void)users.IsContact(1, 2).get(), std::logic_error);
}
