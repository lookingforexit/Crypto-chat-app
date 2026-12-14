#ifndef CRYPTOCHAT_CONTACT_MESSAGE_HPP
#define CRYPTOCHAT_CONTACT_MESSAGE_HPP

#include <QByteArray>
#include <cstdint>
#include <string>
#include <vector>

namespace network {
    enum class ContactAction : std::uint8_t { List, Request, Accept, Reject, Remove };
    enum class ContactStatus : std::uint8_t { Success, NotFound, Self, Conflict, InvalidInput, Busy, ServerError };
    enum class ContactState : std::uint8_t { Accepted, Incoming, Outgoing };

    inline constexpr std::size_t kContactPageSize = 100;

    struct ContactRequest {
        ContactAction action{};
        std::string login{};
        std::int64_t after{};
    };

    struct Contact {
        std::int64_t id{};
        std::string login{};
        ContactState state{};
    };

    struct ContactReply {
        ContactAction action{};
        ContactStatus status{};
        bool more{};
        std::vector<Contact> contacts{};
    };

    [[nodiscard]]
    QByteArray EncodeContactRequest(const ContactRequest& request);
    [[nodiscard]]
    ContactRequest DecodeContactRequest(QByteArrayView data);
    [[nodiscard]]
    QByteArray EncodeContactReply(const ContactReply& reply);
    [[nodiscard]]
    ContactReply DecodeContactReply(QByteArrayView data);
}

#endif
