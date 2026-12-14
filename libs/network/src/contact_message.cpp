#include <QtEndian>
#include <stdexcept>
#include "network/contact_message.hpp"

namespace network {
    namespace {
        void ValidateAction(ContactAction action) {
            if (action > ContactAction::Remove) {
                throw std::invalid_argument("invalid contact action");
            }
        }

        void ValidateLogin(const std::string& login) {
            if (login.size() < 3 || login.size() > 32) {
                throw std::invalid_argument("invalid contact login size");
            }
        }

        void AppendID(QByteArray& data, std::int64_t id) {
            const auto offset = data.size();
            data.resize(offset + sizeof(qint64));
            qToBigEndian<qint64>(id, data.data() + offset);
        }
    }

    QByteArray EncodeContactRequest(const ContactRequest& request) {
        ValidateAction(request.action);
        QByteArray data(1, static_cast<char>(request.action));
        if (request.action == ContactAction::List) {
            if (request.after < 0 || !request.login.empty()) {
                throw std::invalid_argument("invalid contact page");
            }
            AppendID(data, request.after);
        } else {
            ValidateLogin(request.login);
            if (request.after != 0) {
                throw std::invalid_argument("unexpected contact cursor");
            }
            data.append(static_cast<char>(request.login.size()));
            data.append(request.login.data(), static_cast<qsizetype>(request.login.size()));
        }

        return data;
    }

    ContactRequest DecodeContactRequest(QByteArrayView data) {
        if (data.empty()) {
            throw std::invalid_argument("invalid contact request size");
        }
        ContactRequest request{static_cast<ContactAction>(static_cast<unsigned char>(data[0]))};
        ValidateAction(request.action);
        if (request.action == ContactAction::List) {
            if (data.size() != 9) {
                throw std::invalid_argument("invalid contact page size");
            }
            request.after = qFromBigEndian<qint64>(data.data() + 1);
        } else {
            if (data.size() < 2 || data.size() != 2 + static_cast<unsigned char>(data[1])) {
                throw std::invalid_argument("invalid contact request size");
            }
            request.login.assign(data.data() + 2, data.size() - 2);
        }
        (void)EncodeContactRequest(request);

        return request;
    }

    QByteArray EncodeContactReply(const ContactReply& reply) {
        ValidateAction(reply.action);
        if (reply.status > ContactStatus::ServerError || reply.contacts.size() > kContactPageSize ||
            ((reply.status != ContactStatus::Success || reply.action != ContactAction::List) &&
                (!reply.contacts.empty() || reply.more)) || (reply.more && reply.contacts.empty())) {
            throw std::invalid_argument("invalid contact reply");
        }
        QByteArray data;
        data.append(static_cast<char>(reply.action));
        data.append(static_cast<char>(reply.status));
        data.append(static_cast<char>(reply.more));
        data.append(static_cast<char>(reply.contacts.size()));
        std::int64_t previous = 0;
        for (const auto& contact : reply.contacts) {
            ValidateLogin(contact.login);
            if (contact.id <= previous || contact.state > ContactState::Outgoing) {
                throw std::invalid_argument("invalid contact entry");
            }
            previous = contact.id;
            AppendID(data, contact.id);
            data.append(static_cast<char>(contact.state));
            data.append(static_cast<char>(contact.login.size()));
            data.append(contact.login.data(), static_cast<qsizetype>(contact.login.size()));
        }

        return data;
    }

    ContactReply DecodeContactReply(QByteArrayView data) {
        if (data.size() < 4 || data.size() > 4 + static_cast<qsizetype>(kContactPageSize) * 42 ||
            static_cast<unsigned char>(data[2]) > 1) {
            throw std::invalid_argument("invalid contact reply size");
        }
        ContactReply reply{static_cast<ContactAction>(static_cast<unsigned char>(data[0])),
            static_cast<ContactStatus>(static_cast<unsigned char>(data[1])), data[2] != 0};
        const auto count = static_cast<unsigned char>(data[3]);
        qsizetype offset = 4;
        for (unsigned i = 0; i < count; ++i) {
            if (data.size() - offset < 10) {
                throw std::invalid_argument("truncated contact entry");
            }
            const auto id = qFromBigEndian<qint64>(data.data() + offset);
            const auto state = static_cast<ContactState>(static_cast<unsigned char>(data[offset + 8]));
            const auto size = static_cast<unsigned char>(data[offset + 9]);
            offset += 10;
            if (data.size() - offset < size) {
                throw std::invalid_argument("truncated contact login");
            }
            reply.contacts.push_back({.id = id, .login = std::string(data.data() + offset, size), .state = state});
            offset += size;
        }
        if (offset != data.size()) {
            throw std::invalid_argument("unexpected contact reply data");
        }
        (void)EncodeContactReply(reply);

        return reply;
    }
}
