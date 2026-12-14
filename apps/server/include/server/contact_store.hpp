#ifndef CRYPTOCHAT_CONTACT_STORE_HPP
#define CRYPTOCHAT_CONTACT_STORE_HPP

#include "network/contact_message.hpp"
#include "server/user_store.hpp"

namespace server {
    class ContactStore {
    public:
        virtual ~ContactStore() = default;
        virtual std::future<bool> IsContact(UserID user, UserID peer) = 0;
        virtual std::future<network::ContactReply> Contacts(UserID user, network::ContactRequest request) = 0;
    };
}

#endif
