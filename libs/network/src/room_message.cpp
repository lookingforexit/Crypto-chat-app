#include <QtEndian>
#include <algorithm>
#include <stdexcept>
#include "network/room_message.hpp"

namespace network {
    namespace {
        void AppendParams(QByteArray& data, const protocol::SessionParams& params) {
            protocol::ValidateSessionParameters(params);
            data.append(static_cast<char>(params.algorithm));
            data.append(static_cast<char>(params.key_size));
            data.append(static_cast<char>(params.cipher_mode));
            data.append(static_cast<char>(params.padding_mode));
        }

        protocol::SessionParams ReadParams(QByteArrayView data) {
            protocol::SessionParams params{static_cast<crypto::Algorithm>(static_cast<unsigned char>(data[0])),
                static_cast<unsigned char>(data[1]), static_cast<crypto::modes::CipherMode>(static_cast<unsigned char>(data[2])),
                static_cast<crypto::padding::PaddingMode>(static_cast<unsigned char>(data[3]))};
            protocol::ValidateSessionParameters(params);

            return params;
        }

        void AppendID(QByteArray& data, const protocol::SessionID& id) {
            data.append(reinterpret_cast<const char*>(id.data()), id.size());
        }

        protocol::SessionID ReadID(QByteArrayView data) {
            protocol::SessionID id{};
            std::copy_n(reinterpret_cast<const std::byte*>(data.data()), id.size(), id.begin());

            return id;
        }

        void AppendPeer(QByteArray& data, std::int64_t peer) {
            const auto offset = data.size();
            data.resize(offset + 8);
            qToBigEndian<qint64>(peer, data.data() + offset);
        }
    }

    QByteArray EncodeRoomRequest(const RoomRequest& request) {
        if (request.action > RoomAction::LeaveBoth) {
            throw std::invalid_argument("invalid room action");
        }
        QByteArray data(1, static_cast<char>(request.action));
        if (request.action == RoomAction::Create) {
            if (request.peer <= 0 || request.id != protocol::SessionID{}) {
                throw std::invalid_argument("invalid room peer");
            }
            AppendPeer(data, request.peer);
            AppendParams(data, request.params);
        } else {
            if (request.peer != 0) {
                throw std::invalid_argument("unexpected room peer");
            }
            AppendID(data, request.id);
        }

        return data;
    }

    RoomRequest DecodeRoomRequest(QByteArrayView data) {
        if (data.empty()) {
            throw std::invalid_argument("invalid room request size");
        }
        RoomRequest request{static_cast<RoomAction>(static_cast<unsigned char>(data[0]))};
        if (request.action == RoomAction::Create) {
            if (data.size() != 13) {
                throw std::invalid_argument("invalid room create size");
            }
            request.peer = qFromBigEndian<qint64>(data.data() + 1);
            request.params = ReadParams(data.sliced(9, 4));
        } else {
            if (data.size() != 17) {
                throw std::invalid_argument("invalid room request size");
            }
            request.id = ReadID(data.sliced(1, 16));
        }
        (void)EncodeRoomRequest(request);

        return request;
    }

    QByteArray EncodeRoomEvent(const RoomEvent& event) {
        if (event.state > RoomState::WaitingPeer || event.status > RoomStatus::ServerError) {
            throw std::invalid_argument("invalid room event");
        }
        QByteArray data;
        data.append(static_cast<char>(event.state));
        data.append(static_cast<char>(event.status));
        if (event.status != RoomStatus::Success) {
            if (event.session_id != protocol::SessionID{} || event.peer != 0 || !event.login.empty() || event.state != RoomState::Waiting) {
                throw std::invalid_argument("unexpected room error data");
            }

            AppendID(data, event.id);

            return data;
        }
        if ((event.role != protocol::Role::Initiator && event.role != protocol::Role::Responder) ||
            event.peer <= 0 || event.login.size() < 3 || event.login.size() > 32) {
            throw std::invalid_argument("invalid room participant");
        }
        AppendID(data, event.id);
        data.append(static_cast<char>(event.role));
        AppendPeer(data, event.peer);
        data.append(static_cast<char>(event.login.size()));
        data.append(event.login.data(), static_cast<qsizetype>(event.login.size()));
        AppendParams(data, event.params);
        AppendID(data, event.session_id);

        return data;
    }

    RoomEvent DecodeRoomEvent(QByteArrayView data) {
        if (data.size() < 2) {
            throw std::invalid_argument("invalid room event size");
        }
        RoomEvent event{static_cast<RoomState>(static_cast<unsigned char>(data[0])),
            static_cast<RoomStatus>(static_cast<unsigned char>(data[1]))};
        if (event.status != RoomStatus::Success) {
            if (data.size() != 18) {
                throw std::invalid_argument("invalid room error size");
            }
            event.id = ReadID(data.sliced(2, 16));
        } else {
            if (data.size() < 51 || data.size() > 80 || data.size() != 48 + static_cast<unsigned char>(data[27])) {
                throw std::invalid_argument("invalid room event size");
            }
            event.id = ReadID(data.sliced(2, 16));
            event.role = static_cast<protocol::Role>(static_cast<unsigned char>(data[18]));
            event.peer = qFromBigEndian<qint64>(data.data() + 19);
            const auto size = static_cast<unsigned char>(data[27]);
            event.login.assign(data.data() + 28, size);
            event.params = ReadParams(data.sliced(data.size() - 20, 4));
            event.session_id = ReadID(data.last(16));
        }
        (void)EncodeRoomEvent(event);

        return event;
    }
}
