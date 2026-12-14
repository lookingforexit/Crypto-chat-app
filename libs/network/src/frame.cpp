#include "network/frame.hpp"

#include <QtEndian>
#include <algorithm>
#include <stdexcept>

namespace network {
    namespace {
        void ValidateType(MessageType type) {
            if (static_cast<quint8>(type) == 3 || static_cast<quint8>(type) > static_cast<quint8>(MessageType::TransferReceived)) {
                throw std::invalid_argument("invalid network msg type");
            }
        }
    }

    QByteArray EncodeFrame(MessageType type, const QByteArray& payload) {
        ValidateType(type);

        if (payload.size() > kMaxPayloadSize) {
            throw std::invalid_argument("network msg is too big");
        }

        QByteArray frame(5, '\0');
        qToBigEndian<quint32>(static_cast<quint32>(payload.size() + 1), frame.data());
        frame[4] = static_cast<char>(type);
        frame.append(payload);

        return frame;
    }

    QList<Message> FrameDecoder::Feed(QByteArrayView data) {
        QList<Message> messages;

        while (!data.empty()) {
            const auto target = expected_size_ == 0 ? qsizetype{4} : expected_size_;
            const auto count = std::min(target - input_.size(), data.size());
            input_.append(data.data(), count);
            data = data.sliced(count);

            if (input_.size() < target) {
                break;
            }

            if (expected_size_ == 0) {
                const auto size = qFromBigEndian<quint32>(input_.constData());

                if (size == 0 || size > static_cast<quint32>(kMaxPayloadSize + 1)) {
                    Reset();
                    throw std::invalid_argument("invalid network msg size");
                }

                expected_size_ = static_cast<qsizetype>(size) + 4;
                continue;
            }

            const auto type = static_cast<MessageType>(static_cast<quint8>(input_[4]));
            const auto payload = input_.mid(5);
            Reset();
            ValidateType(type);
            messages.push_back({.type = type, .payload = payload});
        }

        return messages;
    }

    void FrameDecoder::Reset() {
        input_.clear();
        expected_size_ = 0;
    }
}
