#include <gtest/gtest.h>
#include <QApplication>
#include <QTabWidget>
#include <thread>
#include "client/gui/chat_pane.hpp"

namespace {
    QPushButton* Button(client::ChatPane& pane, const QString& text) {
        for (auto* button : pane.findChildren<QPushButton*>()) {
            if (button->text() == text) {

                return button;
            }
        }

        return nullptr;
    }
}

TEST(ChatPane, SwitchingTabsPreservesDraftsAndClosingOneDoesNotStopOther) {
    QTabWidget tabs;
    std::vector<network::Message> sent;
    const auto send = [&](const network::Message& message) { sent.push_back(message); };
    const auto save = [](client::HistoryEntry) {};
    const auto activity = [] {};
    auto* first = new client::ChatPane(&tabs, send, save, activity);
    auto* second = new client::ChatPane(&tabs, send, save, activity);
    tabs.addTab(first, "first");
    tabs.addTab(second, "second");
    network::RoomEvent event{network::RoomState::Invited, network::RoomStatus::Success, {}, protocol::Role::Responder, 2, "peer",
        {crypto::Algorithm::RC6, 16, crypto::modes::CipherMode::CBC, crypto::padding::PaddingMode::PKCS7}};
    event.id[0] = std::byte{1};
    first->Apply(event);
    event.id[0] = std::byte{2};
    second->Apply(event);
    first->findChild<QPlainTextEdit*>()->setPlainText("first draft");
    second->findChild<QPlainTextEdit*>()->setPlainText("second draft");
    tabs.setCurrentIndex(1);
    tabs.setCurrentIndex(0);
    EXPECT_EQ(first->findChild<QPlainTextEdit*>()->toPlainText(), "first draft");
    EXPECT_EQ(second->findChild<QPlainTextEdit*>()->toPlainText(), "second draft");
    first->Close();
    ASSERT_EQ(sent.size(), 1);
    EXPECT_EQ(network::DecodeRoomRequest(sent[0].payload).id[0], std::byte{1});
    first->Stop();
    ASSERT_NE(Button(*second, "Join"), nullptr);
    EXPECT_TRUE(Button(*second, "Join")->isEnabled());
    Button(*second, "Join")->click();
    ASSERT_EQ(sent.size(), 2);
    EXPECT_EQ(network::DecodeRoomRequest(sent[1].payload).id[0], std::byte{2});
}

TEST(ChatPane, BackgroundTabCompletesExchangeAndReceivesText) {
    QTabWidget tabs;
    std::vector<network::Message> outgoing;
    std::vector<client::HistoryEntry> saved;
    unsigned activity = 0;
    auto* pane = new client::ChatPane(&tabs, [&](const network::Message& message) { outgoing.push_back(message); },
        [&](client::HistoryEntry entry) { saved.push_back(std::move(entry)); }, [&] { ++activity; });
    tabs.addTab(pane, "background");
    tabs.addTab(new QWidget(&tabs), "foreground");
    tabs.setCurrentIndex(1);
    network::RoomEvent event{network::RoomState::Invited, network::RoomStatus::Success, {}, protocol::Role::Responder, 2, "peer",
        {crypto::Algorithm::RC6, 16, crypto::modes::CipherMode::CBC, crypto::padding::PaddingMode::PKCS7}};
    event.id[0] = std::byte{7};
    pane->Apply(event);
    event.state = network::RoomState::Ready;
    pane->Apply(event);
    client::SecureChatSession sender(protocol::Role::Initiator, event.params, event.id);
    const auto request = sender.CreateRequest();
    pane->Handle({network::MessageType::KeyExchange, network::EncodeSessionMessage(network::MessageType::KeyExchange,
        {event.id, QByteArray(reinterpret_cast<const char*>(request.data()), request.size())})});
    ASSERT_EQ(outgoing.size(), 1);
    const auto response = network::DecodeSessionMessage(network::MessageType::KeyExchange, outgoing[0].payload);
    sender.AcceptResponse(std::as_bytes(std::span(response.data.constData(), static_cast<std::size_t>(response.data.size()))));
    outgoing.clear();
    client::TextChat chat(sender, event.id);
    chat.Send("background message");
    std::uint64_t delivery = 1;
    for (int i = 0; i < 500 && activity == 0; ++i) {
        auto updates = chat.TakeUpdates();
        for (const auto& message : updates.messages) {
            if (message.type == network::MessageType::PublishChunk) {
                const auto chunk = network::DecodeChunkMessage(message.payload);
                chat.Handle({network::MessageType::ChunkPublished, network::EncodeChunkPublished({event.id, chunk.chunk.transfer_id, chunk.chunk.offset})});
                pane->Handle({network::MessageType::DeliverChunk, network::EncodeChunkDelivery({event.id, delivery++, chunk.chunk})});
            } else {
                pane->Handle(message);
            }
        }
        QCoreApplication::processEvents();
        const auto messages = std::exchange(outgoing, {});
        for (const auto& message : messages) {
            if (message.type != network::MessageType::AckChunk) {
                chat.Handle(message);
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ASSERT_EQ(activity, 1);
    ASSERT_FALSE(saved.empty());
    EXPECT_EQ(saved.back().text, "background message");
    EXPECT_EQ(saved.back().session[0], 7);
    EXPECT_EQ(tabs.currentIndex(), 1);
    EXPECT_FALSE(chat.Sending());
    auto* history = pane->findChild<QTreeWidget*>();
    ASSERT_EQ(history->topLevelItemCount(), 1);
    EXPECT_EQ(history->topLevelItem(0)->text(0), "peer: background message");
}

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication application(argc, argv);
    testing::InitGoogleTest(&argc, argv);

    return RUN_ALL_TESTS();
}
