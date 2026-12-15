#include <gtest/gtest.h>
#include <QBuffer>
#include "client/image_preview.hpp"

TEST(ImagePreview, RecognizesContentWithoutFileExtension) {
    for (const auto size : {QSize(1, 1), QSize(640, 480), QSize(100, 1000)}) {
        QImage original(size, QImage::Format_RGB32);
        original.fill(Qt::red);
        QByteArray bytes;
        QBuffer output(&bytes);
        ASSERT_TRUE(output.open(QIODevice::WriteOnly));
        ASSERT_TRUE(original.save(&output, "PNG"));
        output.close();
        QBuffer input(&bytes);
        ASSERT_TRUE(input.open(QIODevice::ReadOnly));
        const auto preview = client::ImagePreview(input);
        ASSERT_FALSE(preview.isNull());
        EXPECT_LE(preview.width(), 320);
        EXPECT_LE(preview.height(), 240);
        EXPECT_EQ(preview.pixelColor(0, 0), QColor(Qt::red));
    }
}

TEST(ImagePreview, RejectsNonImagesAndTruncatedImages) {
    for (auto bytes : {QByteArray{}, QByteArray("plain text"), QByteArray("\x89PNG\r\n\x1a\n", 8),
                       QByteArray("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\"/>")}) {
        QBuffer input(&bytes);
        ASSERT_TRUE(input.open(QIODevice::ReadOnly));
        EXPECT_TRUE(client::ImagePreview(input).isNull());
    }
}

TEST(ImagePreview, RejectsExcessiveDimensions) {
    QImage original(8193, 1, QImage::Format_RGB32);
    original.fill(Qt::black);
    QByteArray bytes;
    QBuffer output(&bytes);
    ASSERT_TRUE(output.open(QIODevice::WriteOnly));
    ASSERT_TRUE(original.save(&output, "PNG"));
    output.close();
    QBuffer input(&bytes);
    ASSERT_TRUE(input.open(QIODevice::ReadOnly));
    EXPECT_TRUE(client::ImagePreview(input).isNull());
}
