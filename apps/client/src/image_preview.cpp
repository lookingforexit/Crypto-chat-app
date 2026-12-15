#include <QImageReader>
#include "client/image_preview.hpp"

namespace client {
    QImage ImagePreview(QIODevice& input) {
        QImageReader reader(&input);
        reader.setDecideFormatFromContent(true);
        reader.setAutoTransform(true);
        const auto format = reader.format();
        if (format != "png" && format != "jpeg" && format != "bmp" && format != "webp" && format != "gif") {

            return {};
        }
        const auto size = reader.size();
        if (!size.isValid() || size.width() > 8192 || size.height() > 8192 ||
            static_cast<qint64>(size.width()) * size.height() > (16 << 20)) {

            return {};
        }
        reader.setScaledSize(size.scaled(320, 240, Qt::KeepAspectRatio));
        const auto image = reader.read();
        if (image.isNull()) {

            return {};
        }

        return image.scaled(320, 240, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    }
}
