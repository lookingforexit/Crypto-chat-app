#ifndef CRYPTOCHAT_IMAGE_PREVIEW_HPP
#define CRYPTOCHAT_IMAGE_PREVIEW_HPP

#include <QImage>
#include <QIODevice>

namespace client {
    QImage ImagePreview(QIODevice& input);
}

#endif
