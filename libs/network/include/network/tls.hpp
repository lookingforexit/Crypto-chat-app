#ifndef CRYPTOCHAT_TLS_HPP
#define CRYPTOCHAT_TLS_HPP

#include <QSslConfiguration>
#include <QString>

namespace network {
    [[nodiscard]]
    QSslConfiguration ServerTls(const QString& certificate_path, const QString& key_path);
    [[nodiscard]]
    QSslConfiguration ClientTls(const QString& ca_path = {});
}

#endif
