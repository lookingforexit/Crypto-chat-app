#include <QFile>
#include <QSslCertificate>
#include <QSslKey>
#include <QSslSocket>
#include <stdexcept>
#include "network/tls.hpp"

namespace network {
    namespace {
        QByteArray ReadFile(const QString& path) {
            QFile file(path);
            if (!file.open(QIODevice::ReadOnly)) {
                throw std::runtime_error("unable to open TLS file");
            }
            const auto data = file.readAll();
            if (file.error() != QFileDevice::NoError) {
                throw std::runtime_error("unable to read TLS file");
            }

            return data;
        }

        QList<QSslCertificate> Certificates(const QString& path) {
            const auto certificates = QSslCertificate::fromData(ReadFile(path));
            if (certificates.isEmpty()) {
                throw std::invalid_argument("invalid TLS certificate");
            }

            return certificates;
        }

        QSslConfiguration Configuration() {
            if (!QSslSocket::supportsSsl()) {
                throw std::runtime_error("TLS backend wasnt found");
            }
            auto configuration = QSslConfiguration::defaultConfiguration();
            configuration.setProtocol(QSsl::TlsV1_2OrLater);

            return configuration;
        }
    }

    QSslConfiguration ServerTls(const QString& certificate_path, const QString& key_path) {
        auto configuration = Configuration();
        const auto certificates = Certificates(certificate_path);
        const QSslKey key(ReadFile(key_path), QSsl::Rsa, QSsl::Pem, QSsl::PrivateKey);
        if (key.isNull()) {
            throw std::invalid_argument("invalid TLS private key");
        }
        configuration.setLocalCertificateChain(certificates);
        configuration.setPrivateKey(key);
        configuration.setPeerVerifyMode(QSslSocket::VerifyNone);

        return configuration;
    }

    QSslConfiguration ClientTls(const QString& ca_path) {
        auto configuration = Configuration();
        configuration.setPeerVerifyMode(QSslSocket::VerifyPeer);
        if (!ca_path.isEmpty()) {
            configuration.setCaCertificates(Certificates(ca_path));
        }

        return configuration;
    }
}
