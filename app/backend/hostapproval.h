#pragma once

#include <QByteArray>
#include <QString>
#include <QSslCertificate>

#include <openssl/evp.h>

namespace HostApproval {
bool isFingerprint(const QByteArray& fingerprint);
QString comparisonCode(const QSslCertificate& clientCert, const QByteArray& hostFingerprint, const QByteArray& salt);
QByteArray openEnvelope(EVP_PKEY* clientKey, const QByteArray& envelope);
}
