#include "hostapproval.h"

#include <QCryptographicHash>

#include <algorithm>
#include <memory>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

bool HostApproval::isFingerprint(const QByteArray& fingerprint)
{
    return fingerprint.size() == 64 &&
           std::all_of(fingerprint.cbegin(), fingerprint.cend(), [](char value) {
               return (value >= '0' && value <= '9') || (value >= 'A' && value <= 'F');
           });
}

QString HostApproval::comparisonCode(const QSslCertificate& clientCert, const QByteArray& hostFingerprint, const QByteArray& salt)
{
    if (clientCert.isNull() || !isFingerprint(hostFingerprint) || salt.size() != 16) {
        return {};
    }

    const auto clientFingerprint = clientCert.digest(QCryptographicHash::Sha256).toHex().toUpper();
    const auto transcript = "desktop-approval-v1|" + clientFingerprint + "|" + hostFingerprint + "|" + salt.toHex().toUpper();
    const auto digest = QCryptographicHash::hash(transcript, QCryptographicHash::Sha256).toHex().toUpper();
    return QString::fromLatin1(digest.left(4) + '-' + digest.mid(4, 4) + '-' + digest.mid(8, 4));
}

QByteArray HostApproval::openEnvelope(EVP_PKEY* clientKey, const QByteArray& envelope)
{
    if (!clientKey || EVP_PKEY_base_id(clientKey) != EVP_PKEY_RSA ||
        EVP_PKEY_bits(clientKey) < 2048 || EVP_PKEY_bits(clientKey) > 4096 ||
        envelope.size() != EVP_PKEY_size(clientKey)) {
        return {};
    }

    const std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(
        EVP_PKEY_CTX_new(clientKey, nullptr), EVP_PKEY_CTX_free);
    if (!context || EVP_PKEY_decrypt_init(context.get()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(context.get(), RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(context.get(), EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(context.get(), EVP_sha256()) <= 0) {
        return {};
    }

    QByteArray plaintext(envelope.size(), '\0');
    size_t size = plaintext.size();
    if (EVP_PKEY_decrypt(context.get(), reinterpret_cast<unsigned char*>(plaintext.data()), &size,
                         reinterpret_cast<const unsigned char*>(envelope.constData()), envelope.size()) <= 0 ||
        size != 64) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        return {};
    }

    plaintext.truncate(static_cast<int>(size));
    if (!isFingerprint(plaintext)) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
        return {};
    }
    return plaintext;
}
