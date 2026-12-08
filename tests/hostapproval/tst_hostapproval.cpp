#include "../../app/backend/hostapproval.h"

#include <QSslCertificate>
#include <QtTest>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <memory>

// Public DER certificate generated for this test. Its private key was discarded.
constexpr char ComparisonCertificate[] =
    "MIIC1zCCAb+gAwIBAgIBKjANBgkqhkiG9w0BAQsFADAvMS0wKwYDVQQDDCRNb29ubGlnaHQgUXQgSG9z"
    "dCBBcHByb3ZhbCBVbml0IFRlc3QwHhcNMjUwMTAxMDAwMDAwWhcNNDUwMTAxMDAwMDAwWjAvMS0wKwYD"
    "VQQDDCRNb29ubGlnaHQgUXQgSG9zdCBBcHByb3ZhbCBVbml0IFRlc3QwggEiMA0GCSqGSIb3DQEBAQUA"
    "A4IBDwAwggEKAoIBAQC6fqAN+l79QZJ8W3a1FBw93qVaNgrUdNI/ij3fC6iwZu/LI+XVj7WcXJSYgDeJ"
    "o5pb2Y9jzRzBnKy56wwbw0FCysYE8QzOXlMGb5hKpZ7+2y9ps/AG1XlNX/eg4KzgVbsUINGpAJsyq0l2"
    "dKHVGVfXqX60jjAiAWKvdhGFOdsSvE3TqRIfgdYyZeXhDUhB7GyODcVQfGC9kKYNCpX4eQ8pQK9IvYcc"
    "JjF1CeJLCItLuo0gFXFoCuUNHXCd0iVus09ErP1gBfBM1j2yuhDDqkkDjHXRjBrKSnJo9KqtjpUP1h2Y"
    "A6041FUqSIiWlr5htp1lOUFY1xKTTQQ8YU50ybZTAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAHrziS1H"
    "KZCuN34sRiEz5k7k6cfk/wrm46P22lBQPTL6MonkLgoNDXmOtY66rL+vwRkKefgImgq5v44HuhVH1I1M"
    "yg8K4pWAcr9IVKLCcCEQcjvMItLjOg8gCxkC4vojfPclGPydnO2gC4HSaF86t9i3VVJTTyRfR0VpInni"
    "1T4R/whorMmwSQsksVPti6O2A4Hs0m4lx++XxmnOWAtNMeGZI1UyhPaoK6nTo7xL9XGZiRKs+hhM2V8b"
    "s/gJEzvtNMxKmjirPtbQD8p9FWiiPijR8fVjeNHveCsV+vu0pAXtnqrjzFBYEAaeN5hMpWv6NtNGtooF"
    "l11McCFmcks2ox8=";

const QByteArray HostFingerprint("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF");
const QByteArray Salt = QByteArray::fromHex("000102030405060708090A0B0C0D0E0F");
const QByteArray ApprovalSecret("0123456789ABCDEFABCDEF0123456789FEDCBA9876543210ABCDEF0123456789");

using RsaKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using KeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

RsaKey makeKey()
{
    const KeyContext context(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY *key = nullptr;
    if (!context ||
        EVP_PKEY_keygen_init(context.get()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(context.get(), 2048) <= 0 ||
        EVP_PKEY_keygen(context.get(), &key) <= 0) {
        EVP_PKEY_free(key);
        return RsaKey(nullptr, EVP_PKEY_free);
    }
    return RsaKey(key, EVP_PKEY_free);
}

QByteArray seal(EVP_PKEY *key, const QByteArray &secret, const EVP_MD *mgf = EVP_sha256())
{
    const KeyContext context(EVP_PKEY_CTX_new(key, nullptr), EVP_PKEY_CTX_free);
    if (!context ||
        EVP_PKEY_encrypt_init(context.get()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(context.get(), RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(context.get(), EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(context.get(), mgf) <= 0) {
        return {};
    }

    size_t size = static_cast<size_t>(EVP_PKEY_size(key));
    QByteArray ciphertext(static_cast<int>(size), '\0');
    if (EVP_PKEY_encrypt(context.get(), reinterpret_cast<unsigned char *>(ciphertext.data()), &size,
                         reinterpret_cast<const unsigned char *>(secret.constData()),
                         static_cast<size_t>(secret.size())) <= 0) {
        return {};
    }
    ciphertext.resize(static_cast<int>(size));
    return ciphertext;
}

class HostApprovalTest: public QObject
{
    Q_OBJECT

private slots:
    void initTestCase()
    {
        m_ClientKey = makeKey();
        QVERIFY(m_ClientKey);
        m_Envelope = seal(m_ClientKey.get(), ApprovalSecret);
        QCOMPARE(m_Envelope.size(), 256);
    }

    void fingerprintFormat()
    {
        QVERIFY(HostApproval::isFingerprint(HostFingerprint));
        QVERIFY(!HostApproval::isFingerprint({}));
        QVERIFY(!HostApproval::isFingerprint(HostFingerprint.left(63)));
        QVERIFY(!HostApproval::isFingerprint(HostFingerprint + '0'));
        QVERIFY(!HostApproval::isFingerprint(HostFingerprint.toLower()));
        auto nonHex = HostFingerprint;
        nonHex[0] = 'G';
        QVERIFY(!HostApproval::isFingerprint(nonHex));
    }

    void comparisonCode()
    {
        const QSslCertificate certificate(QByteArray::fromBase64(ComparisonCertificate), QSsl::Der);
        QVERIFY(!certificate.isNull());
        QCOMPARE(HostApproval::comparisonCode(certificate, HostFingerprint, Salt), QStringLiteral("F93D-F5D7-ED09"));

        auto salt = Salt;
        salt[0] = '\x7f';
        QVERIFY(HostApproval::comparisonCode(certificate, HostFingerprint, salt) != QStringLiteral("F93D-F5D7-ED09"));

        auto host = HostFingerprint;
        host[0] = 'F';
        QVERIFY(HostApproval::comparisonCode(certificate, host, Salt) != QStringLiteral("F93D-F5D7-ED09"));
    }

    void rejectsInvalidComparisonInputs()
    {
        const QSslCertificate certificate(QByteArray::fromBase64(ComparisonCertificate), QSsl::Der);
        QVERIFY(HostApproval::comparisonCode(QSslCertificate(), HostFingerprint, Salt).isEmpty());
        QVERIFY(HostApproval::comparisonCode(certificate, HostFingerprint.toLower(), Salt).isEmpty());
        QVERIFY(HostApproval::comparisonCode(certificate, HostFingerprint, Salt.chopped(1)).isEmpty());
        QVERIFY(HostApproval::comparisonCode(certificate, HostFingerprint, Salt + '\0').isEmpty());
    }

    void decryptsEnvelope()
    {
        QCOMPARE(HostApproval::openEnvelope(m_ClientKey.get(), m_Envelope), ApprovalSecret);
    }

    void rejectsWrongPrivateKey()
    {
        const auto otherKey = makeKey();
        QVERIFY(otherKey);
        QVERIFY(HostApproval::openEnvelope(otherKey.get(), m_Envelope).isEmpty());
    }

    void rejectsTamperingAndMalformedCiphertext()
    {
        auto changed = m_Envelope;
        changed[changed.size() / 2] = static_cast<char>(changed.at(changed.size() / 2) ^ 1);
        QVERIFY(HostApproval::openEnvelope(m_ClientKey.get(), changed).isEmpty());
        QVERIFY(HostApproval::openEnvelope(m_ClientKey.get(), m_Envelope.chopped(1)).isEmpty());
        QVERIFY(HostApproval::openEnvelope(m_ClientKey.get(), m_Envelope + '0').isEmpty());
        QVERIFY(HostApproval::openEnvelope(m_ClientKey.get(), {}).isEmpty());
        QVERIFY(HostApproval::openEnvelope(nullptr, m_Envelope).isEmpty());

        const auto wrongMgfEnvelope = seal(m_ClientKey.get(), ApprovalSecret, EVP_sha1());
        QVERIFY(!wrongMgfEnvelope.isEmpty());
        QVERIFY(HostApproval::openEnvelope(m_ClientKey.get(), wrongMgfEnvelope).isEmpty());
    }

    void rejectsInvalidPlaintext_data()
    {
        QTest::addColumn<QByteArray>("plaintext");
        QTest::newRow("short") << ApprovalSecret.left(63);
        QTest::newRow("long") << (ApprovalSecret + 'F');
        QTest::newRow("lowercase") << ApprovalSecret.toLower();
        QTest::newRow("non-hex") << QByteArray(64, 'Z');
        QTest::newRow("embedded-null") << (ApprovalSecret.left(63) + '\0');
    }

    void rejectsInvalidPlaintext()
    {
        QFETCH(QByteArray, plaintext);
        const auto envelope = seal(m_ClientKey.get(), plaintext);
        QVERIFY(!envelope.isEmpty());
        QVERIFY(HostApproval::openEnvelope(m_ClientKey.get(), envelope).isEmpty());
    }

private:
    RsaKey m_ClientKey{nullptr, EVP_PKEY_free};
    QByteArray m_Envelope;
};

QTEST_GUILESS_MAIN(HostApprovalTest)
#include "tst_hostapproval.moc"
