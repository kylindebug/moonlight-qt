QT = core network testlib
CONFIG += c++17 console testcase
CONFIG -= app_bundle
TEMPLATE = app
TARGET = tst_hostapproval

SOURCES += tst_hostapproval.cpp ../../app/backend/hostapproval.cpp
HEADERS += ../../app/backend/hostapproval.h

win32:!win32-g++ {
    OPENSSL_DIR = $$clean_path($$PWD/../../libs/windows)
    contains(QT_ARCH, x86_64): OPENSSL_ARCH = x64
    contains(QT_ARCH, arm64): OPENSSL_ARCH = arm64
    isEmpty(OPENSSL_ARCH): error("Unsupported OpenSSL test architecture: $$QT_ARCH")
    INCLUDEPATH += $$OPENSSL_DIR/include/$$OPENSSL_ARCH $$OPENSSL_DIR/include
    LIBS += -L$$OPENSSL_DIR/lib/$$OPENSSL_ARCH -llibcrypto
} else {
    CONFIG += link_pkgconfig
    PKGCONFIG += openssl
}
