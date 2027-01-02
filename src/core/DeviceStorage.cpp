/*
 *  Copyright (C) 2026 Frederic Ruget <fred@atlant.is>
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 2 or (at your option)
 *  version 3 of the License.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "DeviceStorage.h"

#include <QDateTime>
#include <limits>

#include "config-keepassx.h"

#include "core/AsyncTask.h"
#include "core/Database.h"
#include "keys/CompositeKey.h"
#include "keys/FileKey.h"

#include <QBuffer>

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QThread>

#include <mutex>

#ifdef KPXC_FEATURE_YUBIBLOB
#include <yubiblob.h>
#endif

Q_LOGGING_CATEGORY(lcYubiKey, "keepassyb.yubikey", QtWarningMsg)

/**
 * Times one operation on the security key and logs it when it ends (yb spec 0047
 * S1): the total, split into waiting for the PIN prompt, waiting for a
 * touch (from the touch callback to the end), and the device itself.
 */
class OpLog
{
public:
    /// `shown`: what the progress dialog says while it runs; `touch`: what
    /// it says while the device waits for a touch (what the touch is for,
    /// yb spec 0051 S5).
    OpLog(DeviceStorage* storage,
          const char* what,
          const QString& device,
          const QString& blob,
          const QString& shown,
          const QString& touch)
        : m_storage(storage)
        , m_what(what)
        , m_device(device)
        , m_blob(blob)
        , m_text(shown)
        , m_touchText(touch)
        , m_shown(shown)
    {
        m_total.start();
        m_storage->m_op = this;
        if (m_storage->m_progress) {
            m_storage->m_progress(shown, false);
        }
    }

    ~OpLog()
    {
        m_storage->m_op = nullptr;
        if (m_storage->m_progress) {
            m_storage->m_progress({}, false);
        }
        const auto total = m_total.elapsed();
        const auto touch = m_touchMs >= 0 ? m_touchMs : m_touch.isValid() ? m_touch.elapsed() : 0;
        qCInfo(lcYubiKey).noquote() << QString("%1 %2: %3 in %4 ms (PIN prompt %5 ms, touch %6 ms, device %7 ms)")
                                           .arg(m_what, m_blob, m_outcome)
                                           .arg(total)
                                           .arg(m_pinMs)
                                           .arg(touch)
                                           .arg(total - m_pinMs - touch);
    }

    void outcome(const QString& outcome)
    {
        m_outcome = outcome;
    }
    void addPinWait(qint64 ms)
    {
        m_pinMs += ms;
    }
    /// The device waits for a touch: say what for, at once.  `select`: only
    /// to tell it from the others; the operation's touch follows.
    void touchStarted(bool select)
    {
        if (!m_touch.isValid()) {
            m_touch.start();
        }
        m_shown =
            select ? QCoreApplication::translate("DeviceStorage", "Touch %1 to tell it from the other security keys.")
                         .arg(DeviceStorage::deviceName(m_device))
                   : m_touchText;
        if (m_storage->m_progress) {
            m_storage->m_progress(m_shown, true);
        }
    }
    /// Touched, refused or timed out: back to what the operation does.
    void touchEnded()
    {
        if (m_touch.isValid()) {
            m_touchMs = m_touch.elapsed();
        }
        m_shown = m_text;
        if (m_storage->m_progress) {
            m_storage->m_progress(m_shown, false);
        }
    }
    /// A prompt (the PIN, a question) is shown: the progress dialog, which
    /// is modal, steps aside, then comes back.
    void prompting(const std::function<void()>& prompt)
    {
        if (m_storage->m_progress) {
            m_storage->m_progress({}, false);
        }
        prompt();
        if (m_storage->m_progress) {
            m_storage->m_progress(m_shown, false);
        }
    }

private:
    DeviceStorage* m_storage;
    QString m_what;
    QString m_device;
    QString m_blob;
    /// What the progress dialog says: the operation's text, or the touch's.
    QString m_text;
    QString m_touchText;
    QString m_shown;
    /// How long the touch took, once over (-1: not over, or none).
    qint64 m_touchMs = -1;
    QString m_outcome = QStringLiteral("failed");
    QElapsedTimer m_total;
    QElapsedTimer m_touch;
    qint64 m_pinMs = 0;
};

namespace
{
    const QString kScheme = QStringLiteral("yb:");
    /// Before yb spec 0056: refused, with a message.
    const QString kOldScheme = QStringLiteral("yubikey:");

    QString tr(const char* text)
    {
        return QCoreApplication::translate("DeviceStorage", text);
    }

    /// The vault's name without its `.kdbx` extension.
    QString stem(const QString& blob)
    {
        return blob.endsWith(".kdbx") ? blob.chopped(5) : blob;
    }

    /// A new key file written while the vault still uses the old one (yb
    /// spec 0056 S6): `<vault>.keyx.new`, until the vault is written with
    /// it.  Not a `.kdbx` blob, so not listed as a vault.
    QString pendingKeyFileName(const QString& blob)
    {
        return DeviceStorage::keyFileName(blob) + ".new";
    }

    /// The stored master password of KeePassYB before yb spec 0056 (spec
    /// 0046 S3, withdrawn): no longer read or written.
    QString obsoletePasswordName(const QString& blob)
    {
        return stem(blob) + ".passwd";
    }

    /// The family's part of a location (yb spec 0056 S1).
    QString familyToken(DeviceStorage::Family family)
    {
        return family == DeviceStorage::Family::ETokenFusion ? QStringLiteral("etoken") : QStringLiteral("yubikey");
    }

    bool familyFromToken(const QString& token, DeviceStorage::Family* family)
    {
        if (token == QLatin1String("yubikey")) {
            *family = DeviceStorage::Family::YubiKey;
            return true;
        }
        if (token == QLatin1String("etoken")) {
            *family = DeviceStorage::Family::ETokenFusion;
            return true;
        }
        return false;
    }

    QString familyName(DeviceStorage::Family family)
    {
        return family == DeviceStorage::Family::ETokenFusion ? QStringLiteral("eToken Fusion")
                                                             : QStringLiteral("YubiKey");
    }

    /// What the progress dialog says while the device waits for a touch,
    /// naming the device (yb spec 0056 S2): `action` is what the touch is
    /// for ("save Passwords.kdbx").
    QString touchPrompt(const QString& device, const QString& action)
    {
        DeviceStorage::Family family;
        if (!familyFromToken(device.section('/', 0, 0), &family)) {
            return tr("Touch your security key to %1.").arg(action);
        }
        return family == DeviceStorage::Family::ETokenFusion ? tr("Touch the tip of the eToken to %1.").arg(action)
                                                             : tr("Touch your YubiKey to %1.").arg(action);
    }

    /// A KDBX file older than version 4: its content has no HMAC, so its own
    /// integrity check is weaker (KDBX 3.1: AES-CBC, header hash, stream
    /// start bytes).
    bool isBeforeKdbx4(const QByteArray& data)
    {
        // Two 4-byte signatures, then the version: minor (2 bytes), major
        // (2 bytes), little-endian.
        if (data.size() < 12) {
            return false;
        }
        const auto major = static_cast<quint8>(data[10]) | (static_cast<quint8>(data[11]) << 8);
        return major < 4;
    }

    /// The statuses of a store whose FIDO2 side cannot be used now: a read without its check is then possible (yb spec
    /// 0044).
    bool isLocked(DeviceStorage::Status status)
    {
        switch (status) {
        case DeviceStorage::PinBlocked:
        case DeviceStorage::Replug:
        case DeviceStorage::FewPinAttempts:
        case DeviceStorage::NoCredential:
        case DeviceStorage::NoFido2Access:
            return true;
        default:
            return false;
        }
    }

    bool isPinFailure(DeviceStorage::Status status)
    {
        return status == DeviceStorage::WrongPin || status == DeviceStorage::PinBlocked
               || status == DeviceStorage::Replug || status == DeviceStorage::FewPinAttempts;
    }

    /// A key file's content as a KeePass key: the key file alone (yb spec
    /// 0056 S3).
    QSharedPointer<CompositeKey> keyFromKeyFile(const QByteArray& keyFile, QString* error)
    {
        auto bytes = keyFile;
        QBuffer buffer(&bytes);
        buffer.open(QIODevice::ReadOnly);
        auto fileKey = QSharedPointer<FileKey>::create();
        QString loadError;
        const bool loaded = fileKey->load(&buffer, &loadError);
        buffer.close();
        bytes.fill('\0');
        if (!loaded) {
            *error = tr("The key file kept on the security key cannot be read: %1").arg(loadError);
            return {};
        }
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(fileKey);
        return key;
    }

#ifdef KPXC_FEATURE_YUBIBLOB
    static_assert(
        DeviceStorage::Ok == YUBIBLOB_OK && DeviceStorage::NotFound == YUBIBLOB_ERR_NOT_FOUND
            && DeviceStorage::StoreFull == YUBIBLOB_ERR_STORE_FULL && DeviceStorage::CardFull == YUBIBLOB_ERR_CARD_FULL
            && DeviceStorage::WrongPin == YUBIBLOB_ERR_WRONG_PIN
            && DeviceStorage::SeveralDevices == YUBIBLOB_ERR_SEVERAL_DEVICES
            && DeviceStorage::Internal == YUBIBLOB_ERR_INTERNAL && DeviceStorage::Tampered == YUBIBLOB_ERR_TAMPERED
            && DeviceStorage::NoFido2Access == YUBIBLOB_ERR_NO_FIDO2_ACCESS
            && DeviceStorage::Encrypted == YUBIBLOB_ERR_ENCRYPTED && DeviceStorage::Changed == YUBIBLOB_ERR_CHANGED
            && DeviceStorage::Unavailable == YUBIBLOB_ERR_UNAVAILABLE
            && DeviceStorage::PinRequired == YUBIBLOB_ERR_PIN_REQUIRED
            && DeviceStorage::Canceled == YUBIBLOB_ERR_CANCELED
            && DeviceStorage::Unsupported == YUBIBLOB_ERR_UNSUPPORTED && DeviceStorage::Busy == YUBIBLOB_ERR_BUSY,
        "DeviceStorage::Status mirrors libyubiblob's status codes");

    /// The device side on libyubiblob: a session per device, kept while it
    /// answers (yb spec 0050 S1); closed when the device is gone, so that
    /// one plugged back in is simply found again.  Sessions keep the store's
    /// management key once unwrapped (yb spec 0056 S5).
    class YubiblobBackend : public DeviceStorage::Backend
    {
    public:
        YubiblobBackend()
        {
            // An incompatible library fails every call, saying so.
            m_compatible = yubiblob_abi_version() == YUBIBLOB_ABI_VERSION
                           && static_cast<int>(yubiblob_abi_minor()) >= YUBIBLOB_ABI_MINOR;
        }

        ~YubiblobBackend() override
        {
            // Closing a session drops its cached management key, zeroized.
            for (auto* handle : std::as_const(m_sessions)) {
                yubiblob_session_close(handle);
            }
            yubiblob_cancel_token_free(m_cancel);
        }

        DeviceStorage::Status listDevices(QList<DeviceStorage::Device>* devices, QString* error) override
        {
            if (!compatible(error)) {
                return DeviceStorage::NotAvailable;
            }
            yubiblob_devices_t* found = nullptr;
            auto status = check(yubiblob_devices_list(m_cancel, &found), error);
            if (status != DeviceStorage::Ok) {
                return status;
            }
            devices->clear();
            for (size_t i = 0; i < yubiblob_devices_count(found); ++i) {
                const auto* d = yubiblob_devices_get(found, i);
                DeviceStorage::Device device;
                switch (yubiblob_device_family(d)) {
                case YUBIBLOB_FAMILY_YUBIKEY:
                    device.family = DeviceStorage::Family::YubiKey;
                    break;
                case YUBIBLOB_FAMILY_ETOKEN_FUSION:
                    device.family = DeviceStorage::Family::ETokenFusion;
                    break;
                default:
                    // A family that a later libyubiblob added.
                    continue;
                }
                device.serial = QString::fromUtf8(yubiblob_device_serial(d));
                device.label = QString::fromUtf8(yubiblob_device_label(d));
                device.firmware = QString::fromUtf8(yubiblob_device_firmware(d));
                device.hasStore = yubiblob_device_has_store(d);
                devices->append(device);
            }
            yubiblob_devices_free(found);
            return DeviceStorage::Ok;
        }

        DeviceStorage::Status refresh(const QString& device, QString* error) override
        {
            auto known = m_sessions.constFind(device);
            if (known == m_sessions.constEnd()) {
                // A new session reads the store.
                yubiblob_session_t* handle = nullptr;
                return session(device, &handle, error);
            }
            auto status = check(yubiblob_session_refresh(*known, m_cancel), error);
            if (status == DeviceStorage::Ok && isLegacy(*known)) {
                status = DeviceStorage::LegacyStore;
            }
            return done(device, status);
        }

        DeviceStorage::Status
        list(const QString& device, QList<DeviceStorage::BlobInfo>* blobs, QString* error) override
        {
            yubiblob_session_t* handle = nullptr;
            auto status = session(device, &handle, error);
            if (status != DeviceStorage::Ok) {
                return status;
            }
            yubiblob_blobs_t* found = nullptr;
            status = done(device, check(yubiblob_session_list(handle, &found), error));
            if (status != DeviceStorage::Ok) {
                return status;
            }
            blobs->clear();
            for (size_t i = 0; i < yubiblob_blobs_count(found); ++i) {
                const auto* b = yubiblob_blobs_get(found, i);
                blobs->append({QString::fromUtf8(yubiblob_blob_name(b)),
                               yubiblob_blob_size(b),
                               yubiblob_blob_mtime(b),
                               yubiblob_blob_generation(b),
                               yubiblob_blob_encrypted(b)});
            }
            yubiblob_blobs_free(found);
            return DeviceStorage::Ok;
        }

        DeviceStorage::Status fetch(const QString& device,
                                    const QString& name,
                                    const QByteArray& pin,
                                    QByteArray* data,
                                    QString* error,
                                    int* pinTries) override
        {
            yubiblob_session_t* handle = nullptr;
            auto status = session(device, &handle, error);
            if (status != DeviceStorage::Ok) {
                return status;
            }
            yubiblob_buffer_t* content = nullptr;
            const auto blob = name.toUtf8();
            status =
                done(device,
                     check(yubiblob_session_fetch(handle, blob.constData(), bytes(pin), size(pin), m_cancel, &content),
                           error,
                           pinTries));
            if (status == DeviceStorage::Ok) {
                take(content, data);
            }
            return status;
        }

        DeviceStorage::Status
        fetchUnencrypted(const QString& device, const QString& name, QByteArray* data, QString* error) override
        {
            yubiblob_session_t* handle = nullptr;
            auto status = session(device, &handle, error);
            if (status != DeviceStorage::Ok) {
                return status;
            }
            yubiblob_buffer_t* content = nullptr;
            const auto blob = name.toUtf8();
            status = done(
                device, check(yubiblob_session_fetch_unencrypted(handle, blob.constData(), nullptr, &content), error));
            if (status == DeviceStorage::Ok) {
                take(content, data);
            }
            return status;
        }

        DeviceStorage::Status store(const QString& device,
                                    const QString& name,
                                    const QByteArray& data,
                                    bool encrypt,
                                    bool ifUnchanged,
                                    const QByteArray& pin,
                                    QString* error,
                                    int* pinTries) override
        {
            yubiblob_session_t* handle = nullptr;
            auto status = session(device, &handle, error);
            if (status != DeviceStorage::Ok) {
                return status;
            }
            const auto blob = name.toUtf8();
            const uint32_t flags =
                (encrypt ? YUBIBLOB_STORE_ENCRYPT : 0) | (ifUnchanged ? YUBIBLOB_STORE_IF_UNCHANGED : 0);
            return done(
                device,
                check(yubiblob_session_store(
                          handle, blob.constData(), bytes(data), size(data), flags, bytes(pin), size(pin), m_cancel),
                      error,
                      pinTries));
        }

        DeviceStorage::Status remove(const QString& device,
                                     const QString& name,
                                     const QByteArray& pin,
                                     QString* error,
                                     int* pinTries) override
        {
            yubiblob_session_t* handle = nullptr;
            auto status = session(device, &handle, error);
            if (status != DeviceStorage::Ok) {
                return status;
            }
            const auto blob = name.toUtf8();
            return done(device,
                        check(yubiblob_session_remove(handle, blob.constData(), 0, bytes(pin), size(pin), m_cancel),
                              error,
                              pinTries));
        }

        void forgetManagementKey(const QString& device) override
        {
            // Without a session, nothing is cached.
            if (auto known = m_sessions.constFind(device); known != m_sessions.constEnd()) {
                yubiblob_session_forget_management_key(*known);
            }
        }

        void newOperation() override
        {
            // Operations don't overlap: no call uses the last one's token.
            const std::lock_guard<std::mutex> lock(m_cancelMutex);
            yubiblob_cancel_token_free(m_cancel);
            m_cancel = nullptr;
            if (m_compatible) {
                // Without one (it does not fail), calls are not canceled.
                yubiblob_cancel_token_new(&m_cancel);
            }
        }

        void cancel() override
        {
            const std::lock_guard<std::mutex> lock(m_cancelMutex);
            yubiblob_cancel_token_cancel(m_cancel);
        }

    private:
        static void touched(uint32_t reason, void* user)
        {
            auto* self = static_cast<YubiblobBackend*>(user);
            if (self->touchNotice) {
                self->touchNotice(reason == YUBIBLOB_TOUCH_SELECT);
            }
        }

        static void touchOver(void* user)
        {
            auto* self = static_cast<YubiblobBackend*>(user);
            if (self->touchedNotice) {
                self->touchedNotice();
            }
        }

        static const uint8_t* bytes(const QByteArray& data)
        {
            return reinterpret_cast<const uint8_t*>(data.constData());
        }

        static size_t size(const QByteArray& data)
        {
            return static_cast<size_t>(data.size());
        }

        /// The buffer's bytes into `data`; the buffer is overwritten and freed.
        static void take(yubiblob_buffer_t* content, QByteArray* data)
        {
            *data = QByteArray(reinterpret_cast<const char*>(yubiblob_buffer_data(content)),
                               static_cast<qsizetype>(yubiblob_buffer_len(content)));
            yubiblob_buffer_free(content);
        }

        static bool isLegacy(const yubiblob_session_t* handle)
        {
            return yubiblob_session_store_kind(handle) == YUBIBLOB_KIND_LEGACY;
        }

        bool compatible(QString* error) const
        {
            if (!m_compatible) {
                *error = tr("This libyubiblob (%1) is not the version KeePassYB was built with.")
                             .arg(QString::fromUtf8(yubiblob_version()));
            }
            return m_compatible;
        }

        /// The device's session, opened (which reads the store) if there is
        /// none.  None is kept on a legacy store, so that `yb format` can
        /// run.
        DeviceStorage::Status session(const QString& device, yubiblob_session_t** handle, QString* error)
        {
            if (!compatible(error)) {
                return DeviceStorage::NotAvailable;
            }
            if (auto known = m_sessions.constFind(device); known != m_sessions.constEnd()) {
                *handle = *known;
                return DeviceStorage::Ok;
            }
            // `<family>/<serial>` (yb spec 0056 S1); the session keeps the
            // management key once unwrapped (S5).
            const auto text = device.toUtf8();
            yubiblob_session_t* opened = nullptr;
            auto status = check(yubiblob_session_open(device.isEmpty() ? nullptr : text.constData(),
                                                      YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY,
                                                      m_cancel,
                                                      &opened),
                                error);
            if (status != DeviceStorage::Ok) {
                return status;
            }
            if (isLegacy(opened)) {
                yubiblob_session_close(opened);
                return DeviceStorage::LegacyStore;
            }
            yubiblob_session_set_touch_observer(opened, &YubiblobBackend::touched, &YubiblobBackend::touchOver, this);
            m_sessions.insert(device, opened);
            *handle = opened;
            return DeviceStorage::Ok;
        }

        /// After a call: a session whose device is gone (or changed) is
        /// closed, which drops its management key; the next call opens a new
        /// one.
        DeviceStorage::Status done(const QString& device, DeviceStorage::Status status)
        {
            if (status == DeviceStorage::NoDevice || status == DeviceStorage::CardRemoved
                || status == DeviceStorage::NoStore || status == DeviceStorage::SeveralDevices
                || status == DeviceStorage::LegacyStore) {
                if (auto it = m_sessions.find(device); it != m_sessions.end()) {
                    yubiblob_session_close(*it);
                    m_sessions.erase(it);
                }
            }
            return status;
        }

        static DeviceStorage::Status check(yubiblob_status_t status, QString* error, int* pinTries = nullptr)
        {
            if (status != YUBIBLOB_OK) {
                *error = QString::fromUtf8(yubiblob_last_error_message());
                if (pinTries) {
                    *pinTries = yubiblob_last_error_pin_tries();
                }
            }
            return static_cast<DeviceStorage::Status>(status);
        }

        bool m_compatible = false;
        /// Sessions by device (`<family>/<serial>`).
        QHash<QString, yubiblob_session_t*> m_sessions;
        /// The running operation's token; the mutex guards its replacement
        /// against `cancel`, which any thread may call.
        std::mutex m_cancelMutex;
        yubiblob_cancel_token_t* m_cancel = nullptr;
    };
#else
    /// Built without libyubiblob: every operation says so.
    class UnavailableBackend : public DeviceStorage::Backend
    {
    public:
        DeviceStorage::Status listDevices(QList<DeviceStorage::Device>*, QString* error) override
        {
            return unavailable(error);
        }
        DeviceStorage::Status refresh(const QString&, QString* error) override
        {
            return unavailable(error);
        }
        DeviceStorage::Status list(const QString&, QList<DeviceStorage::BlobInfo>*, QString* error) override
        {
            return unavailable(error);
        }
        DeviceStorage::Status
        fetch(const QString&, const QString&, const QByteArray&, QByteArray*, QString* error, int*) override
        {
            return unavailable(error);
        }
        DeviceStorage::Status fetchUnencrypted(const QString&, const QString&, QByteArray*, QString* error) override
        {
            return unavailable(error);
        }
        DeviceStorage::Status
        store(const QString&, const QString&, const QByteArray&, bool, bool, const QByteArray&, QString* error, int*)
            override
        {
            return unavailable(error);
        }
        DeviceStorage::Status remove(const QString&, const QString&, const QByteArray&, QString* error, int*) override
        {
            return unavailable(error);
        }
        void forgetManagementKey(const QString&) override
        {
        }
        void newOperation() override
        {
        }
        void cancel() override
        {
        }

    private:
        static DeviceStorage::Status unavailable(QString* error)
        {
            *error = tr("This KeePassYB was built without security key storage (libyubiblob).");
            return DeviceStorage::NotAvailable;
        }
    };
#endif

    std::unique_ptr<DeviceStorage::Backend> defaultBackend()
    {
#ifdef KPXC_FEATURE_YUBIBLOB
        return std::make_unique<YubiblobBackend>();
#else
        return std::make_unique<UnavailableBackend>();
#endif
    }
} // namespace

DeviceStorage::DeviceStorage()
{
    setBackend(nullptr);
}

DeviceStorage* DeviceStorage::instance()
{
    static DeviceStorage storage;
    return &storage;
}

QString DeviceStorage::Device::id() const
{
    return familyToken(family) + "/" + serial;
}

QString DeviceStorage::Device::name() const
{
    return familyName(family) + " " + serial;
}

QString DeviceStorage::Device::title() const
{
    return label.isEmpty() ? name() : QString("%1 (%2)").arg(name(), label);
}

bool DeviceStorage::isDeviceLocation(const QString& location)
{
    return location.startsWith(kScheme);
}

bool DeviceStorage::isOldLocation(const QString& location)
{
    return location.startsWith(kOldScheme);
}

QString DeviceStorage::oldLocationMessage()
{
    return tr("This location uses the old \"yubikey:\" form; open the vault again from the security key.");
}

QString DeviceStorage::location(const QString& device, const QString& blob)
{
    return kScheme + device + "/" + blob;
}

bool DeviceStorage::parse(const QString& location, QString* device, QString* blob)
{
    if (!isDeviceLocation(location)) {
        return false;
    }
    // `<family>/<serial>/<vault>`: no part contains a slash (yb spec 0056
    // S1).
    const auto parts = location.mid(kScheme.size()).split('/');
    Family family;
    if (parts.size() != 3 || !familyFromToken(parts[0], &family) || parts[1].isEmpty() || parts[2].isEmpty()) {
        return false;
    }
    *device = parts[0] + "/" + parts[1];
    *blob = parts[2];
    return true;
}

QString DeviceStorage::deviceName(const QString& device)
{
    Family family;
    if (!familyFromToken(device.section('/', 0, 0), &family)) {
        return device;
    }
    return familyName(family) + " " + device.section('/', 1);
}

QString DeviceStorage::describeLocation(const QString& location)
{
    QString device, blob;
    if (!parse(location, &device, &blob)) {
        return location;
    }
    return tr("%1 on %2").arg(blob, deviceName(device));
}

QString DeviceStorage::keyFileName(const QString& blob)
{
    return stem(blob) + ".keyx";
}

QString DeviceStorage::vaultName(const QString& input)
{
    auto name = input.trimmed();
    if (name.isEmpty() || name == ".kdbx" || name.contains('/') || name.contains(QChar(0))) {
        return {};
    }
    if (!name.endsWith(".kdbx")) {
        name += ".kdbx";
    }
    // yb's limit on blob names.
    return name.toUtf8().size() <= 255 ? name : QString();
}

QString DeviceStorage::describe(Status status, const QString& detail, const QString& blob, int pinTries) const
{
    switch (status) {
    case NotFound:
        return tr("%1 is not on the security key.").arg(blob);
    case StoreFull:
        return tr("Not enough room on the security key to save %1: it needs room for a second copy while saving.")
            .arg(blob);
    case CardFull:
        return tr("The security key's memory ran out while saving %1: the previous version is kept. Make room on "
                  "the security key, then save again.")
            .arg(blob);
    case WrongPin:
        return pinTries >= 0 ? tr("Wrong FIDO2 PIN (%1 tries left).").arg(pinTries) : tr("Wrong FIDO2 PIN.");
    case PinBlocked:
        return tr("The security key's FIDO2 PIN is blocked: only a FIDO2 reset clears it, and it destroys the "
                  "security key's encrypted blobs.");
    case NoDevice:
        return tr("No security key found.");
    case SeveralDevices:
        return tr("Several security keys are connected: choose one.");
    case NoStore:
        return tr("This security key is not set up for yb (yb format).");
    case Corrupted:
        return tr("%1 on the security key is corrupted or was tampered with: it was not read.").arg(blob);
    case Tampered:
        return tr("%1 failed the security key's integrity check (its seal, or the management key: its PIV "
                  "application may have been reset): nothing was read or written.")
            .arg(blob);
    case NoTouch:
        return tr("The security key was not touched in time.");
    case FewPinAttempts:
        return tr("Only 3 FIDO2 PIN attempts or fewer are left: KeePassYB does not try the PIN, as a blocked "
                  "FIDO2 PIN cannot be unblocked.");
    case Replug:
        return tr("Three wrong FIDO2 PINs in a row: unplug the security key and plug it back in.");
    case NoCredential:
        return tr("The security key's FIDO2 application was reset: the store's credential is gone.");
    case NoFido2Access:
        return tr("The security key's FIDO2 side cannot be reached (FIDO application disabled, or no access to "
                  "the device).");
    case Changed:
        return tr("%1 was changed on the security key since it was opened: nothing was written.").arg(blob);
    case Canceled:
        return tr("Canceled.");
    case Busy:
        return tr("Another program is using the security key: try again when it is done.");
    case LegacyStore:
        return tr("This security key has a legacy store, which KeePassYB does not support. Get its vaults out with "
                  "\"yb fetch\", then make a new store with \"yb format\".");
    default:
        return detail;
    }
}

void DeviceStorage::prompt(const std::function<void()>& f)
{
    // Not under the progress dialog (yb spec 0047 S4): it is modal, and
    // would take the keyboard from the prompt.
    if (m_op) {
        m_op->prompting([&] { onGuiThread(f); });
    } else {
        onGuiThread(f);
    }
}

void DeviceStorage::onGuiThread(const std::function<void()>& f) const
{
    // Saves run on a worker thread; prompts are GUI, so they run on the GUI
    // thread (which runs an event loop while it waits).
    auto* app = QCoreApplication::instance();
    if (app && QThread::currentThread() != app->thread()) {
        QMetaObject::invokeMethod(app, f, Qt::BlockingQueuedConnection);
    } else {
        f();
    }
}

bool DeviceStorage::pinFor(const QString& device, QByteArray* pin, QString* error)
{
    if (!m_pins.contains(device)) {
        QString entered;
        if (m_pinPrompt) {
            QElapsedTimer waited;
            waited.start();
            prompt([&] { entered = m_pinPrompt(deviceName(device)); });
            if (m_op) {
                m_op->addPinWait(waited.elapsed());
            }
            qCInfo(lcYubiKey).noquote() << QString("FIDO2 PIN prompt: %1 after %2 ms")
                                               .arg(entered.isNull() ? "cancelled" : "entered")
                                               .arg(waited.elapsed());
        }
        if (entered.isEmpty()) {
            *error = tr("The security key's FIDO2 PIN is needed.");
            return false;
        }
        setPin(device, entered);
    }
    *pin = m_pins.value(device);
    return true;
}

template <typename F>
DeviceStorage::Status DeviceStorage::withPin(const QString& device, const QString& blob, F call, QString* error)
{
    auto pin = m_pins.value(device);
    QString detail;
    int tries = -1;
    auto status = call(pin, &detail, &tries);
    if (status == PinRequired) {
        if (!pinFor(device, &pin, error)) {
            return Canceled;
        }
        status = call(pin, &detail, &tries);
    }
    pin.fill('\0');
    if (status != Ok) {
        if (isPinFailure(status)) {
            forgetPin(device);
        }
        *error = describe(status, detail, blob, tries);
    }
    return status;
}

bool DeviceStorage::listing(const QString& device, QList<BlobInfo>* blobs, Status* status, QString* error)
{
    // From the snapshot (yb spec 0050 S1).
    QString detail;
    QElapsedTimer listed;
    listed.start();
    *status = m_backend->list(device, blobs, &detail);
    qCInfo(lcYubiKey).noquote() << QString("list: status %1 in %2 ms").arg(*status).arg(listed.elapsed());
    if (*status != Ok) {
        *error = describe(*status, detail);
        return false;
    }
    return true;
}

bool DeviceStorage::refreshImpl(const QString& device, QString* error)
{
    QString detail;
    QElapsedTimer asked;
    asked.start();
    const auto status = m_backend->refresh(device, &detail);
    qCInfo(lcYubiKey).noquote() << QString("refresh: status %1 in %2 ms").arg(status).arg(asked.elapsed());
    if (status != Ok) {
        if (error) {
            *error = describe(status, detail);
        }
        return false;
    }
    return true;
}

bool DeviceStorage::find(const QString& device, const QString& blob, BlobInfo* info, Status* status, QString* error)
{
    QList<BlobInfo> blobs;
    if (!listing(device, &blobs, status, error)) {
        return false;
    }
    for (const auto& b : blobs) {
        if (b.name == blob) {
            *info = b;
            return true;
        }
    }
    *status = NotFound;
    *error = describe(NotFound, {}, blob);
    return false;
}

DeviceStorage::Status DeviceStorage::fetch(const QString& device, const QString& blob, QByteArray* data, QString* error)
{
    return withPin(
        device,
        blob,
        [&](const QByteArray& pin, QString* detail, int* tries) {
            return m_backend->fetch(device, blob, pin, data, detail, tries);
        },
        error);
}

bool DeviceStorage::readUnverified(const QString& device,
                                   const QString& blob,
                                   const QString& reason,
                                   QByteArray* data,
                                   QString* error)
{
    QByteArray bytes;
    QString detail;
    auto status = m_backend->fetchUnencrypted(device, blob, &bytes, &detail);
    if (status != Ok) {
        *error = describe(status, detail, blob);
        return false;
    }
    bool agreed = false;
    if (m_unverifiedReadPrompt) {
        prompt([&] { agreed = m_unverifiedReadPrompt(blob, reason, isBeforeKdbx4(bytes)); });
    }
    if (!agreed) {
        bytes.fill('\0');
        *error = reason;
        return false;
    }
    *data = bytes;
    return true;
}

bool DeviceStorage::readImpl(const QString& location, QByteArray* data, QString* error, bool mayAskPin)
{
    QString device, blob;
    if (!parse(location, &device, &blob)) {
        *error = tr("Not a device location: %1").arg(location);
        return false;
    }
    OpLog op(this,
             "read",
             device,
             blob,
             tr("Reading %1 from the security key…").arg(blob),
             touchPrompt(device, tr("read %1").arg(blob)));
    BlobInfo info;
    Status status;
    if (!find(device, blob, &info, &status, error)) {
        // Perhaps stored since the snapshot: look again (yb spec 0050 S1).
        if (status != NotFound || !refreshImpl(device, nullptr) || !find(device, blob, &info, &status, error)) {
            return false;
        }
    }
    const auto current = QByteArray::number(info.generation) + ":" + QByteArray::number(info.size);
    auto cached = m_cache.constFind(location);
    if (cached != m_cache.constEnd() && cached->fingerprint == current) {
        *data = cached->data;
        op.outcome("cached, unchanged on the security key");
        return true;
    }

    // A KDBX 4 vault needs no PIN (yb spec 0047 S4): it is read with its
    // checksum only, as KDBX 4 checks its own integrity (an HMAC per block,
    // keyed by the vault's key).  A KDBX 3.1 vault, whose own check is weaker,
    // keeps the device's full check.
    if (!info.encrypted) {
        QByteArray bytes;
        QString detail;
        status = m_backend->fetchUnencrypted(device, blob, &bytes, &detail);
        if (status != Ok) {
            *error = describe(status, detail, blob);
            return false;
        }
        if (!isBeforeKdbx4(bytes)) {
            *data = bytes;
            m_cache.insert(location, {*data, current});
            op.outcome("read without PIN (checksum only, KDBX 4)");
            return true;
        }
        bytes.fill('\0');
        qCInfo(lcYubiKey).noquote() << QString("%1 is KDBX 3.1: read again with the full check").arg(blob);
    }

    if (!mayAskPin && !m_pins.contains(device)) {
        *error = tr("%1 is read from the security key when unlocking.").arg(blob);
        return false;
    }
    status = fetch(device, blob, data, error);
    if (status != Ok) {
        // A locked device: an unencrypted vault can still be read, with its
        // checksum only, if the user agrees.
        if (info.encrypted || !isLocked(status)) {
            return false;
        }
        const auto reason = *error;
        if (!readUnverified(device, blob, reason, data, error)) {
            return false;
        }
        op.outcome("read with the checksum only (locked security key, user agreed)");
    } else {
        op.outcome("read with the FIDO2 PIN");
    }
    m_cache.insert(location, {*data, current});
    return true;
}

bool DeviceStorage::writeImpl(const QString& location,
                              const QByteArray& data,
                              QString* error,
                              Status* result,
                              bool ifUnchanged)
{
    if (result) {
        *result = Internal;
    }
    QString device, blob;
    if (!parse(location, &device, &blob)) {
        *error = tr("Not a device location: %1").arg(location);
        return false;
    }
    OpLog op(this,
             "write",
             device,
             blob,
             tr("Saving %1 to the security key…").arg(blob),
             touchPrompt(device, tr("save %1").arg(blob)));
    // A vault stored encrypted by an older version is rewritten unencrypted.
    BlobInfo previous;
    Status status;
    QString ignored;
    const bool wasEncrypted = find(device, blob, &previous, &status, &ignored) && previous.encrypted;

    // Unencrypted: the vault is encrypted by its KeePass key (its master
    // password, or its key file, yb spec 0056 S3), and a locked device must
    // not lock the user out of it.  With the session's cached management
    // key, it takes no PIN and no touch (S5).
    status = withPin(
        device,
        blob,
        [&](const QByteArray& pin, QString* detail, int* tries) {
            return m_backend->store(device, blob, data, false, ifUnchanged, pin, detail, tries);
        },
        error);
    if (result) {
        *result = status;
    }
    if (status != Ok) {
        if (status == Changed) {
            op.outcome("changed on the security key since read: not written");
        } else if (status == Canceled) {
            op.outcome("canceled");
        }
        return false;
    }
    BlobInfo info;
    const auto fingerprint = find(device, blob, &info, &status, &ignored)
                                 ? QByteArray::number(info.generation) + ":" + QByteArray::number(info.size)
                                 : QByteArray();
    m_cache.insert(location, {data, fingerprint});
    op.outcome(QString("written, %1 bytes").arg(data.size()));
    if (wasEncrypted && !m_toldUnencrypted.contains(location) && m_notice) {
        m_toldUnencrypted.insert(location);
        const auto message =
            tr("%1 is now stored unencrypted on the security key: it stays encrypted by its master password, "
               "and a locked security key can no longer lock you out of it.")
                .arg(blob);
        onGuiThread([&] { m_notice(message); });
    }
    return true;
}

QStringList DeviceStorage::listVaultsImpl(const QString& device, QString* error, Status* status)
{
    QList<BlobInfo> blobs;
    Status result;
    const bool listed = listing(device, &blobs, &result, error);
    if (status) {
        *status = result;
    }
    if (!listed) {
        return {};
    }
    QStringList vaults;
    for (const auto& b : blobs) {
        if (b.name.endsWith(".kdbx")) {
            vaults << b.name;
        }
    }
    vaults.sort();
    return vaults;
}

bool DeviceStorage::hasKeyFileImpl(const QString& location)
{
    QString device, blob, error;
    BlobInfo info;
    Status status;
    return parse(location, &device, &blob) && find(device, keyFileName(blob), &info, &status, &error);
}

bool DeviceStorage::readKeyFileImpl(const QString& location, const QString& name, QByteArray* keyFile, QString* error)
{
    QString device, blob;
    if (!parse(location, &device, &blob)) {
        *error = tr("Not a device location: %1").arg(location);
        return false;
    }
    OpLog op(this,
             "read key file",
             device,
             name,
             tr("Reading the key file of %1 from the security key…").arg(blob),
             touchPrompt(device, tr("unlock %1").arg(blob)));
    BlobInfo info;
    Status status;
    if (!find(device, name, &info, &status, error)) {
        return false;
    }
    // Used only encrypted: otherwise anyone holding the device could read it.
    if (!info.encrypted) {
        *error = tr("%1 on the security key is not used: a key file is kept only encrypted.").arg(name);
        op.outcome("not used: unencrypted");
        return false;
    }
    // One FIDO2 assertion: the key file, and the management key, kept by
    // the session (yb spec 0056 S4, S5).
    if (fetch(device, name, keyFile, error) != Ok) {
        return false;
    }
    op.outcome("read with the FIDO2 PIN");
    return true;
}

bool DeviceStorage::storeBlob(const QString& device,
                              const QString& name,
                              const QByteArray& data,
                              bool encrypt,
                              const QString& shown,
                              const QString& touch,
                              QString* error)
{
    OpLog op(this, "store", device, name, shown, touch);
    const auto status = withPin(
        device,
        name,
        [&](const QByteArray& pin, QString* detail, int* tries) {
            return m_backend->store(device, name, data, encrypt, false, pin, detail, tries);
        },
        error);
    if (status != Ok) {
        return false;
    }
    op.outcome(encrypt ? "stored, encrypted" : "stored");
    return true;
}

bool DeviceStorage::removeBlob(const QString& device, const QString& name, QString* error)
{
    // Not there: nothing to remove.
    BlobInfo info;
    Status status;
    QString ignored;
    if (!find(device, name, &info, &status, &ignored)) {
        if (status == NotFound) {
            return true;
        }
        *error = ignored;
        return false;
    }
    OpLog op(this,
             "remove",
             device,
             name,
             tr("Deleting %1 from the security key…").arg(name),
             touchPrompt(device, tr("delete %1").arg(name)));
    status = withPin(
        device,
        name,
        [&](const QByteArray& pin, QString* detail, int* tries) {
            return m_backend->remove(device, name, pin, detail, tries);
        },
        &ignored);
    if (status != Ok && status != NotFound) {
        *error = ignored;
        return false;
    }
    op.outcome("removed");
    return true;
}

void DeviceStorage::afterVaultWrite(const QString& location)
{
    auto it = m_afterWrite.constFind(location);
    QString device, blob;
    if (it == m_afterWrite.constEnd() || !parse(location, &device, &blob)) {
        return;
    }
    const auto keyFile = it->keyFile;
    QString error;
    bool done;
    if (!keyFile.isEmpty()) {
        // The vault is written with the new key file: it replaces the old
        // one, then the pending copy goes (yb spec 0056 S6).
        done = storeBlob(device,
                         keyFileName(blob),
                         keyFile,
                         true,
                         tr("Saving the key file of %1 to the security key…").arg(blob),
                         touchPrompt(device, tr("save the key file of %1").arg(blob)),
                         &error)
               && removeBlob(device, pendingKeyFileName(blob), &error);
    } else {
        // The vault is written with its master password: its key file goes.
        done = removeBlob(device, keyFileName(blob), &error) && removeBlob(device, pendingKeyFileName(blob), &error);
    }
    if (done) {
        m_afterWrite.remove(location);
        return;
    }
    // Tried again at the next save; the vault opens meanwhile (with the
    // pending key file, or its master password).
    notify(tr("%1 is saved, but its key file on the security key could not be updated yet: %2 KeePassYB tries "
              "again at the next save.")
               .arg(blob, error));
}

template <typename F> auto DeviceStorage::offGui(F f) -> decltype(f())
{
    const auto locked = [&] {
        QMutexLocker lock(&m_mutex);
        // Every operation counts, for the saves that wait for the device
        // to be quiet (yb spec 0051 S1).
        ++m_running;
        if (m_depth++ == 0) {
            m_backend->newOperation();
        }
        struct Done
        {
            DeviceStorage* storage;
            ~Done()
            {
                storage->m_lastOperationEnd = QDateTime::currentMSecsSinceEpoch();
                --storage->m_depth;
                --storage->m_running;
            }
        } done{this};
        return f();
    };
    auto* app = QCoreApplication::instance();
    if (app && QThread::currentThread() == app->thread()) {
        return AsyncTask::runAndWaitForFuture(locked);
    }
    return locked();
}

namespace
{
    const char* const kQuitting = "KeePassYB is quitting.";
}

bool DeviceStorage::read(const QString& location, QByteArray* data, QString* error, bool mayAskPin)
{
    if (m_quitting) {
        *error = tr(kQuitting);
        return false;
    }
    return offGui([&] { return readImpl(location, data, error, mayAskPin); });
}

bool DeviceStorage::write(const QString& location,
                          const QByteArray& data,
                          QString* error,
                          Status* status,
                          bool ifUnchanged)
{
    return offGui([&] {
        if (!writeImpl(location, data, error, status, ifUnchanged)) {
            return false;
        }
        // A key file change that waited for this write (yb spec 0056 S6).
        afterVaultWrite(location);
        return true;
    });
}

bool DeviceStorage::refresh(const QString& device, QString* error)
{
    if (m_quitting) {
        return false;
    }
    return offGui([&] { return refreshImpl(device, error); });
}

QStringList DeviceStorage::listVaults(const QString& device, QString* error, Status* status)
{
    if (m_quitting) {
        *error = tr(kQuitting);
        if (status) {
            *status = NotAvailable;
        }
        return {};
    }
    return offGui([&] { return listVaultsImpl(device, error, status); });
}

QList<DeviceStorage::Device> DeviceStorage::listDevices(QString* error)
{
    if (m_quitting) {
        if (error) {
            *error = tr(kQuitting);
        }
        return {};
    }
    return offGui([&] {
        QList<Device> devices;
        QString detail;
        QElapsedTimer asked;
        asked.start();
        const auto status = m_backend->listDevices(&devices, &detail);
        qCInfo(lcYubiKey).noquote()
            << QString("devices: status %1, %2 found in %3 ms").arg(status).arg(devices.size()).arg(asked.elapsed());
        if (status != Ok) {
            if (error) {
                *error = describe(status, detail);
            }
            return QList<Device>();
        }
        QList<Device> usable;
        for (const auto& device : std::as_const(devices)) {
            if (device.hasStore) {
                usable << device;
            }
        }
        return usable;
    });
}

DeviceStorage::VaultStatus DeviceStorage::vaultStatus(const QString& location)
{
    if (m_quitting) {
        return {};
    }
    // Every question answered from the snapshot.
    return offGui([&] {
        VaultStatus status;
        status.keyFile = hasKeyFileImpl(location);
        QString device, blob, error;
        BlobInfo info;
        Status found;
        // A `<vault>.passwd` is never read; the user is told once (yb spec
        // 0056 S6).
        if (parse(location, &device, &blob) && !m_toldObsoletePassword.contains(location)
            && find(device, obsoletePasswordName(blob), &info, &found, &error)) {
            m_toldObsoletePassword.insert(location);
            status.obsoletePassword = true;
        }
        return status;
    });
}

bool DeviceStorage::hasKeyFile(const QString& location)
{
    return !m_quitting && offGui([&] { return hasKeyFileImpl(location); });
}

QList<DeviceStorage::Device> DeviceStorage::keyFileDevices()
{
    QList<Device> devices;
    for (const auto& device : listDevices()) {
        QString ignored;
        Status status;
        listVaults(device.id(), &ignored, &status);
        if (status == Ok) {
            devices << device;
        }
    }
    return devices;
}

bool DeviceStorage::removeObsoletePassword(const QString& location, QString* error)
{
    QString device, blob;
    if (!parse(location, &device, &blob)) {
        *error = tr("Not a device location: %1").arg(location);
        return false;
    }
    return offGui([&] { return removeBlob(device, obsoletePasswordName(blob), error); });
}

bool DeviceStorage::readKeyFile(const QString& location, QByteArray* keyFile, QString* error)
{
    QString device, blob;
    if (!parse(location, &device, &blob)) {
        *error = tr("Not a device location: %1").arg(location);
        return false;
    }
    return offGui([&] { return readKeyFileImpl(location, keyFileName(blob), keyFile, error); });
}

bool DeviceStorage::saveRecoveryCopy(const QString& location, QString* error)
{
    QString device, blob;
    QByteArray keyFile;
    if (!parse(location, &device, &blob) || !readKeyFile(location, &keyFile, error)) {
        return false;
    }
    const auto key = keyFromKeyFile(keyFile, error);
    if (!key) {
        keyFile.fill('\0');
        return false;
    }
    auto raw = key->keys().first()->rawKey();
    const auto hex = QString::fromLatin1(raw.toHex().toUpper());
    raw.fill('\0');
    bool copied = false;
    if (m_recoveryCopyPrompt) {
        prompt([&] { copied = m_recoveryCopyPrompt(blob, keyFile, hex); });
    }
    keyFile.fill('\0');
    error->clear();
    return copied;
}

QSharedPointer<Database> DeviceStorage::openWithKeyFile(const QString& location, QString* error, bool* rejected)
{
    *rejected = false;
    QString device, blob;
    if (!parse(location, &device, &blob)) {
        *error = tr("Not a device location: %1").arg(location);
        return {};
    }
    // Read a key file, then open the vault with it (a fresh database each
    // time).  false: the key file could not be read.
    const auto tryKeyFile = [&](const QString& name, QByteArray* keyFile, QSharedPointer<Database>* opened) {
        if (!offGui([&] { return readKeyFileImpl(location, name, keyFile, error); })) {
            return false;
        }
        const auto key = keyFromKeyFile(*keyFile, error);
        if (!key) {
            return false;
        }
        auto db = QSharedPointer<Database>::create();
        QString openError;
        if (db->open(location, key, &openError)) {
            *opened = db;
        } else {
            *error = openError;
        }
        return true;
    };

    QByteArray keyFile;
    QSharedPointer<Database> db;
    if (!tryKeyFile(keyFileName(blob), &keyFile, &db)) {
        return {};
    }
    keyFile.fill('\0');
    if (db) {
        // A pending key file left by an interrupted change that the vault
        // does not use (the vault was not written with it, or the key file
        // already replaced): it goes.
        offGui([&] {
            QString ignored;
            if (!m_afterWrite.contains(location)) {
                removeBlob(device, pendingKeyFileName(blob), &ignored);
            }
            return true;
        });
        return db;
    }

    // A change of key file interrupted once the vault was written with the
    // new one: the pending key file opens it (yb spec 0056 S6), and then
    // replaces the old one.
    const bool pending = offGui([&] {
        BlobInfo info;
        Status status;
        QString ignored;
        return find(device, pendingKeyFileName(blob), &info, &status, &ignored);
    });
    if (pending) {
        QString pendingError;
        std::swap(*error, pendingError);
        if (!tryKeyFile(pendingKeyFileName(blob), &keyFile, &db)) {
            return {};
        }
        if (db) {
            m_afterWrite.insert(location, {keyFile});
            offGui([&] {
                afterVaultWrite(location);
                return true;
            });
            keyFile.fill('\0');
            return db;
        }
        keyFile.fill('\0');
    }

    // Switched back to a master password, interrupted before the key file
    // was deleted: the master password opens it.
    *rejected = true;
    *error =
        tr("The key file kept on the security key does not open %1: unlock it with its master password.").arg(blob);
    return {};
}

bool DeviceStorage::protectWithKeyFile(const QSharedPointer<Database>& db, const QString& location, QString* error)
{
    QString device, blob;
    if (!parse(location, &device, &blob)) {
        *error = tr("Not a device location: %1").arg(location);
        return false;
    }
    QByteArray keyFile;
    const auto key = makeKeyFile(blob, &keyFile, error);
    const bool stored = key && storeKeyFile(location, keyFile, error);
    keyFile.fill('\0');
    if (!stored) {
        return false;
    }
    db->setKey(key);
    return true;
}

QSharedPointer<CompositeKey> DeviceStorage::makeKeyFile(const QString& vault, QByteArray* keyFile, QString* error)
{
    // KeePassXC's own key file (`.keyx`, KeePass key file format 2.0: 32
    // random bytes and their hash), as FileKey::create writes it, in memory.
    keyFile->clear();
    {
        QBuffer buffer(keyFile);
        buffer.open(QIODevice::WriteOnly);
        FileKey::createXMLv2(&buffer);
    }
    auto key = keyFromKeyFile(*keyFile, error);
    if (!key) {
        keyFile->fill('\0');
        return {};
    }
    auto raw = key->keys().first()->rawKey();
    const auto hex = QString::fromLatin1(raw.toHex().toUpper());
    raw.fill('\0');

    // The recovery copy, before anything is written (yb spec 0056 S3).
    bool copied = false;
    if (m_recoveryCopyPrompt) {
        prompt([&] { copied = m_recoveryCopyPrompt(vault, *keyFile, hex); });
    }
    if (!copied) {
        keyFile->fill('\0');
        *error = tr("Nothing was written: without a recovery copy of the key file, losing or resetting the security "
                    "key loses the vault.");
        return {};
    }
    return key;
}

bool DeviceStorage::storeKeyFile(const QString& location, const QByteArray& keyFile, QString* error)
{
    QString device, blob;
    if (!parse(location, &device, &blob)) {
        *error = tr("Not a device location: %1").arg(location);
        return false;
    }
    // The key file first, so that the vault never exists on the device
    // without its key.  One already there is replaced only once the vault
    // is written with the new one (yb spec 0056 S6).
    const bool replacing = hasKeyFile(location);
    const auto name = replacing ? pendingKeyFileName(blob) : keyFileName(blob);
    const bool stored = offGui([&] {
        return storeBlob(device,
                         name,
                         keyFile,
                         true,
                         tr("Saving the key file of %1 to the security key…").arg(blob),
                         touchPrompt(device, tr("save the key file of %1").arg(blob)),
                         error);
    });
    if (!stored) {
        return false;
    }
    if (replacing) {
        m_afterWrite.insert(location, {keyFile});
    } else {
        m_afterWrite.remove(location);
    }
    return true;
}

void DeviceStorage::switchToMasterPassword(const QSharedPointer<Database>& db,
                                           const QString& location,
                                           const QSharedPointer<const CompositeKey>& key)
{
    db->setKey(key);
    // Deleted once the vault is written with the master password (yb spec
    // 0056 S6).
    m_afterWrite.insert(location, {});
}

bool DeviceStorage::removeVault(const QString& location, QString* error)
{
    QString device, blob;
    if (!parse(location, &device, &blob)) {
        *error = tr("Not a device location: %1").arg(location);
        return false;
    }
    return offGui([&] {
        // The vault first: it never exists without its key file (yb spec
        // 0056 S6).
        if (!removeBlob(device, blob, error) || !removeBlob(device, keyFileName(blob), error)
            || !removeBlob(device, pendingKeyFileName(blob), error)) {
            return false;
        }
        m_cache.remove(location);
        m_afterWrite.remove(location);
        return true;
    });
}

void DeviceStorage::forgetManagementKey(const QString& device)
{
    offGui([&] {
        m_backend->forgetManagementKey(device);
        qCInfo(lcYubiKey).noquote() << QString("management key of %1 forgotten").arg(deviceName(device));
        // offGui returns the operation's result.
        return true;
    });
}

void DeviceStorage::setQuitting(bool quitting)
{
    qCInfo(lcYubiKey) << (quitting ? "quitting: no more reads" : "not quitting after all");
    m_quitting = quitting;
    if (quitting) {
        // It may wait for another program, or for a touch nobody gives.
        cancelOperation();
    }
}

void DeviceStorage::cancelOperation()
{
    m_backend->cancel();
}

void DeviceStorage::notify(const QString& message)
{
    if (m_notice) {
        onGuiThread([&] { m_notice(message); });
    }
}

bool DeviceStorage::busy() const
{
    return m_running > 0;
}

qint64 DeviceStorage::msSinceLastOperation() const
{
    const qint64 end = m_lastOperationEnd;
    return end == 0 ? std::numeric_limits<qint64>::max() : QDateTime::currentMSecsSinceEpoch() - end;
}

void DeviceStorage::setPin(const QString& device, const QString& pin)
{
    forgetPin(device);
    m_pins.insert(device, pin.toUtf8());
}

void DeviceStorage::forgetPin(const QString& device)
{
    auto it = m_pins.find(device);
    if (it != m_pins.end()) {
        it->fill('\0');
        m_pins.erase(it);
    }
}

void DeviceStorage::setBackend(std::unique_ptr<Backend> backend)
{
    m_backend = backend ? std::move(backend) : defaultBackend();
    m_backend->touchNotice = [this](bool select) {
        qCInfo(lcYubiKey) << (select ? "waiting for a touch, to select the security key" : "waiting for a touch");
        if (m_op) {
            m_op->touchStarted(select);
        }
        if (m_touchNotice) {
            m_touchNotice();
        }
    };
    m_backend->touchedNotice = [this] {
        qCInfo(lcYubiKey) << "touch over";
        if (m_op) {
            m_op->touchEnded();
        }
    };
}

void DeviceStorage::setPinPrompt(PinPrompt prompt)
{
    m_pinPrompt = std::move(prompt);
}

void DeviceStorage::setUnverifiedReadPrompt(UnverifiedReadPrompt prompt)
{
    m_unverifiedReadPrompt = std::move(prompt);
}

void DeviceStorage::setRecoveryCopyPrompt(RecoveryCopyPrompt prompt)
{
    m_recoveryCopyPrompt = std::move(prompt);
}

void DeviceStorage::setNotice(Notice notice)
{
    m_notice = std::move(notice);
}

void DeviceStorage::setTouchNotice(TouchNotice notice)
{
    m_touchNotice = std::move(notice);
}

void DeviceStorage::setProgress(Progress progress)
{
    m_progress = std::move(progress);
}

void DeviceStorage::clearCache()
{
    m_cache.clear();
    m_toldUnencrypted.clear();
    m_toldObsoletePassword.clear();
    m_afterWrite.clear();
}
