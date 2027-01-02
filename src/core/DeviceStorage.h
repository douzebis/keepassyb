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

#ifndef KEEPASSXC_DEVICESTORAGE_H
#define KEEPASSXC_DEVICESTORAGE_H

#include <QByteArray>
#include <QElapsedTimer>
#include <QHash>
#include <QList>
#include <QLoggingCategory>
#include <QRecursiveMutex>
#include <QSet>
#include <QSharedPointer>
#include <QString>
#include <QStringList>

#include <atomic>
#include <functional>
#include <memory>

class CompositeKey;
class Database;

/**
 * Databases stored on a device instead of a file.
 *
 * A device database is named by a location, `yb:<family>/<serial>/<vault>.kdbx`
 * (yb spec 0056 S1), e.g. `yb:yubikey/32283437/Passwords.kdbx` or
 * `yb:etoken/433RFL61/Passwords.kdbx`, used wherever KeePassXC uses a file
 * path as an identity.  `<family>/<serial>` names the security key (a
 * YubiKey or a Thales eToken Fusion) unambiguously; it is what DeviceStorage
 * calls a device, and what libyubiblob's `yubiblob_session_open` takes.  The
 * old `yubikey:` form is refused with a message (isOldLocation).  A vault's
 * bytes go between the device and memory: no copy on disk.  The security
 * key is reached through libyubiblob (https://github.com/douzebis/yb),
 * which keeps the vault in the device's PIV application and replaces it
 * safely (an interrupted write keeps the previous vault).  yb's store is
 * protected by FIDO2: the FIDO2 PIN and a touch.  The legacy stores of older
 * versions of yb, protected by the PIV PIN, are refused with a message that
 * says how to get the vaults out (yb spec 0066).
 *
 * Vaults are stored unencrypted by yb: a vault is already encrypted by its
 * KeePass key (yb spec 0046).  Its KeePass key is either a master password,
 * or a key file kept on the security key next to it, `<vault>.keyx`, stored encrypted (yb spec 0056 S3): reading it
 * takes the FIDO2 PIN and one touch, which also unwraps the store's management key, kept by libyubiblob's session until
 * the vault is locked (forgetManagementKey), so that saves take no touch (yb spec 0056 S5).
 *
 * The device is read once per action that needs it fresh (yb spec 0050):
 * libyubiblob's session per device answers the questions (the listing, reads
 * without the PIN) from its copy of the store, until `refresh`, which
 * the "Open from a security key" and unlock dialogs call when they open.  A
 * write reads the store again anyway (under the card lock, yb spec 0048),
 * and a vault's save fails with `Changed`, writing nothing, if the vault
 * changed on the device since (yb spec 0049).  Bytes read with the PIN are
 * kept, and reused while the device's listing shows the same vault.
 */
/// KeePassYB's security key log (yb spec 0047 S1), off by default:
/// QT_LOGGING_RULES="keepassyb.yubikey=true" (info level, as KeePassXC
/// builds without debug output).  Never logs a PIN, a
/// password, a key or content.
Q_DECLARE_LOGGING_CATEGORY(lcYubiKey)

class DeviceStorage
{
public:
    /// Outcomes, as libyubiblob's status codes (yb spec 0039).
    enum Status : int
    {
        Ok = 0,
        NotFound = 1,
        StoreFull = 2,
        CardFull = 3,
        WrongPin = 4,
        PinBlocked = 5,
        NoDevice = 6,
        SeveralDevices = 7,
        NoStore = 8,
        CardRemoved = 9,
        Corrupted = 10,
        DefaultCredentials = 11,
        InvalidArgument = 12,
        Internal = 13,
        /// A seal or the management key does not verify; nothing was returned or written.
        Tampered = 14,
        NoTouch = 15,
        /// 3 FIDO2 PIN attempts or fewer left: not tried.
        FewPinAttempts = 16,
        /// 3 wrong FIDO2 PINs in a row: unplug and replug the security key.
        Replug = 17,
        /// The store's FIDO2 credential is gone (FIDO2 reset).
        NoCredential = 18,
        NoFido2Access = 19,
        /// A read without PIN of an encrypted blob (yb spec 0044).
        Encrypted = 20,
        /// A write with `ifUnchanged`: the blob changed on the device since
        /// the snapshot; nothing was written (yb spec 0049).
        Changed = 21,
        /// This machine lacks what yb needs (the PC/SC service, libfido2).
        Unavailable = 22,
        /// The PIN is needed and none was given; nothing was sent.
        PinRequired = 23,
        /// Canceled (cancelOperation, or the PIN prompt); nothing was
        /// written.
        Canceled = 24,
        /// yb does not support this store on this platform.
        Unsupported = 25,
        /// Another program uses the security key; nothing was written.
        Busy = 26,
        /// KeePassXC built without libyubiblob.
        NotAvailable = -1,
        /// A legacy store: refused, nothing read.
        LegacyStore = -2,
    };

    /// The kind of security key (libyubiblob's `Device.family`).
    enum class Family
    {
        YubiKey,
        ETokenFusion,
    };

    /// A connected security key, as libyubiblob lists it (yb spec 0056 S2).
    struct Device
    {
        Family family = Family::YubiKey;
        /// The serial as yb shows it: a YubiKey's number, an eToken's
        /// printed serial.
        QString serial;
        /// The device's label (an eToken's product name), or empty.
        QString label;
        QString firmware;
        /// Set up for yb (`yb format`).
        bool hasStore = false;

        /// `<family>/<serial>`: the device part of a location.
        QString id() const;
        /// "YubiKey 32283437", "eToken Fusion 433RFL61".
        QString name() const;
        /// The name, and the label when there is one: for pickers.
        QString title() const;
    };

    /// A blob on the device, as listed without the PIN.
    struct BlobInfo
    {
        QString name;
        quint64 size = 0;
        qint64 mtime = 0;
        /// Changes with every write of the blob.
        quint64 generation = 0;
        bool encrypted = false;
    };

    /// The device side: libyubiblob, or a stand-in in tests.  `device` is a
    /// device's id, `<family>/<serial>` (Device::id).  On failure, `error`
    /// says why (for people) and `pinTries`, after a wrong PIN, the tries
    /// left.  A device with a legacy store fails every call but `listDevices`
    /// with `LegacyStore`.  An empty `pin` is no PIN: a call that needs one
    /// fails with `PinRequired`, before anything is sent to the device.
    ///
    /// A snapshot per device (yb spec 0049): `list` and `fetchUnencrypted`
    /// answer from the store as last read; `refresh`
    /// reads it again; `store` and `remove` read it under the card lock,
    /// and leave the snapshot up to date.  The session keeps the store's
    /// management key once a FIDO2 assertion unwrapped it (yb spec 0056
    /// S5), until `forgetManagementKey`.
    class Backend
    {
    public:
        virtual ~Backend() = default;
        /// The security keys connected, set up for yb or not.  No PIN.
        virtual Status listDevices(QList<Device>* devices, QString* error) = 0;
        virtual Status refresh(const QString& device, QString* error) = 0;
        virtual Status list(const QString& device, QList<BlobInfo>* blobs, QString* error) = 0;
        virtual Status fetch(const QString& device,
                             const QString& name,
                             const QByteArray& pin,
                             QByteArray* data,
                             QString* error,
                             int* pinTries) = 0;
        /// An unencrypted blob without any PIN or touch: its checksum only
        /// is checked.
        virtual Status
        fetchUnencrypted(const QString& device, const QString& name, QByteArray* data, QString* error) = 0;
        /// `ifUnchanged`: fail with `Changed`, writing nothing, if the blob
        /// changed on the device since the snapshot.
        virtual Status store(const QString& device,
                             const QString& name,
                             const QByteArray& data,
                             bool encrypt,
                             bool ifUnchanged,
                             const QByteArray& pin,
                             QString* error,
                             int* pinTries) = 0;
        virtual Status
        remove(const QString& device, const QString& name, const QByteArray& pin, QString* error, int* pinTries) = 0;
        /// Drop the session's cached management key (yb spec 0056 S5).
        virtual void forgetManagementKey(const QString& device) = 0;

        /// An operation starts: its calls can be canceled together.
        virtual void newOperation() = 0;
        /// End the operation's running call, and its next ones, with
        /// `Canceled`: before they reach the device, or at a touch.  A call
        /// past its touch completes.  From any thread.
        virtual void cancel() = 0;

        /// Called (on the calling thread) when the device waits for a touch.
        /// `select`: the touch only tells this security key from the others
        /// connected; another one follows.
        std::function<void(bool select)> touchNotice;
        /// Called when it no longer waits: touched, refused or timed out.
        std::function<void()> touchedNotice;
    };

    /// Asks the user for the FIDO2 PIN of the security key named `device`
    /// (its Device::name, e.g. "YubiKey 32283437").  A null string cancels.
    using PinPrompt = std::function<QString(const QString& device)>;
    /// Asks whether to read the vault `blob` of a locked security key
    /// (`reason`) without the device's own check, its checksum only (yb spec
    /// 0044).  `kdbx3`: the vault is KDBX 3.1, whose own integrity check is
    /// weaker than KDBX 4's.  true: read it.
    using UnverifiedReadPrompt = std::function<bool(const QString& blob, const QString& reason, bool kdbx3)>;
    /// The recovery copy of a new key file (yb spec 0056 S3 step 2), before
    /// anything is written: `keyFile` is the `.keyx` file's content, `hex`
    /// the key as 64 hexadecimal digits.  true: a copy was saved (or written
    /// down), or the user confirmed that the vault is lost without the
    /// security key; false: nothing is written.
    using RecoveryCopyPrompt = std::function<bool(const QString& vault, const QByteArray& keyFile, const QString& hex)>;
    /// Something to tell the user, e.g. a vault now stored unencrypted.
    using Notice = std::function<void(const QString& message)>;
    /// The device waits for a touch.
    using TouchNotice = std::function<void()>;
    /// A slow device operation, for a progress dialog (yb spec 0047 S4):
    /// what it does ("Saving … to the security key…", then "Touch your
    /// YubiKey…"), or an empty text when it ends.  Called on the
    /// operation's thread.
    /// `now`: show it at once (the device waits for a touch), rather than
    /// after a short delay.
    using Progress = std::function<void(const QString& text, bool now)>;

    static DeviceStorage* instance();

    static bool isDeviceLocation(const QString& location);
    /// An old `yubikey:` location (before yb spec 0056): refused, with
    /// oldLocationMessage.
    static bool isOldLocation(const QString& location);
    static QString oldLocationMessage();
    static QString location(const QString& device, const QString& blob);
    /// Splits a location into the device (`<family>/<serial>`) and the blob
    /// name.
    static bool parse(const QString& location, QString* device, QString* blob);
    /// The device's name from its id: "YubiKey 32283437", "eToken Fusion
    /// 433RFL61"; the id itself if it names no known family.
    static QString deviceName(const QString& device);
    /// A vault, for people: "Passwords.kdbx on eToken Fusion 433RFL61" (a
    /// tab's tooltip, the unlock dialog).
    static QString describeLocation(const QString& location);
    /// The vault name for a name the user typed: trimmed, with `.kdbx`
    /// appended if missing; empty if it cannot name a blob (empty, a `/`
    /// or a null character, more than 255 bytes in UTF-8).
    static QString vaultName(const QString& input);
    /// The blob holding the key file of the vault `blob` (`<vault>.keyx`).
    static QString keyFileName(const QString& blob);

    /// The security keys connected and set up for yb; no PIN needed.
    QList<Device> listDevices(QString* error = nullptr);

    /// The vault's bytes: from the cache if the device still holds them,
    /// otherwise fetched (with the PIN).  With `mayAskPin` false (KeePassXC
    /// reading only the public headers, e.g. restoring tabs at start-up),
    /// nothing is fetched unless the PIN is already known.
    bool read(const QString& location, QByteArray* data, QString* error, bool mayAskPin = true);
    /// Store `data` on the device (with the PIN); updates the cache.  With
    /// `ifUnchanged`, a vault changed on the device since it was read fails
    /// with `Changed` in `status`, writing nothing (yb spec 0050 S3).
    bool write(const QString& location,
               const QByteArray& data,
               QString* error,
               Status* status = nullptr,
               bool ifUnchanged = false);
    /// Read the device's store again (yb spec 0050 S1): when a dialog opens
    /// that should show it as it is now.
    bool refresh(const QString& device, QString* error = nullptr);

    /// The vaults (`*.kdbx` blobs) on a device; no PIN needed.  On failure,
    /// `error` is set, and `status` says why.  Key files are not listed.
    QStringList listVaults(const QString& device, QString* error, Status* status = nullptr);

    /// What the unlock dialog needs about a vault, from the snapshot (yb
    /// spec 0047 S2).
    struct VaultStatus
    {
        /// Unlocked by the security key: `<vault>.keyx` is stored next to it
        /// (yb spec 0056 S4).
        bool keyFile = false;
        /// A `<vault>.passwd` of an earlier KeePassYB is there, not told
        /// yet: KeePassYB says once that it is no longer used (yb spec 0056
        /// S6).
        bool obsoletePassword = false;
    };
    VaultStatus vaultStatus(const QString& location);
    /// Whether `<vault>.keyx` is stored next to the vault.
    bool hasKeyFile(const QString& location);
    /// The connected security keys whose store can be read, and so can keep a
    /// vault and its key file (offered by the new-database wizard, yb spec
    /// 0056 S3): not those with a legacy store.
    QList<Device> keyFileDevices();
    /// Delete the `<vault>.passwd` of an earlier KeePassYB (with the PIN).
    bool removeObsoletePassword(const QString& location, QString* error);

    /// Open the vault with the key file kept on its security key (yb spec
    /// 0056 S4): one FIDO2 assertion reads `<vault>.keyx` (and unwraps the
    /// management key, kept for the session), then the vault, unencrypted,
    /// opens with it.  After an interrupted change of key file, the pending
    /// new one is tried too.  `rejected`: the key file was read but does not
    /// open the vault (switched back to a master password, interrupted):
    /// unlock it with its master password.
    /// Returns the database, opened; null on failure.
    QSharedPointer<Database> openWithKeyFile(const QString& location, QString* error, bool* rejected);
    /// The key file kept for the vault (FIDO2 PIN and a touch).
    bool readKeyFile(const QString& location, QByteArray* keyFile, QString* error);
    /// Save a recovery copy of the vault's key file again, at any time (yb
    /// spec 0056 S6): reads it (FIDO2 PIN and a touch), then the recovery
    /// copy prompt.  false: not read, or no copy made (`error` empty).
    bool saveRecoveryCopy(const QString& location, QString* error);
    /// Make the vault unlocked by the security key (yb spec 0056 S3, S6):
    /// generate a key file (KeePassXC's `.keyx`, format 2.0), ask for its
    /// recovery copy, store it, encrypted, as `<vault>.keyx` (or, if one is
    /// there already, as a pending new key file, which replaces it only
    /// after the vault is written with it), and make it `db`'s only key.
    /// The caller then saves `db` to `location`.  Nothing is written if the
    /// recovery copy was neither saved nor declined explicitly.
    bool protectWithKeyFile(const QSharedPointer<Database>& db, const QString& location, QString* error);
    /// Generate a key file for the vault `vault` (KeePassXC's `.keyx`,
    /// format 2.0) and ask for its recovery copy: the first half of
    /// protectWithKeyFile, for the new-database wizard (yb spec 0056 S3).
    /// Returns the key it gives (null when the recovery copy was neither
    /// saved nor declined explicitly), and its bytes in `keyFile`.
    QSharedPointer<CompositeKey> makeKeyFile(const QString& vault, QByteArray* keyFile, QString* error);
    /// Store `keyFile`, encrypted, as the key file of the vault at
    /// `location`, before the vault (the second half of
    /// protectWithKeyFile).
    bool storeKeyFile(const QString& location, const QByteArray& keyFile, QString* error);
    /// Make the vault unlocked by `key` (a master password) instead (yb spec
    /// 0056 S6): `db` takes the key; once it is saved to `location` with it,
    /// `<vault>.keyx` is deleted.
    void switchToMasterPassword(const QSharedPointer<Database>& db,
                                const QString& location,
                                const QSharedPointer<const CompositeKey>& key);
    /// Delete the vault and its key file from the device (with the PIN):
    /// the vault first, so that it never exists without its key file.
    bool removeVault(const QString& location, QString* error);
    /// Drop the management key the device's session keeps (yb spec 0056
    /// S5): the vault is locked or closed.  The next write needs a touch.
    void forgetManagementKey(const QString& device);

    /// Tell the user something (the notice set with setNotice).
    void notify(const QString& message);
    /// Whether a device operation is running, and the milliseconds since
    /// the last one ended (yb spec 0051 S1: no save starts during one, nor
    /// right after).
    bool busy() const;
    /// Cancel the device operation that runs, if any (the progress dialog's
    /// Cancel): it ends with `Canceled`, unless it is past its touch.
    void cancelOperation();
    qint64 msSinceLastOperation() const;

    void setPin(const QString& device, const QString& pin);
    /// Forget the PIN of a device, overwriting it in memory.
    void forgetPin(const QString& device);

    /// Replace the device side (tests); nullptr restores libyubiblob.
    void setBackend(std::unique_ptr<Backend> backend);
    void setPinPrompt(PinPrompt prompt);
    void setUnverifiedReadPrompt(UnverifiedReadPrompt prompt);
    void setRecoveryCopyPrompt(RecoveryCopyPrompt prompt);
    void setNotice(Notice notice);
    void setTouchNotice(TouchNotice notice);
    void setProgress(Progress progress);
    /// KeePassYB is quitting: reads and status questions no longer reach
    /// the device (writes still do, for a save asked at exit).  The operation
    /// that runs is canceled.
    void setQuitting(bool quitting);
    /// Drop cached bytes, and what was told (tests).
    void clearCache();

private:
    DeviceStorage();

    struct CacheEntry
    {
        QByteArray data;
        /// The vault's generation and size: detects a change on the
        /// device without the PIN.
        QByteArray fingerprint;
    };

    /// What to do once the vault is written with its new key (yb spec 0056
    /// S6): store the new key file as `<vault>.keyx` (and delete the pending
    /// one), or delete `<vault>.keyx`.
    struct AfterWrite
    {
        /// Empty: delete the key file.
        QByteArray keyFile;
    };

    bool pinFor(const QString& device, QByteArray* pin, QString* error);
    /// Run `call(pin, &detail, &tries)`, a call of the device side, with the
    /// PIN if it is known, and ask for it only if the call needs it.  On
    /// failure, `error` says why, and a PIN that failed is forgotten.
    template <typename F> Status withPin(const QString& device, const QString& blob, F call, QString* error);
    bool listing(const QString& device, QList<BlobInfo>* blobs, Status* status, QString* error);
    bool refreshImpl(const QString& device, QString* error);
    /// Run `f` off the GUI thread (the GUI keeps processing events), one
    /// operation at a time (yb spec 0047 S2).
    template <typename F> auto offGui(F f) -> decltype(f());

    bool readImpl(const QString& location, QByteArray* data, QString* error, bool mayAskPin);
    bool writeImpl(const QString& location, const QByteArray& data, QString* error, Status* status, bool ifUnchanged);
    QStringList listVaultsImpl(const QString& device, QString* error, Status* status);
    bool hasKeyFileImpl(const QString& location);
    bool readKeyFileImpl(const QString& location, const QString& name, QByteArray* keyFile, QString* error);
    bool storeBlob(const QString& device,
                   const QString& name,
                   const QByteArray& data,
                   bool encrypt,
                   const QString& shown,
                   const QString& touch,
                   QString* error);
    bool removeBlob(const QString& device, const QString& name, QString* error);
    /// The key file's change that waits for the vault's write, if any.
    void afterVaultWrite(const QString& location);
    bool find(const QString& device, const QString& blob, BlobInfo* info, Status* status, QString* error);
    Status fetch(const QString& device, const QString& blob, QByteArray* data, QString* error);
    bool
    readUnverified(const QString& device, const QString& blob, const QString& reason, QByteArray* data, QString* error);
    QString describe(Status status, const QString& detail, const QString& blob = {}, int pinTries = -1) const;
    /// Run `f` on the GUI thread (prompts), blocking the calling thread.
    void onGuiThread(const std::function<void()>& f) const;
    /// Run the prompt `f` on the GUI thread, the progress dialog hidden.
    void prompt(const std::function<void()>& f);

    friend class OpLog;
    /// The operation being timed, if any (operations do not overlap).
    class OpLog* m_op = nullptr;
    std::atomic<int> m_running{0};
    /// How many operations are nested (under m_mutex).
    int m_depth = 0;
    /// When the last operation ended (ms since the epoch).
    std::atomic<qint64> m_lastOperationEnd{0};

    std::unique_ptr<Backend> m_backend;
    PinPrompt m_pinPrompt;
    UnverifiedReadPrompt m_unverifiedReadPrompt;
    RecoveryCopyPrompt m_recoveryCopyPrompt;
    Notice m_notice;
    TouchNotice m_touchNotice;
    Progress m_progress;
    /// Locations already told they are now stored unencrypted.
    QSet<QString> m_toldUnencrypted;
    /// Locations already told their `<vault>.passwd` is no longer used.
    QSet<QString> m_toldObsoletePassword;
    /// Key file changes waiting for the vault's write, by location.
    QHash<QString, AfterWrite> m_afterWrite;

    bool m_quitting = false;
    /// One operation at a time; recursive, as operations call each other.
    QRecursiveMutex m_mutex;
    QHash<QString, QByteArray> m_pins;
    QHash<QString, CacheEntry> m_cache;
};

#endif // KEEPASSXC_DEVICESTORAGE_H
