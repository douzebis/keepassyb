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

#ifndef KEEPASSXC_FAKEDEVICEBACKEND_H
#define KEEPASSXC_FAKEDEVICEBACKEND_H

// In-memory security keys behind DeviceStorage, for the tests of vaults on
// a security key (TestDeviceStorage, TestDeviceAutoSave).

#include <QCoreApplication>
#include <QSet>
#include <QTest>
#include <QThread>

#include "core/Database.h"
#include "core/DeviceStorage.h"
#include "core/Metadata.h"
#include "crypto/kdf/Kdf.h"
#include "format/KeePass2.h"
#include "keys/PasswordKey.h"

namespace fakedevice
{
    inline const QString Pin = QStringLiteral("654321");
    /// The security key most tests use: a YubiKey (yb spec 0056 S1).
    inline const QString DeviceId = QStringLiteral("yubikey/12345678");
    inline const QString Location = QStringLiteral("yb:yubikey/12345678/Passwords.kdbx");

    /// An in-memory security key: blobs by name, each with a generation that
    /// changes with every store, and whether yb encrypted it.
    struct FakeDevice
    {
        DeviceStorage::Family family = DeviceStorage::Family::YubiKey;
        QString serial = QStringLiteral("12345678");
        QString label;
        QHash<QString, QByteArray> blobs;
        QHash<QString, quint64> generations;
        QSet<QString> encrypted;
        /// A legacy store, which KeePassYB refuses.
        bool legacy = false;
        /// A locked device: every operation with the PIN fails so.
        DeviceStorage::Status locked = DeviceStorage::Ok;
        quint64 nextGeneration = 1;
        int fetches = 0;
        int unverifiedFetches = 0;
        int stores = 0;
        /// Stores asked for, whether they succeed or not.
        int storeAttempts = 0;
        /// FIDO2 assertions, one touch each.
        int assertions = 0;
        /// The store's management key, kept by the session once an assertion
        /// unwrapped it (yb spec 0056 S5): an unencrypted blob is then
        /// written, and a blob removed, without an assertion.
        bool cachedKey = false;
        int forgets = 0;
        /// Blobs read with the PIN, in order.
        QStringList fetched;
        /// Writes done, in order: "store <name>" or "remove <name>".
        QStringList writes;
        /// Writes (stores and removals) asked for; the one numbered
        /// `failAtWrite` (from 1) fails, the device removed, writing nothing.
        int writeAttempts = 0;
        int failAtWrite = 0;
        int lists = 0;
        /// Whole reads of the card: refreshes (and a session's first use).
        int refreshes = 0;
        /// The snapshot (yb spec 0049): the card as last read, or as the
        /// session's own writes left it; empty until the first use.
        bool hasSnapshot = false;
        QHash<QString, QByteArray> snapBlobs;
        QHash<QString, quint64> snapGenerations;
        QSet<QString> snapEncrypted;
        /// Whether a backend call ran on the GUI (main) thread.
        bool calledOnMainThread = false;
        int pinTries = 3;
        /// Connected with others: the key is told from them by a touch first.
        bool selectionTouch = false;
        bool full = false;

        QString id() const
        {
            return DeviceStorage::Device{family, serial, label, {}, true}.id();
        }
    };

    /// The security key at DeviceId.
    inline FakeDevice* fake = nullptr;
    /// Every connected security key, by id (`<family>/<serial>`).
    inline QHash<QString, FakeDevice*> devices;

    /// One security key connected, at DeviceId, empty.
    inline void resetDevices()
    {
        qDeleteAll(devices);
        devices.clear();
        fake = new FakeDevice;
        devices.insert(fake->id(), fake);
    }

    /// Connect another security key.
    inline FakeDevice* addDevice(DeviceStorage::Family family, const QString& serial, const QString& label = {})
    {
        auto* device = new FakeDevice;
        device->family = family;
        device->serial = serial;
        device->label = label;
        devices.insert(device->id(), device);
        return device;
    }

    inline void deleteDevices()
    {
        qDeleteAll(devices);
        devices.clear();
        fake = nullptr;
    }

    /// Read the whole card into the snapshot.
    inline void takeSnapshot(FakeDevice* d)
    {
        ++d->refreshes;
        d->snapBlobs = d->blobs;
        d->snapGenerations = d->generations;
        d->snapEncrypted = d->encrypted;
        d->hasSnapshot = true;
    }

    inline void ensureSnapshot(FakeDevice* d)
    {
        if (!d->hasSnapshot) {
            takeSnapshot(d);
        }
    }

    /// The security key changed under KeePassYB (another program, or a test
    /// setting it up): its next question reads it again, as its next
    /// dialog would.
    inline void yubiKeyChanged()
    {
        fake->hasSnapshot = false;
    }

    /// A stand-in for libyubiblob, following its documented contract (yb
    /// specs 0039, 0028, 0044, 0049, 0056): devices by `<family>/<serial>`;
    /// a snapshot session, whose questions are answered from the store as
    /// last read, and whose writes read the card again (IF_UNCHANGED:
    /// Changed, writing nothing, if the blob changed since the snapshot);
    /// listing needs no PIN; a wrong PIN is WrongPin with the tries left; a
    /// missing blob is NotFound; a store without room is StoreFull and
    /// writes nothing; a FIDO2 assertion (a touch) is needed per read with the
    /// PIN and per encrypted write, and for other writes until the session
    /// caches the management key; PinRequired, before anything is sent, when
    /// one is needed without a PIN; reads without PIN refuse encrypted blobs;
    /// Canceled, writing nothing, once the operation is canceled.
    class FakeBackend : public DeviceStorage::Backend
    {
    public:
        DeviceStorage::Status listDevices(QList<DeviceStorage::Device>* list, QString*) override
        {
            list->clear();
            for (const auto* d : std::as_const(devices)) {
                list->append({d->family, d->serial, d->label, QStringLiteral("5.7.1"), true});
            }
            return DeviceStorage::Ok;
        }

        DeviceStorage::Status refresh(const QString& device, QString* error) override
        {
            FakeDevice* d = nullptr;
            if (auto status = find(device, &d, error); status != DeviceStorage::Ok) {
                return status;
            }
            noteThread(d);
            takeSnapshot(d);
            return DeviceStorage::Ok;
        }

        DeviceStorage::Status
        list(const QString& device, QList<DeviceStorage::BlobInfo>* blobs, QString* error) override
        {
            FakeDevice* d = nullptr;
            if (auto status = find(device, &d, error); status != DeviceStorage::Ok) {
                return status;
            }
            ++d->lists;
            noteThread(d);
            ensureSnapshot(d);
            blobs->clear();
            for (auto it = d->snapBlobs.constBegin(); it != d->snapBlobs.constEnd(); ++it) {
                blobs->append({it.key(),
                               static_cast<quint64>(it.value().size()),
                               0,
                               d->snapGenerations.value(it.key()),
                               d->snapEncrypted.contains(it.key())});
            }
            return DeviceStorage::Ok;
        }

        DeviceStorage::Status fetch(const QString& device,
                                    const QString& name,
                                    const QByteArray& pin,
                                    QByteArray* data,
                                    QString* error,
                                    int* pinTries) override
        {
            FakeDevice* d = nullptr;
            if (auto status = find(device, &d, error); status != DeviceStorage::Ok) {
                return status;
            }
            if (auto status = withPin(d, pin, true, error, pinTries); status != DeviceStorage::Ok) {
                return status;
            }
            ensureSnapshot(d);
            if (!d->snapBlobs.contains(name)) {
                *error = "no blob named " + name;
                return DeviceStorage::NotFound;
            }
            ++d->fetches;
            d->fetched << name;
            *data = d->snapBlobs.value(name);
            return DeviceStorage::Ok;
        }

        DeviceStorage::Status
        fetchUnencrypted(const QString& device, const QString& name, QByteArray* data, QString* error) override
        {
            FakeDevice* d = nullptr;
            if (auto status = find(device, &d, error); status != DeviceStorage::Ok) {
                return status;
            }
            ensureSnapshot(d);
            if (!d->snapBlobs.contains(name)) {
                *error = "no blob named " + name;
                return DeviceStorage::NotFound;
            }
            if (d->snapEncrypted.contains(name)) {
                *error = name + " is encrypted";
                return DeviceStorage::Encrypted;
            }
            ++d->unverifiedFetches;
            *data = d->snapBlobs.value(name);
            return DeviceStorage::Ok;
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
            FakeDevice* d = nullptr;
            if (auto status = find(device, &d, error); status != DeviceStorage::Ok) {
                return status;
            }
            // An encrypted blob gets a fresh salt: always an assertion (yb
            // spec 0056 S5).
            const auto status = withPin(d, pin, encrypt || !d->cachedKey, error, pinTries);
            if (status != DeviceStorage::PinRequired) {
                ++d->storeAttempts;
            }
            if (status != DeviceStorage::Ok) {
                return status;
            }
            if (interrupted(d, error)) {
                return DeviceStorage::CardRemoved;
            }
            ensureSnapshot(d);
            // The card read under the lock; the snapshot follows it.
            const bool changed = d->blobs.contains(name) != d->snapBlobs.contains(name)
                                 || d->generations.value(name) != d->snapGenerations.value(name);
            d->snapBlobs = d->blobs;
            d->snapGenerations = d->generations;
            d->snapEncrypted = d->encrypted;
            if (ifUnchanged && changed) {
                *error = name + " changed since the snapshot";
                return DeviceStorage::Changed;
            }
            if (d->full) {
                *error = "not enough free objects";
                return DeviceStorage::StoreFull;
            }
            ++d->stores;
            d->writes << "store " + name;
            d->blobs.insert(name, data);
            d->generations.insert(name, d->nextGeneration++);
            if (encrypt) {
                d->encrypted.insert(name);
            } else {
                d->encrypted.remove(name);
            }
            d->snapBlobs = d->blobs;
            d->snapGenerations = d->generations;
            d->snapEncrypted = d->encrypted;
            return DeviceStorage::Ok;
        }

        DeviceStorage::Status remove(const QString& device,
                                     const QString& name,
                                     const QByteArray& pin,
                                     QString* error,
                                     int* pinTries) override
        {
            FakeDevice* d = nullptr;
            if (auto status = find(device, &d, error); status != DeviceStorage::Ok) {
                return status;
            }
            if (auto status = withPin(d, pin, !d->cachedKey, error, pinTries); status != DeviceStorage::Ok) {
                return status;
            }
            if (interrupted(d, error)) {
                return DeviceStorage::CardRemoved;
            }
            if (!d->blobs.contains(name)) {
                *error = "no blob named " + name;
                return DeviceStorage::NotFound;
            }
            d->writes << "remove " + name;
            d->blobs.remove(name);
            d->encrypted.remove(name);
            d->snapBlobs = d->blobs;
            d->snapGenerations = d->generations;
            d->snapEncrypted = d->encrypted;
            return DeviceStorage::Ok;
        }

        void forgetManagementKey(const QString& device) override
        {
            if (auto* d = devices.value(device)) {
                ++d->forgets;
                d->cachedKey = false;
            }
        }

        void newOperation() override
        {
            m_canceled = false;
        }

        void cancel() override
        {
            m_canceled = true;
        }

    private:
        static DeviceStorage::Status find(const QString& device, FakeDevice** d, QString* error)
        {
            *d = devices.value(device);
            if (!*d) {
                *error = "no security key " + device;
                return DeviceStorage::NoDevice;
            }
            return (*d)->legacy ? DeviceStorage::LegacyStore : DeviceStorage::Ok;
        }

        static void noteThread(FakeDevice* d)
        {
            if (QThread::currentThread() == QCoreApplication::instance()->thread()) {
                d->calledOnMainThread = true;
            }
        }

        static bool interrupted(FakeDevice* d, QString* error)
        {
            if (++d->writeAttempts == d->failAtWrite) {
                *error = "the security key was removed";
                return true;
            }
            return false;
        }

        /// `assertion`: the call needs a FIDO2 assertion (the PIN and a touch),
        /// which unwraps the management key, kept by the session.
        DeviceStorage::Status
        withPin(FakeDevice* d, const QByteArray& pin, bool assertion, QString* error, int* pinTries)
        {
            if (assertion && pin.isEmpty()) {
                *error = "the PIN is needed";
                return DeviceStorage::PinRequired;
            }
            if (m_canceled) {
                *error = "canceled";
                return DeviceStorage::Canceled;
            }
            if (d->locked != DeviceStorage::Ok) {
                *error = "locked";
                return d->locked;
            }
            if (!assertion) {
                return DeviceStorage::Ok;
            }
            if (d->selectionTouch && !touch(true)) {
                *error = "canceled";
                return DeviceStorage::Canceled;
            }
            if (pin != Pin.toUtf8()) {
                *pinTries = --d->pinTries;
                *error = "wrong PIN";
                return DeviceStorage::WrongPin;
            }
            d->pinTries = 3;
            if (!touch(false)) {
                *error = "canceled";
                return DeviceStorage::Canceled;
            }
            ++d->assertions;
            d->cachedKey = true;
            return DeviceStorage::Ok;
        }

        /// A touch, given at once, unless the operation is canceled meanwhile.
        bool touch(bool select)
        {
            if (touchNotice) {
                touchNotice(select);
            }
            if (touchedNotice) {
                touchedNotice();
            }
            return !m_canceled;
        }

        std::atomic<bool> m_canceled{false};
    };

    inline QSharedPointer<CompositeKey> key()
    {
        auto k = QSharedPointer<CompositeKey>::create();
        k->addKey(QSharedPointer<PasswordKey>::create("master"));
        return k;
    }

    /// A new database, as KDBX 4 (Argon2, made fast for tests), the format
    /// of real vaults, with the master password "master".
    inline QSharedPointer<Database> newDatabase(const QString& name)
    {
        auto db = QSharedPointer<Database>::create();
        auto kdf = KeePass2::uuidToKdf(KeePass2::KDF_ARGON2D);
        kdf->setRounds(1);
        kdf->processParameters({{KeePass2::KDFPARAM_ARGON2_MEMORY, 1024}, {KeePass2::KDFPARAM_ARGON2_PARALLELISM, 1}});
        db->changeKdf(kdf);
        db->setKey(key());
        db->metadata()->setName(name);
        return db;
    }

    /// A new database saved to the fake security key.
    inline void saveNewDatabase(const QString& name, const QString& location = Location)
    {
        QString error;
        QVERIFY2(newDatabase(name)->saveAs(location, Database::Atomic, {}, &error), qPrintable(error));
    }
} // namespace fakedevice

#endif // KEEPASSXC_FAKEDEVICEBACKEND_H
