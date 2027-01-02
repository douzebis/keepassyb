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

#include "TestDeviceStorage.h"

#include <QBuffer>
#include <QCoreApplication>
#include <QSet>
#include <QSignalSpy>
#include <QTest>
#include <QThread>

#include "core/CustomData.h"
#include "core/Database.h"
#include "core/DeviceStorage.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "crypto/Crypto.h"
#include "crypto/kdf/Kdf.h"
#include "format/KeePass2.h"
#include "keys/FileKey.h"
#include "keys/PasswordKey.h"

#include "mock/FakeDeviceBackend.h"

QTEST_GUILESS_MAIN(TestDeviceStorage)

using namespace fakedevice;

namespace
{
    /// A vault unlocked by the security key, made as KeePassYB makes it (yb
    /// spec 0056 S3): a recovery copy accepted,
    /// the key file written, then the vault.
    void createKeyFileVault(const QString& name)
    {
        DeviceStorage::instance()->setRecoveryCopyPrompt(
            [](const QString&, const QByteArray&, const QString&) { return true; });
        auto db = newDatabase(name);
        QString error;
        QVERIFY2(DeviceStorage::instance()->protectWithKeyFile(db, Location, &error), qPrintable(error));
        QVERIFY2(db->saveAs(Location, Database::Atomic, {}, &error), qPrintable(error));
    }

    /// KeePassYB started again: nothing cached, nothing known.
    void restart()
    {
        auto* storage = DeviceStorage::instance();
        storage->clearCache();
        storage->forgetPin(DeviceId);
        storage->forgetManagementKey(DeviceId);
        yubiKeyChanged();
    }

    /// The vault's name, opened as KeePassYB opens it after a restart: with
    /// the key file kept on the security key, or, if that one does not open
    /// it, with its master password; empty if neither does.
    QString openedName()
    {
        restart();
        auto* storage = DeviceStorage::instance();
        QString error;
        if (storage->hasKeyFile(Location)) {
            bool rejected = false;
            auto db = storage->openWithKeyFile(Location, &error, &rejected);
            if (db) {
                return db->metadata()->name();
            }
            if (!rejected) {
                return {};
            }
        }
        auto db = QSharedPointer<Database>::create();
        return db->open(Location, key(), &error) ? db->metadata()->name() : QString();
    }
} // namespace

void TestDeviceStorage::initTestCase()
{
    QVERIFY(Crypto::init());
}

void TestDeviceStorage::init()
{
    resetDevices();
    auto* storage = DeviceStorage::instance();
    storage->setBackend(std::make_unique<FakeBackend>());
    storage->setPinPrompt([](const QString&) { return Pin; });
    storage->setUnverifiedReadPrompt({});
    storage->setRecoveryCopyPrompt({});
    storage->setNotice({});
    storage->setTouchNotice({});
    storage->setProgress({});
    storage->clearCache();
    storage->setQuitting(false);
    storage->forgetPin(DeviceId);
}

void TestDeviceStorage::cleanupTestCase()
{
    DeviceStorage::instance()->setBackend(nullptr);
    DeviceStorage::instance()->setPinPrompt({});
    DeviceStorage::instance()->setUnverifiedReadPrompt({});
    DeviceStorage::instance()->setNotice({});
    DeviceStorage::instance()->setTouchNotice({});
    DeviceStorage::instance()->setRecoveryCopyPrompt({});
    deleteDevices();
}

void TestDeviceStorage::testLocations()
{
    // `yb:<family>/<serial>/<vault>.kdbx` (yb spec 0056 S1).
    QVERIFY(DeviceStorage::isDeviceLocation("yb:yubikey/12345678/Passwords.kdbx"));
    QVERIFY(!DeviceStorage::isDeviceLocation("/home/me/Passwords.kdbx"));
    QString device, blob;
    QVERIFY(DeviceStorage::parse("yb:yubikey/12345678/Passwords.kdbx", &device, &blob));
    QCOMPARE(device, QString("yubikey/12345678"));
    QCOMPARE(blob, QString("Passwords.kdbx"));
    QVERIFY(DeviceStorage::parse("yb:etoken/433RFL61/Work.kdbx", &device, &blob));
    QCOMPARE(device, QString("etoken/433RFL61"));
    QCOMPARE(blob, QString("Work.kdbx"));
    QCOMPARE(DeviceStorage::location(device, blob), QString("yb:etoken/433RFL61/Work.kdbx"));
    // A family, a serial and a vault, none empty, no other slash.
    QVERIFY(!DeviceStorage::parse("yb:yubikey/12345678/", &device, &blob));
    QVERIFY(!DeviceStorage::parse("yb:yubikey//Work.kdbx", &device, &blob));
    QVERIFY(!DeviceStorage::parse("yb:/Work.kdbx", &device, &blob));
    QVERIFY(!DeviceStorage::parse("yb:smartcard/1/Work.kdbx", &device, &blob));
    QVERIFY(!DeviceStorage::parse("yb:yubikey/1/a/Work.kdbx", &device, &blob));

    // The old `yubikey:` form is not a device location: refused, saying so.
    QVERIFY(!DeviceStorage::isDeviceLocation("yubikey:12345678/Passwords.kdbx"));
    QVERIFY(DeviceStorage::isOldLocation("yubikey:12345678/Passwords.kdbx"));
    QVERIFY(!DeviceStorage::parse("yubikey:12345678/Passwords.kdbx", &device, &blob));

    // A device location is its own canonical path (there is no file).
    Database db(Location);
    QCOMPARE(db.canonicalFilePath(), Location);
}

/// A YubiKey and an eToken show the same serial: the location's family
/// selects the device (yb spec 0056 S1); an old `yubikey:` location is
/// refused with its message, nothing read.
void TestDeviceStorage::testFamilySelectsTheDevice()
{
    auto* etoken = addDevice(DeviceStorage::Family::ETokenFusion, "12345678", "eToken Fusion FIPS");
    const auto onEToken = QStringLiteral("yb:etoken/12345678/Passwords.kdbx");
    saveNewDatabase("on the YubiKey");
    saveNewDatabase("on the eToken", onEToken);
    QVERIFY(fake->blobs.contains("Passwords.kdbx"));
    QVERIFY(etoken->blobs.contains("Passwords.kdbx"));
    QVERIFY(fake->blobs.value("Passwords.kdbx") != etoken->blobs.value("Passwords.kdbx"));

    DeviceStorage::instance()->clearCache();
    QString error;
    auto db = QSharedPointer<Database>::create();
    QVERIFY2(db->open(onEToken, key(), &error), qPrintable(error));
    QCOMPARE(db->metadata()->name(), QString("on the eToken"));
    db = QSharedPointer<Database>::create();
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
    QCOMPARE(db->metadata()->name(), QString("on the YubiKey"));

    // Both listed, each named by its family and serial, with its label.
    QStringList titles;
    for (const auto& device : DeviceStorage::instance()->listDevices(&error)) {
        titles << device.title();
    }
    titles.sort();
    QCOMPARE(titles, QStringList({"YubiKey 12345678", "eToken Fusion 12345678 (eToken Fusion FIPS)"}));

    // The old form.
    const auto lists = fake->lists + etoken->lists;
    db = QSharedPointer<Database>::create();
    QVERIFY(!db->open("yubikey:12345678/Passwords.kdbx", key(), &error));
    QCOMPARE(error, DeviceStorage::oldLocationMessage());
    QVERIFY(error.contains("open the vault again from the security key"));
    QCOMPARE(fake->lists + etoken->lists, lists);
}

/// Texts name the device: its family and serial, and how to touch it (yb
/// spec 0056 S2).
void TestDeviceStorage::testDevicePresentation()
{
    QCOMPARE(DeviceStorage::deviceName("yubikey/32283437"), QString("YubiKey 32283437"));
    QCOMPARE(DeviceStorage::deviceName("etoken/433RFL61"), QString("eToken Fusion 433RFL61"));
    QCOMPARE(DeviceStorage::describeLocation("yb:etoken/433RFL61/vault.kdbx"),
             QString("vault.kdbx on eToken Fusion 433RFL61"));

    addDevice(DeviceStorage::Family::ETokenFusion, "433RFL61");
    QStringList shown;
    QStringList asked;
    DeviceStorage::instance()->setProgress([&shown](const QString& text, bool now) {
        if (now) {
            shown << text;
        }
    });
    DeviceStorage::instance()->setPinPrompt([&asked](const QString& device) {
        asked << device;
        return Pin;
    });
    saveNewDatabase("eToken", "yb:etoken/433RFL61/vault.kdbx");
    QCOMPARE(shown, QStringList({"Touch the tip of the eToken to save vault.kdbx."}));
    QCOMPARE(asked, QStringList({"eToken Fusion 433RFL61"}));
}

/// The name typed when saving a database on the YubiKey.
void TestDeviceStorage::testVaultName()
{
    QCOMPARE(DeviceStorage::vaultName("Travel"), QString("Travel.kdbx"));
    QCOMPARE(DeviceStorage::vaultName("  Travel.kdbx "), QString("Travel.kdbx"));
    QCOMPARE(DeviceStorage::vaultName("Mes mots de passe"), QString("Mes mots de passe.kdbx"));
    QVERIFY(DeviceStorage::vaultName("").isEmpty());
    QVERIFY(DeviceStorage::vaultName("  ").isEmpty());
    QVERIFY(DeviceStorage::vaultName(".kdbx").isEmpty());
    QVERIFY(DeviceStorage::vaultName("a/b").isEmpty());
    QVERIFY(DeviceStorage::vaultName(QString("a") + QChar(0) + "b").isEmpty());
    // yb's limit: 255 bytes in UTF-8, ".kdbx" included.
    QCOMPARE(DeviceStorage::vaultName(QString(250, 'x')).size(), 255);
    QVERIFY(DeviceStorage::vaultName(QString(251, 'x')).isEmpty());
    // "é" is 2 bytes: 125 of them + ".kdbx" is 255 bytes, 126 is 257.
    QCOMPARE(DeviceStorage::vaultName(QString(125, QChar(0xe9))).size(), 130);
    QVERIFY(DeviceStorage::vaultName(QString(126, QChar(0xe9))).isEmpty());
}

/// A database saved to the device and opened from it.  It is stored
/// unencrypted by yb (its master key encrypts it), so it opens without the
/// PIN.
void TestDeviceStorage::testSaveAndOpen()
{
    saveNewDatabase("on the YubiKey");
    QCOMPARE(fake->stores, 1);
    QVERIFY(fake->blobs.value("Passwords.kdbx").size() > 0);
    QVERIFY(!fake->encrypted.contains("Passwords.kdbx"));

    DeviceStorage::instance()->clearCache();
    DeviceStorage::instance()->forgetPin(DeviceId);
    int prompts = 0;
    DeviceStorage::instance()->setPinPrompt([&prompts](const QString&) {
        ++prompts;
        return Pin;
    });
    auto db = QSharedPointer<Database>::create();
    QString error;
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
    QCOMPARE(db->metadata()->name(), QString("on the YubiKey"));
    QCOMPARE(db->filePath(), Location);
    QCOMPARE(fake->unverifiedFetches, 1);
    QCOMPARE(prompts, 0);
    QVERIFY(!db->isModified());
}

/// Opening again (unlock after lock, header reads) uses the cache: the
/// device is only asked whether the vault changed, without the PIN.
void TestDeviceStorage::testOpenUsesTheCache()
{
    saveNewDatabase("cached");
    for (int i = 0; i < 3; ++i) {
        auto db = QSharedPointer<Database>::create();
        QString error;
        QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
    }
    QCOMPARE(fake->fetches + fake->unverifiedFetches, 0);
}

/// A vault changed on the device (another computer) is fetched again.
void TestDeviceStorage::testChangedVaultIsFetchedAgain()
{
    saveNewDatabase("first");
    auto stored = fake->blobs.value("Passwords.kdbx");
    saveNewDatabase("second");
    // Elsewhere, the first version is stored back.
    fake->blobs.insert("Passwords.kdbx", stored);
    fake->generations.insert("Passwords.kdbx", fake->nextGeneration++);
    yubiKeyChanged();

    auto db = QSharedPointer<Database>::create();
    QString error;
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
    QCOMPARE(db->metadata()->name(), QString("first"));
    QCOMPARE(fake->unverifiedFetches, 1);
}

/// A save the device refuses (store full) fails with a clear message, and
/// leaves the database modified, so nothing is lost.
void TestDeviceStorage::testStoreFullKeepsTheDatabaseModified()
{
    saveNewDatabase("before");
    auto db = QSharedPointer<Database>::create();
    QString error;
    QVERIFY(db->open(Location, key(), &error));
    db->metadata()->setName("after");
    fake->full = true;
    QVERIFY(!db->save(Database::Atomic, {}, &error));
    QVERIFY(error.contains("Not enough room"));
    QVERIFY(db->isModified());

    fake->full = false;
    QVERIFY2(db->save(Database::Atomic, {}, &error), qPrintable(error));
    QVERIFY(!db->isModified());
}

/// The PIN is asked when first needed, then held; a save that needs none
/// (the session keeps the management key) asks for none; once both are
/// forgotten (at lock), the next save asks again.
void TestDeviceStorage::testPinIsAskedOnceAndForgotten()
{
    auto* storage = DeviceStorage::instance();
    int prompts = 0;
    storage->setPinPrompt([&prompts](const QString&) {
        ++prompts;
        return Pin;
    });
    saveNewDatabase("one");
    saveNewDatabase("two");
    QCOMPARE(prompts, 1);
    storage->forgetPin(DeviceId);
    saveNewDatabase("three");
    QCOMPARE(prompts, 1);
    storage->forgetPin(DeviceId);
    storage->forgetManagementKey(DeviceId);
    saveNewDatabase("four");
    QCOMPARE(prompts, 2);

    // A cancelled prompt fails the save, and nothing is stored.
    storage->forgetPin(DeviceId);
    storage->forgetManagementKey(DeviceId);
    storage->setPinPrompt([](const QString&) { return QString(); });
    auto db = QSharedPointer<Database>::create();
    db->setKey(key());
    QString error;
    QVERIFY(!db->saveAs(Location, Database::Atomic, {}, &error));
    QCOMPARE(fake->stores, 4);
}

/// Reading only the public headers (no key: KeePassXC restoring tabs at
/// start-up) never asks for the PIN, and neither does unlocking a KDBX 4
/// vault with its master password.
void TestDeviceStorage::testHeaderReadDoesNotAskForThePin()
{
    saveNewDatabase("restored");
    DeviceStorage::instance()->clearCache();
    DeviceStorage::instance()->forgetPin(DeviceId);
    int prompts = 0;
    DeviceStorage::instance()->setPinPrompt([&prompts](const QString&) {
        ++prompts;
        return Pin;
    });

    // Read with the checksum only.
    QString error;
    QSharedPointer<Database>::create()->open(Location, nullptr, &error);
    QCOMPARE(prompts, 0);
    QCOMPARE(fake->fetches, 0);

    auto db = QSharedPointer<Database>::create();
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
    QCOMPARE(prompts, 0);
}

/// A vault that is not on the security key: opening fails, saying so.
void TestDeviceStorage::testMissingVault()
{
    auto db = QSharedPointer<Database>::create();
    QString error;
    QVERIFY(!db->open(Location, key(), &error));
    QVERIFY2(error.contains("is not on the security key"), qPrintable(error));
}

/// A wrong PIN fails with the tries left, and is forgotten: the next
/// operation asks again.  (A vault stored encrypted by an older version:
/// reading it needs the PIN.)
void TestDeviceStorage::testWrongPin()
{
    saveNewDatabase("pin");
    fake->encrypted.insert("Passwords.kdbx");
    yubiKeyChanged();
    DeviceStorage::instance()->clearCache();
    DeviceStorage::instance()->forgetPin(DeviceId);
    QStringList answers{"000000", Pin};
    int prompts = 0;
    DeviceStorage::instance()->setPinPrompt([&](const QString&) { return answers.value(prompts++); });

    auto db = QSharedPointer<Database>::create();
    QString error;
    QVERIFY(!db->open(Location, key(), &error));
    QVERIFY2(error.contains("Wrong FIDO2 PIN (2 tries left)"), qPrintable(error));
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
    QCOMPARE(prompts, 2);
}

/// The vault list holds the `*.kdbx` blobs only, sorted.
void TestDeviceStorage::testListVaults()
{
    fake->blobs.insert("b.kdbx", "x");
    fake->blobs.insert("a.kdbx", "x");
    fake->blobs.insert("a.passwd", "x");
    // Key files are not listed (yb spec 0056 S6).
    fake->blobs.insert("a.keyx", "x");
    fake->blobs.insert("a.keyx.new", "x");
    QString error;
    QCOMPARE(DeviceStorage::instance()->listVaults(DeviceId, &error), QStringList({"a.kdbx", "b.kdbx"}));
}

/// A vault stored encrypted by an older version is rewritten unencrypted,
/// and the user is told once.
void TestDeviceStorage::testEncryptedVaultIsRewrittenUnencrypted()
{
    saveNewDatabase("old");
    fake->encrypted.insert("Passwords.kdbx");
    yubiKeyChanged();
    QStringList notices;
    DeviceStorage::instance()->setNotice([&notices](const QString& message) { notices << message; });

    // It still opens, with the PIN.
    DeviceStorage::instance()->clearCache();
    auto db = QSharedPointer<Database>::create();
    QString error;
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
    QCOMPARE(fake->fetches, 1);

    db->metadata()->setName("new");
    QVERIFY2(db->save(Database::Atomic, {}, &error), qPrintable(error));
    QVERIFY(!fake->encrypted.contains("Passwords.kdbx"));
    QCOMPARE(notices.size(), 1);
    QVERIFY(notices.first().contains("now stored unencrypted"));
    db->metadata()->setName("newer");
    QVERIFY2(db->save(Database::Atomic, {}, &error), qPrintable(error));
    QCOMPARE(notices.size(), 1);
}

/// A KDBX 4 vault opens with no PIN and no touch (yb spec 0047 S4); saving
/// asks for the PIN and one touch, which the user is told about.
void TestDeviceStorage::testSavingAsksForThePinAndATouch()
{
    QStringList asked;
    DeviceStorage::instance()->setPinPrompt([&asked](const QString& device) {
        asked << device;
        return Pin;
    });
    int notices = 0;
    DeviceStorage::instance()->setTouchNotice([&notices] { ++notices; });
    saveNewDatabase("saved");
    QCOMPARE(asked, QStringList({"YubiKey 12345678"}));
    QCOMPARE(fake->assertions, 1);
    QCOMPARE(notices, 1);

    DeviceStorage::instance()->clearCache();
    DeviceStorage::instance()->forgetPin(DeviceId);
    auto db = QSharedPointer<Database>::create();
    QString error;
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
    QCOMPARE(db->metadata()->name(), QString("saved"));
    QCOMPARE(asked.size(), 1);
    QCOMPARE(fake->assertions, 1);
    QCOMPARE(fake->fetches, 0);
    QCOMPARE(fake->unverifiedFetches, 1);
}

/// A locked YubiKey.  A KDBX 4 vault opens anyway,
/// with no PIN and no question (yb spec 0047 S4).  A KDBX 3.1 vault needs
/// the full check, so it is read without it only if the user agrees, the
/// prompt being told it is KDBX 3.1 (yb spec 0044, 0046 S2).
void TestDeviceStorage::testLockedYubiKeyFallback()
{
    saveNewDatabase("locked");
    // The version in the header: minor, major (2 bytes each, little-endian).
    const auto setVersion = [](quint8 minor, quint8 major) {
        auto bytes = fake->blobs.value("Passwords.kdbx");
        bytes[8] = static_cast<char>(minor);
        bytes[9] = 0;
        bytes[10] = static_cast<char>(major);
        bytes[11] = 0;
        fake->blobs.insert("Passwords.kdbx", bytes);
        fake->generations.insert("Passwords.kdbx", fake->nextGeneration++);
        yubiKeyChanged();
        yubiKeyChanged();
    };
    fake->locked = DeviceStorage::PinBlocked;
    int prompts = 0;
    bool sawKdbx3 = false;
    bool agree = false;
    DeviceStorage::instance()->setUnverifiedReadPrompt([&](const QString& blob, const QString& reason, bool kdbx3) {
        ++prompts;
        sawKdbx3 = kdbx3;
        return agree && blob == "Passwords.kdbx" && reason.contains("FIDO2 PIN is blocked");
    });

    // KDBX 4: opens, no question.
    setVersion(1, 4);
    QByteArray data;
    QString error;
    QVERIFY2(DeviceStorage::instance()->read(Location, &data, &error), qPrintable(error));
    QCOMPARE(prompts, 0);

    // KDBX 3.1: the full check fails on the locked YubiKey; the prompt.
    setVersion(1, 3);
    QVERIFY(!DeviceStorage::instance()->read(Location, &data, &error));
    QVERIFY2(error.contains("FIDO2 PIN is blocked"), qPrintable(error));
    QCOMPARE(prompts, 1);
    QVERIFY(sawKdbx3);
    agree = true;
    fake->generations.insert("Passwords.kdbx", fake->nextGeneration++);
    yubiKeyChanged();
    QVERIFY2(DeviceStorage::instance()->read(Location, &data, &error), qPrintable(error));
    QCOMPARE(prompts, 2);

    // An encrypted vault cannot be read without the PIN.
    fake->encrypted.insert("Passwords.kdbx");
    yubiKeyChanged();
    fake->generations.insert("Passwords.kdbx", fake->nextGeneration++);
    yubiKeyChanged();
    QVERIFY(!DeviceStorage::instance()->read(Location, &data, &error));
    QCOMPARE(prompts, 2);
}

/// A legacy store is refused, with what to do, and nothing in it is read or
/// written (yb spec 0066); once the key has a new store, it is used.
void TestDeviceStorage::testLegacyStoreIsRefused()
{
    saveNewDatabase("legacy");
    auto* storage = DeviceStorage::instance();
    storage->clearCache();
    fake->legacy = true;
    fake->unverifiedFetches = 0;
    fake->writes.clear();

    QString error;
    auto db = QSharedPointer<Database>::create();
    QVERIFY(!db->open(Location, key(), &error));
    QVERIFY2(error.contains("yb fetch") && error.contains("yb format"), qPrintable(error));
    DeviceStorage::Status status;
    QVERIFY(storage->listVaults(DeviceId, &error, &status).isEmpty());
    QCOMPARE(status, DeviceStorage::LegacyStore);
    QVERIFY(error.contains("yb fetch"));
    QVERIFY(!newDatabase("new")->saveAs(Location, Database::Atomic, {}, &error));
    QVERIFY2(error.contains("yb fetch"), qPrintable(error));
    QCOMPARE(fake->unverifiedFetches, 0);
    QVERIFY(fake->writes.isEmpty());

    fake->legacy = false;
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
}

/// A save canceled while the security key waits for a touch writes nothing
/// and leaves the database modified; the next one is not canceled.
/// Quitting cancels what runs too.
void TestDeviceStorage::testCanceledSaveWritesNothing()
{
    auto* storage = DeviceStorage::instance();
    for (const bool quit : {false, true}) {
        saveNewDatabase("before");
        auto db = QSharedPointer<Database>::create();
        QString error;
        QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
        storage->forgetManagementKey(DeviceId);
        const auto onCard = fake->blobs.value("Passwords.kdbx");
        db->metadata()->setName("after");

        storage->setTouchNotice([&] {
            if (quit) {
                storage->setQuitting(true);
            } else {
                storage->cancelOperation();
            }
        });
        QVERIFY(!db->save(Database::Atomic, {}, &error));
        QVERIFY2(error.contains("Canceled"), qPrintable(error));
        QCOMPARE(fake->blobs.value("Passwords.kdbx"), onCard);
        QVERIFY(db->isModified());

        storage->setTouchNotice({});
        QVERIFY2(db->save(Database::Atomic, {}, &error), qPrintable(error));
        QVERIFY(fake->blobs.value("Passwords.kdbx") != onCard);
        storage->setQuitting(false);
    }
}

/// Several security keys connected: the touch that tells this one from the
/// others is announced as such, before the one that saves.
void TestDeviceStorage::testSelectionTouchIsAnnounced()
{
    fake->selectionTouch = true;
    QStringList touches;
    DeviceStorage::instance()->setProgress([&touches](const QString& text, bool now) {
        if (now) {
            touches << text;
        }
    });
    saveNewDatabase("selected");
    QCOMPARE(touches,
             QStringList({"Touch YubiKey 12345678 to tell it from the other security keys.",
                          "Touch your YubiKey to save Passwords.kdbx."}));
}

/// Opening a vault reads the YubiKey once (yb spec 0050 S1): the unlock
/// dialog's refresh serves its questions, the header read, and the unlock.
void TestDeviceStorage::testOneReadToOpen()
{
    saveNewDatabase("one read");
    fake->blobs.insert("Passwords.passwd", "secret");
    yubiKeyChanged();
    auto* storage = DeviceStorage::instance();
    storage->clearCache();
    // As after a lock: the PIN is forgotten before the locked view loads.
    storage->forgetPin(DeviceId);
    fake->refreshes = 0;

    QString error;
    QVERIFY(storage->refresh(DeviceId, &error));
    QSharedPointer<Database>::create()->open(Location, nullptr, &error);
    const auto status = storage->vaultStatus(Location);
    QVERIFY(!status.keyFile);
    QVERIFY(status.obsoletePassword);
    auto db = QSharedPointer<Database>::create();
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
    QCOMPARE(fake->refreshes, 1);
    // The header read of a KDBX 4 vault reads it without the PIN (S4).
    QCOMPARE(fake->fetches, 0);
    QCOMPARE(fake->unverifiedFetches, 1);
}

/// Questions are answered from the snapshot until a refresh; KeePassYB's
/// own writes keep it up to date (yb spec 0050 S1).
void TestDeviceStorage::testSnapshotUntilRefresh()
{
    auto* storage = DeviceStorage::instance();
    saveNewDatabase("first");
    QString error;
    QCOMPARE(storage->listVaults(DeviceId, &error), QStringList({"Passwords.kdbx"}));

    // Another program stores a vault: not seen until a refresh.
    fake->blobs.insert("Other.kdbx", "x");
    QVERIFY(!storage->listVaults(DeviceId, &error).contains("Other.kdbx"));
    QVERIFY(storage->refresh(DeviceId, &error));
    QVERIFY(storage->listVaults(DeviceId, &error).contains("Other.kdbx"));

    // A vault missing from the snapshot is looked for again.
    fake->blobs.insert("Late.kdbx", fake->blobs.value("Passwords.kdbx"));
    QByteArray data;
    QVERIFY2(storage->read(DeviceStorage::location(DeviceId, "Late.kdbx"), &data, &error), qPrintable(error));
}

/// A save is one store call: no listing or refresh reads the YubiKey
/// around it (yb spec 0050 S1).
void TestDeviceStorage::testSaveIsOneStoreCall()
{
    saveNewDatabase("save");
    auto db = QSharedPointer<Database>::create();
    QString error;
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
    fake->refreshes = 0;
    const auto stores = fake->stores;
    db->metadata()->setName("saved");
    QVERIFY2(db->save(Database::Atomic, {}, &error), qPrintable(error));
    QCOMPARE(fake->stores, stores + 1);
    QCOMPARE(fake->refreshes, 0);
}

/// A vault changed on the security key since it was opened is not overwritten:
/// the save fails, writing nothing, and asks the user (KeePassXC's merge,
/// as for a file changed on disk); Overwrite then writes it (yb spec 0050
/// S3).
void TestDeviceStorage::testChangedOnTheYubiKey()
{
    saveNewDatabase("mine");
    auto db = QSharedPointer<Database>::create();
    QString error;
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));

    // Another program saves the vault meanwhile: its own session, so
    // KeePassYB's snapshot does not see it.
    const auto snapBlobs = fake->snapBlobs;
    const auto snapGenerations = fake->snapGenerations;
    auto theirs = QSharedPointer<Database>::create();
    QVERIFY2(theirs->open(Location, key(), &error), qPrintable(error));
    theirs->metadata()->setName("theirs");
    QVERIFY2(theirs->save(Database::Atomic, {}, &error), qPrintable(error));
    fake->snapBlobs = snapBlobs;
    fake->snapGenerations = snapGenerations;
    const auto onCard = fake->blobs.value("Passwords.kdbx");

    QSignalSpy asked(db.data(), &Database::databaseFileChanged);
    db->metadata()->setName("mine again");
    QVERIFY(!db->save(Database::Atomic, {}, &error));
    QVERIFY2(error.contains("changed on the security key"), qPrintable(error));
    QCOMPARE(fake->blobs.value("Passwords.kdbx"), onCard);
    QVERIFY(db->isModified());
    QTRY_COMPARE(asked.count(), 1);
    QCOMPARE(asked.first().first().toBool(), true);

    // Overwrite.
    db->setIgnoreFileChangesUntilSaved(true);
    QVERIFY2(db->save(Database::Atomic, {}, &error), qPrintable(error));
    QVERIFY(fake->blobs.value("Passwords.kdbx") != onCard);
    QVERIFY(!db->ignoreFileChangesUntilSaved());
}

/// While quitting, reads and questions do not reach the YubiKey; a write
/// still does.
void TestDeviceStorage::testNothingReachesTheYubiKeyWhenQuitting()
{
    saveNewDatabase("quit");
    auto* storage = DeviceStorage::instance();
    storage->clearCache();
    storage->setQuitting(true);
    fake->lists = 0;

    QByteArray data;
    QString error;
    QVERIFY(!storage->read(Location, &data, &error));
    QVERIFY(storage->listVaults(DeviceId, &error).isEmpty());
    QVERIFY(!storage->vaultStatus(Location).keyFile);
    QVERIFY(storage->listDevices(&error).isEmpty());
    QCOMPARE(fake->lists, 0);

    const auto stores = fake->stores;
    QVERIFY2(storage->write(Location, "bytes", &error), qPrintable(error));
    QCOMPARE(fake->stores, stores + 1);
}

/// Called from the GUI (main) thread, the YubiKey is reached from a worker
/// thread: the GUI keeps processing events.
void TestDeviceStorage::testOperationsRunOffTheGuiThread()
{
    saveNewDatabase("threads");
    DeviceStorage::instance()->clearCache();
    fake->calledOnMainThread = false;
    auto db = QSharedPointer<Database>::create();
    QString error;
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
    DeviceStorage::instance()->vaultStatus(Location);
    DeviceStorage::instance()->listVaults(DeviceId, &error);
    QVERIFY(!fake->calledOnMainThread);
}

/// A slow operation reports its progress: what it does, the touch it
/// waits for, then its end (yb spec 0047 S4).
void TestDeviceStorage::testProgress()
{
    QStringList shown;
    // "!": shown at once (a touch, yb spec 0051 S5).
    DeviceStorage::instance()->setProgress(
        [&shown](const QString& text, bool now) { shown << (now ? "!" + text : text); });
    // The PIN prompt is not shown under the (modal) progress dialog: it is
    // hidden first, and comes back after.
    DeviceStorage::instance()->setPinPrompt([&shown](const QString&) {
        shown << "PIN?";
        return Pin;
    });
    saveNewDatabase("progress");
    DeviceStorage::instance()->setProgress({});
    QCOMPARE(shown,
             QStringList({"Saving Passwords.kdbx to the security key…",
                          QString(),
                          "PIN?",
                          "Saving Passwords.kdbx to the security key…",
                          "!Touch your YubiKey to save Passwords.kdbx.",
                          "Saving Passwords.kdbx to the security key…",
                          QString()}));
}

/// The unchanged-content check (yb spec 0047 S2): a vault marked modified
/// whose content is the same as when it was read counts as unchanged; the
/// view's state (an expanded group) does not count; a real change does.
void TestDeviceStorage::testUnchangedContentIsDetected()
{
    saveNewDatabase("content");
    DeviceStorage::instance()->clearCache();
    auto db = QSharedPointer<Database>::create();
    QString error;
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
    QVERIFY(db->deviceContentUnchanged());

    db->markAsModified();
    QVERIFY(db->deviceContentUnchanged());

    db->rootGroup()->setExpanded(!db->rootGroup()->isExpanded());
    db->metadata()->setLastSelectedGroup(db->rootGroup());
    QVERIFY(db->deviceContentUnchanged());

    db->metadata()->setName("changed");
    QVERIFY(!db->deviceContentUnchanged());

    // Saved: the new content is the reference.
    QVERIFY2(db->save(Database::Atomic, {}, &error), qPrintable(error));
    QVERIFY(db->deviceContentUnchanged());
}

/// A change another program made that a refresh has already brought into
/// the snapshot (another dialog opened meanwhile) is a conflict all the
/// same: the database is based on an older version (yb spec 0050 S3).
void TestDeviceStorage::testChangeSeenByARefreshIsStillAConflict()
{
    saveNewDatabase("mine");
    auto db = QSharedPointer<Database>::create();
    QString error;
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));

    auto theirs = QSharedPointer<Database>::create();
    QVERIFY2(theirs->open(Location, key(), &error), qPrintable(error));
    theirs->metadata()->setName("theirs");
    QVERIFY2(theirs->save(Database::Atomic, {}, &error), qPrintable(error));
    QVERIFY(DeviceStorage::instance()->refresh(DeviceId, &error));
    const auto onCard = fake->blobs.value("Passwords.kdbx");

    QSignalSpy asked(db.data(), &Database::databaseFileChanged);
    db->metadata()->setName("mine again");
    QVERIFY(!db->save(Database::Atomic, {}, &error));
    QVERIFY2(error.contains("changed on the security key"), qPrintable(error));
    QCOMPARE(fake->blobs.value("Passwords.kdbx"), onCard);
    QTRY_COMPARE(asked.count(), 1);
}

/// The written copy has no random padding unless the vault uses KeeShare,
/// whose size side channel it defends against (yb spec 0051 S2).
void TestDeviceStorage::testPaddingOnlyWithKeeShare()
{
    saveNewDatabase("padding");
    QString error;
    auto reopened = [&] {
        DeviceStorage::instance()->clearCache();
        auto db = QSharedPointer<Database>::create();
        db->open(Location, key(), &error);
        return db;
    };
    auto db = reopened();
    QVERIFY2(db->isInitialized(), qPrintable(error));
    QVERIFY(!db->metadata()->customData()->contains(CustomData::RandomSlug));

    auto* shared = new Group();
    shared->setUuid(QUuid::createUuid());
    shared->setName("shared");
    shared->setParent(db->rootGroup());
    shared->customData()->set("KeeShare/Reference", "x");
    QVERIFY2(db->save(Database::Atomic, {}, &error), qPrintable(error));
    QVERIFY(reopened()->metadata()->customData()->contains(CustomData::RandomSlug));
}

/// A vault first saved to a YubiKey keeps no old versions of its entries
/// (the user is told, and may raise the setting); one already there keeps
/// its setting (yb spec 0051 S4).
void TestDeviceStorage::testNoHistoryWhenFirstSavedToAYubiKey()
{
    QStringList notices;
    DeviceStorage::instance()->setNotice([&notices](const QString& message) { notices << message; });
    auto db = QSharedPointer<Database>::create();
    auto kdf = KeePass2::uuidToKdf(KeePass2::KDF_ARGON2D);
    kdf->setRounds(1);
    kdf->processParameters({{KeePass2::KDFPARAM_ARGON2_MEMORY, 1024}, {KeePass2::KDFPARAM_ARGON2_PARALLELISM, 1}});
    db->changeKdf(kdf);
    db->setKey(key());
    auto* entry = new Entry();
    entry->setUuid(QUuid::createUuid());
    entry->setTitle("with history");
    entry->setGroup(db->rootGroup());
    entry->addHistoryItem(entry->clone(Entry::CloneNoFlags));
    QCOMPARE(entry->historyItems().size(), 1);

    QString error;
    QVERIFY2(db->saveAs(Location, Database::Atomic, {}, &error), qPrintable(error));
    QCOMPARE(db->metadata()->historyMaxItems(), 0);
    QVERIFY(entry->historyItems().isEmpty());
    QCOMPARE(notices.size(), 1);
    QVERIFY2(notices.first().contains("History"), qPrintable(notices.first()));

    db->metadata()->setHistoryMaxItems(5);
    QVERIFY2(db->save(Database::Atomic, {}, &error), qPrintable(error));
    QCOMPARE(db->metadata()->historyMaxItems(), 5);
    QCOMPARE(notices.size(), 1);
    DeviceStorage::instance()->setNotice({});
}

/// A vault unlocked by the security key (yb spec 0056 S3): nothing is
/// written without a recovery copy or the explicit confirmation; then the
/// key file is written, encrypted, before the vault, unencrypted; the vault
/// stays standard KeePass (the recovery copy, or its hexadecimal form, opens
/// it).
void TestDeviceStorage::testCreateVaultUnlockedBySecurityKey()
{
    auto* storage = DeviceStorage::instance();
    auto db = newDatabase("by key file");
    QString error;

    // No recovery copy, no confirmation: nothing written, the key unchanged.
    QVERIFY(!storage->protectWithKeyFile(db, Location, &error));
    QVERIFY2(error.contains("recovery copy"), qPrintable(error));
    int asked = 0;
    storage->setRecoveryCopyPrompt([&asked](const QString&, const QByteArray&, const QString&) {
        ++asked;
        return false;
    });
    QVERIFY(!storage->protectWithKeyFile(db, Location, &error));
    QCOMPARE(asked, 1);
    QVERIFY(fake->writes.isEmpty());
    QCOMPARE(db->key()->keys().size(), 1);
    QCOMPARE(db->key()->keys().first()->uuid(), PasswordKey::UUID);

    QByteArray copy;
    QString hex;
    QString vault;
    storage->setRecoveryCopyPrompt([&](const QString& name, const QByteArray& keyFile, const QString& digits) {
        vault = name;
        copy = keyFile;
        hex = digits;
        return true;
    });
    QVERIFY2(storage->protectWithKeyFile(db, Location, &error), qPrintable(error));
    QCOMPARE(vault, QString("Passwords.kdbx"));
    QCOMPARE(fake->writes, QStringList({"store Passwords.keyx"}));
    QVERIFY(fake->encrypted.contains("Passwords.keyx"));
    QCOMPARE(fake->blobs.value("Passwords.keyx"), copy);
    // KeePassXC's key file, format 2.0, the vault's only key.
    QVERIFY(copy.contains("<Version>2.0</Version>"));
    QCOMPARE(hex.size(), 64);
    QCOMPARE(db->key()->keys().size(), 1);
    QCOMPARE(db->key()->keys().first()->uuid(), FileKey::UUID);

    QVERIFY2(db->saveAs(Location, Database::Atomic, {}, &error), qPrintable(error));
    QCOMPARE(fake->writes, QStringList({"store Passwords.keyx", "store Passwords.kdbx"}));
    QVERIFY(!fake->encrypted.contains("Passwords.kdbx"));
    // The key file's write unwrapped the management key: the vault's took
    // no touch (yb spec 0056 S5).
    QCOMPARE(fake->assertions, 1);

    // Standard KeePass: the recovery copy opens the vault, and so does a
    // file holding the key as hexadecimal.
    for (const auto& file : {copy, hex.toLatin1()}) {
        QBuffer buffer;
        buffer.setData(file);
        buffer.open(QIODevice::ReadOnly);
        auto fileKey = QSharedPointer<FileKey>::create();
        QVERIFY(fileKey->load(&buffer));
        auto withCopy = QSharedPointer<CompositeKey>::create();
        withCopy->addKey(fileKey);
        auto opened = QSharedPointer<Database>::create();
        QVERIFY2(opened->open(Location, withCopy, &error), qPrintable(error));
        QCOMPARE(opened->metadata()->name(), QString("by key file"));
    }
}

/// Opening a vault unlocked by the security key takes one FIDO2 assertion
/// (the key file, and the management key, kept); saves then take none;
/// locking drops the key, and the next save needs an assertion again (yb
/// spec 0056 S4, S5).
void TestDeviceStorage::testOpenWithKeyFileTakesOneAssertion()
{
    createKeyFileVault("by key file");
    restart();
    fake->assertions = 0;
    fake->fetched.clear();
    int prompts = 0;
    auto* storage = DeviceStorage::instance();
    storage->setPinPrompt([&prompts](const QString&) {
        ++prompts;
        return Pin;
    });
    QVERIFY(storage->vaultStatus(Location).keyFile);

    QString error;
    bool rejected = true;
    auto db = storage->openWithKeyFile(Location, &error, &rejected);
    QVERIFY2(db, qPrintable(error));
    QVERIFY(!rejected);
    QCOMPARE(db->metadata()->name(), QString("by key file"));
    QCOMPARE(fake->assertions, 1);
    QCOMPARE(prompts, 1);
    // The vault itself is read without FIDO2.
    QCOMPARE(fake->fetched, QStringList({"Passwords.keyx"}));

    db->metadata()->setName("saved");
    QVERIFY2(db->save(Database::Atomic, {}, &error), qPrintable(error));
    db->metadata()->setName("saved again");
    QVERIFY2(db->save(Database::Atomic, {}, &error), qPrintable(error));
    QCOMPARE(fake->assertions, 1);

    // Locked: the management key is dropped.
    storage->forgetManagementKey(DeviceId);
    QVERIFY(!fake->cachedKey);
    db->metadata()->setName("after the lock");
    QVERIFY2(db->save(Database::Atomic, {}, &error), qPrintable(error));
    QCOMPARE(fake->assertions, 2);
}

/// A new key file is written before the vault re-encrypted with it, and
/// replaces the old one only once both are written: interrupted at any
/// write, the vault still opens with the key file kept on the security key
/// (yb spec 0056 S6, invariant: a vault never exists without its key file).
void TestDeviceStorage::testChangeKeyFileKeepsTheVaultOpenable()
{
    // The writes: the new key file (pending), the vault, the key file, the
    // pending one removed; 5: none fails.
    for (int failAt = 1; failAt <= 5; ++failAt) {
        init();
        createKeyFileVault("old key");
        restart();
        QString error;
        bool rejected = false;
        auto db = DeviceStorage::instance()->openWithKeyFile(Location, &error, &rejected);
        QVERIFY2(db, qPrintable(error));
        fake->writes.clear();
        fake->writeAttempts = 0;
        fake->failAtWrite = failAt;

        if (DeviceStorage::instance()->protectWithKeyFile(db, Location, &error)) {
            db->metadata()->setName("new key");
            db->save(Database::Atomic, {}, &error);
        }
        if (failAt == 5) {
            QCOMPARE(fake->writes,
                     QStringList({"store Passwords.keyx.new",
                                  "store Passwords.kdbx",
                                  "store Passwords.keyx",
                                  "remove Passwords.keyx.new"}));
        }

        fake->failAtWrite = 0;
        QCOMPARE(openedName(), QString(failAt <= 2 ? "old key" : "new key"));
        // Opened, nothing pending is left.
        QVERIFY(!fake->blobs.contains("Passwords.keyx.new"));
        QVERIFY(fake->blobs.contains("Passwords.keyx"));
    }
}

/// Switching to a master password: the vault is written with it, then the
/// key file is deleted; interrupted at any write, the vault opens (yb spec
/// 0056 S6).
void TestDeviceStorage::testSwitchToMasterPasswordKeepsTheVaultOpenable()
{
    // The writes: the vault, the key file removed; 3: none fails.
    for (int failAt = 1; failAt <= 3; ++failAt) {
        init();
        createKeyFileVault("key file");
        restart();
        QString error;
        bool rejected = false;
        auto db = DeviceStorage::instance()->openWithKeyFile(Location, &error, &rejected);
        QVERIFY2(db, qPrintable(error));
        fake->writes.clear();
        fake->writeAttempts = 0;
        fake->failAtWrite = failAt;

        DeviceStorage::instance()->switchToMasterPassword(db, Location, key());
        db->metadata()->setName("master password");
        db->save(Database::Atomic, {}, &error);
        if (failAt == 3) {
            QCOMPARE(fake->writes, QStringList({"store Passwords.kdbx", "remove Passwords.keyx"}));
            QVERIFY(!fake->blobs.contains("Passwords.keyx"));
        }

        fake->failAtWrite = 0;
        QCOMPARE(openedName(), QString(failAt == 1 ? "key file" : "master password"));
    }
    QVERIFY(!DeviceStorage::instance()->vaultStatus(Location).keyFile);
}

/// A `<vault>.passwd` of an earlier KeePassYB is never read; the user is
/// told once (yb spec 0056 S6), and may delete it.
void TestDeviceStorage::testObsoletePasswordIsNeverRead()
{
    saveNewDatabase("passwd");
    fake->blobs.insert("Passwords.passwd", "master\n");
    fake->encrypted.insert("Passwords.passwd");
    restart();
    auto* storage = DeviceStorage::instance();

    QVERIFY(storage->vaultStatus(Location).obsoletePassword);
    QVERIFY(!storage->vaultStatus(Location).obsoletePassword);
    QVERIFY(!storage->hasKeyFile(Location));

    QString error;
    auto db = QSharedPointer<Database>::create();
    QVERIFY2(db->open(Location, key(), &error), qPrintable(error));
    QVERIFY(!fake->fetched.contains("Passwords.passwd"));

    QVERIFY2(storage->removeObsoletePassword(Location, &error), qPrintable(error));
    QVERIFY(!fake->blobs.contains("Passwords.passwd"));
    QVERIFY(!fake->fetched.contains("Passwords.passwd"));
}

/// Removing a vault removes its key file, after the vault (yb spec 0056
/// S6).
void TestDeviceStorage::testRemoveVaultRemovesItsKeyFile()
{
    createKeyFileVault("removed");
    fake->writes.clear();
    QString error;
    QVERIFY2(DeviceStorage::instance()->removeVault(Location, &error), qPrintable(error));
    QCOMPARE(fake->writes, QStringList({"remove Passwords.kdbx", "remove Passwords.keyx"}));
    QVERIFY(fake->blobs.isEmpty());
}
