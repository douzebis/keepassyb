/*
 *  Copyright (C) 2025 KeePassXC Team <team@keepassxc.org>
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

#include "DatabaseSettingsWidgetDatabaseKey.h"

#include "core/Config.h"
#include "core/Database.h"
#include "core/DeviceStorage.h"
#include "core/PasswordHealth.h"
#include "gui/MessageBox.h"
#include "gui/databasekey/KeyFileEditWidget.h"
#include "gui/databasekey/PasswordEditWidget.h"
#include "gui/databasekey/YubiKeyEditWidget.h"
#include "keys/ChallengeResponseKey.h"
#include "keys/CompositeKey.h"
#include "keys/FileKey.h"
#include "keys/PasswordKey.h"
#include "quickunlock/QuickUnlockInterface.h"

#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QLabel>
#include <QLayout>
#include <QLineEdit>
#include <QPushButton>

DatabaseSettingsWidgetDatabaseKey::DatabaseSettingsWidgetDatabaseKey(QWidget* parent)
    : DatabaseSettingsWidget(parent)
    , m_additionalKeyOptionsToggle(new QPushButton(tr("Add additional protection…"), this))
    , m_additionalKeyOptions(new QWidget(this))
    , m_passwordEditWidget(new PasswordEditWidget(this))
    , m_keyFileEditWidget(new KeyFileEditWidget(this))
    , m_yubiKeyEditWidget(new YubiKeyEditWidget(this))
{
    auto* vbox = new QVBoxLayout(this);
    vbox->setSizeConstraint(QLayout::SetMinimumSize);
    vbox->setSpacing(20);

    // Primary password option
    vbox->addWidget(m_passwordEditWidget);

    // Additional key options
    m_additionalKeyOptionsToggle->setObjectName("additionalKeyOptionsToggle");
    vbox->addWidget(m_additionalKeyOptionsToggle);
    vbox->addWidget(m_additionalKeyOptions);
    vbox->setSizeConstraint(QLayout::SetMinimumSize);
    m_additionalKeyOptions->setLayout(new QVBoxLayout());
    m_additionalKeyOptions->layout()->setContentsMargins(0, 0, 0, 0);
    m_additionalKeyOptions->layout()->setSpacing(20);
    m_additionalKeyOptions->layout()->addWidget(m_keyFileEditWidget);
    m_additionalKeyOptions->layout()->addWidget(m_yubiKeyEditWidget);
    m_additionalKeyOptions->setVisible(false);

    connect(m_additionalKeyOptionsToggle, SIGNAL(clicked()), SLOT(showAdditionalKeyOptions()));

    vbox->addStretch();
    setLayout(vbox);
}

DatabaseSettingsWidgetDatabaseKey::~DatabaseSettingsWidgetDatabaseKey() = default;

void DatabaseSettingsWidgetDatabaseKey::loadSettings(QSharedPointer<Database> db)
{
    DatabaseSettingsWidget::loadSettings(db);

    if (!m_db->key() || m_db->key()->isEmpty()) {
        // Database has no key, we are about to add a new one
        m_passwordEditWidget->changeVisiblePage(KeyComponentWidget::Page::Edit);
        // Focus won't work until the UI settles
        QTimer::singleShot(0, m_passwordEditWidget, SLOT(setFocus()));
    } else {
        bool hasAdditionalKeys = false;
        for (const auto& key : m_db->key()->keys()) {
            if (key->uuid() == PasswordKey::UUID) {
                m_passwordEditWidget->setComponentAdded(true);
            } else if (key->uuid() == FileKey::UUID) {
                m_keyFileEditWidget->setComponentAdded(true);
                hasAdditionalKeys = true;
            }
        }

        for (const auto& key : m_db->key()->challengeResponseKeys()) {
            if (key->uuid() == ChallengeResponseKey::UUID) {
                m_yubiKeyEditWidget->setComponentAdded(true);
                hasAdditionalKeys = true;
            }
        }

        setAdditionalKeyOptionsVisible(hasAdditionalKeys);
    }

    connect(m_passwordEditWidget->findChild<QPushButton*>("removeButton"), SIGNAL(clicked()), SLOT(markDirty()));
    connect(m_keyFileEditWidget->findChild<QPushButton*>("removeButton"), SIGNAL(clicked()), SLOT(markDirty()));
    connect(m_yubiKeyEditWidget->findChild<QPushButton*>("removeButton"), SIGNAL(clicked()), SLOT(markDirty()));

    setUpSecurityKey();
}

/**
 * KeePassYB, a vault on a security key with a post-quantum store (yb spec
 * 0056 S6).  Unlocked by the security key: save a recovery copy of its key
 * file again, make a new key file, or switch to a master password; the key
 * editors are hidden, as the key file kept on the device is the vault's
 * only key.  Unlocked by a master password: switch to the security key.
 * Each action saves the vault at once.
 */
void DatabaseSettingsWidgetDatabaseKey::setUpSecurityKey()
{
    delete m_securityKeyBox;
    const auto location = m_db ? m_db->filePath() : QString();
    QString device, blob;
    if (!DeviceStorage::parse(location, &device, &blob)) {
        return;
    }
    auto* storage = DeviceStorage::instance();
    const bool keyFile = storage->hasKeyFile(location);
    if (!keyFile && !storage->canUseKeyFile(location)) {
        // A legacy store: the master password only.
        return;
    }

    auto* box = new QGroupBox(tr("Security key"), this);
    auto* layout = new QVBoxLayout(box);
    auto* text = new QLabel(box);
    text->setWordWrap(true);
    layout->addWidget(text);
    auto* buttons = new QHBoxLayout();
    if (keyFile) {
        text->setText(tr("%1 is unlocked by the security key: a key file kept on %2 replaces the master password "
                         "(its FIDO2 PIN and a touch).")
                          .arg(blob.toHtmlEscaped(), DeviceStorage::deviceName(device)));
        auto* copy = new QPushButton(tr("Save a recovery copy of the key file…"), box);
        auto* renew = new QPushButton(tr("New key file"), box);
        auto* password = new QPushButton(tr("Unlock with a master password instead"), box);
        connect(copy, &QPushButton::clicked, this, &DatabaseSettingsWidgetDatabaseKey::saveRecoveryCopy);
        connect(renew, &QPushButton::clicked, this, &DatabaseSettingsWidgetDatabaseKey::newKeyFile);
        connect(password, &QPushButton::clicked, this, &DatabaseSettingsWidgetDatabaseKey::unlockWithMasterPassword);
        buttons->addWidget(copy);
        buttons->addWidget(renew);
        buttons->addWidget(password);
    } else {
        text->setText(tr("%1 can be unlocked by %2 instead of its master password: a key file kept on the security "
                         "key (its FIDO2 PIN and a touch).")
                          .arg(blob.toHtmlEscaped(), DeviceStorage::deviceName(device)));
        auto* securityKey = new QPushButton(tr("Unlock with this security key instead"), box);
        connect(securityKey, &QPushButton::clicked, this, &DatabaseSettingsWidgetDatabaseKey::unlockWithSecurityKey);
        buttons->addWidget(securityKey);
    }
    buttons->addStretch();
    layout->addLayout(buttons);
    m_securityKeyBox = box;
    static_cast<QVBoxLayout*>(this->layout())->insertWidget(0, box);

    m_passwordEditWidget->setVisible(!keyFile);
    m_additionalKeyOptionsToggle->setVisible(!keyFile && !m_additionalKeyOptions->isVisible());
    if (keyFile) {
        m_additionalKeyOptions->setVisible(false);
    }
}

void DatabaseSettingsWidgetDatabaseKey::saveRecoveryCopy()
{
    QString error;
    if (!DeviceStorage::instance()->saveRecoveryCopy(m_db->filePath(), &error) && !error.isEmpty()) {
        MessageBox::critical(this, tr("Recovery copy not saved"), error.toHtmlEscaped());
    }
}

/// A new key file: written before the vault re-encrypted with it, and
/// replacing the old one only once both are written (yb spec 0056 S6).
void DatabaseSettingsWidgetDatabaseKey::newKeyFile()
{
    QString error;
    if (!DeviceStorage::instance()->protectWithKeyFile(m_db, m_db->filePath(), &error)) {
        MessageBox::critical(this, tr("Key file not changed"), error.toHtmlEscaped());
        return;
    }
    saveToDevice();
}

/// A master password replaces the key file: the vault is saved with it,
/// then the key file is deleted (yb spec 0056 S6).
void DatabaseSettingsWidgetDatabaseKey::unlockWithMasterPassword()
{
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Unlock with a master password"));
    auto* form = new QFormLayout(&dialog);
    auto* password = new QLineEdit(&dialog);
    password->setEchoMode(QLineEdit::Password);
    auto* repeat = new QLineEdit(&dialog);
    repeat->setEchoMode(QLineEdit::Password);
    form->addRow(tr("Master password:"), password);
    form->addRow(tr("Confirm password:"), repeat);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    form->addRow(buttons);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }
    if (password->text().isEmpty() || password->text() != repeat->text()) {
        MessageBox::critical(this,
                             tr("Master password not set"),
                             password->text().isEmpty() ? tr("The master password is empty.")
                                                        : tr("The passwords do not match."));
        return;
    }
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(password->text()));
    DeviceStorage::instance()->switchToMasterPassword(m_db, m_db->filePath(), key);
    saveToDevice();
}

/// The vault's master password is replaced by a key file kept on the
/// security key (yb spec 0056 S3 steps 1-3).
void DatabaseSettingsWidgetDatabaseKey::unlockWithSecurityKey()
{
    const auto answer =
        MessageBox::question(this,
                             tr("Unlock with this security key"),
                             tr("A key file kept on the security key will replace the master password of %1.")
                                 .arg(DeviceStorage::describeLocation(m_db->filePath()).toHtmlEscaped()),
                             MessageBox::Ok | MessageBox::Cancel,
                             MessageBox::Cancel);
    if (answer != MessageBox::Ok) {
        return;
    }
    QString error;
    if (!DeviceStorage::instance()->protectWithKeyFile(m_db, m_db->filePath(), &error)) {
        MessageBox::critical(this, tr("Not unlocked by the security key"), error.toHtmlEscaped());
        return;
    }
    saveToDevice();
}

/// Save the vault with its new key at once, then show how it is unlocked.
bool DatabaseSettingsWidgetDatabaseKey::saveToDevice()
{
    getQuickUnlock()->reset(m_db->publicUuid());
    QString error;
    const bool saved = m_db->save(Database::Atomic, {}, &error);
    if (!saved) {
        MessageBox::critical(this, tr("Database not saved"), error.toHtmlEscaped());
    }
    bool hasPassword = false;
    for (const auto& key : m_db->key()->keys()) {
        hasPassword |= key->uuid() == PasswordKey::UUID;
    }
    m_passwordEditWidget->setComponentAdded(hasPassword);
    setUpSecurityKey();
    return saved;
}

void DatabaseSettingsWidgetDatabaseKey::initialize()
{
    bool blocked = blockSignals(true);
    m_passwordEditWidget->setComponentAdded(false);
    m_keyFileEditWidget->setComponentAdded(false);
    m_yubiKeyEditWidget->setComponentAdded(false);
    blockSignals(blocked);
}

void DatabaseSettingsWidgetDatabaseKey::uninitialize()
{
}

bool DatabaseSettingsWidgetDatabaseKey::saveSettings()
{
    m_isDirty |= (m_passwordEditWidget->visiblePage() == KeyComponentWidget::Page::Edit);
    m_isDirty |= (m_keyFileEditWidget->visiblePage() == KeyComponentWidget::Page::Edit);
    m_isDirty |= (m_yubiKeyEditWidget->visiblePage() == KeyComponentWidget::Page::Edit);

    if (m_db->key() && !m_db->key()->isEmpty() && !m_isDirty) {
        // Key unchanged
        return true;
    }

    auto newKey = QSharedPointer<CompositeKey>::create();

    QSharedPointer<Key> oldPasswordKey;
    QSharedPointer<Key> oldFileKey;
    QSharedPointer<ChallengeResponseKey> oldChallengeResponse;

    for (const auto& key : m_db->key()->keys()) {
        if (key->uuid() == PasswordKey::UUID) {
            oldPasswordKey = key;
        } else if (key->uuid() == FileKey::UUID) {
            oldFileKey = key;
        }
    }

    for (const auto& key : m_db->key()->challengeResponseKeys()) {
        if (key->uuid() == ChallengeResponseKey::UUID) {
            oldChallengeResponse = key;
        }
    }

    // Show warning if database password has not been set
    if (m_passwordEditWidget->visiblePage() == KeyComponentWidget::Page::AddNew
        || (m_passwordEditWidget->visiblePage() == KeyComponentWidget::Page::Edit && m_passwordEditWidget->isEmpty())) {

        QScopedPointer<QMessageBox> msgBox(new QMessageBox(this));
        msgBox->setIcon(QMessageBox::Warning);
        msgBox->setWindowTitle(tr("No password set"));
        msgBox->setText(tr("WARNING! You have not set a password. Using a database without "
                           "a password is strongly discouraged!\n\n"
                           "Are you sure you want to continue without a password?"));
        auto btn = msgBox->addButton(tr("Continue without password"), QMessageBox::ButtonRole::AcceptRole);
        msgBox->addButton(QMessageBox::Cancel);
        msgBox->setDefaultButton(QMessageBox::Cancel);
        msgBox->layout()->setSizeConstraint(QLayout::SetMinimumSize);
        msgBox->exec();
        if (msgBox->clickedButton() != btn) {
            return false;
        }
    } else if (!addToCompositeKey(m_passwordEditWidget, newKey, oldPasswordKey)) {
        return false;
    }

    if (m_passwordEditWidget->visiblePage() == KeyComponentWidget::Page::Edit && !m_passwordEditWidget->isEmpty()) {
        // Prevent setting password with a quality less than the minimum required
        auto minQuality = qBound(0, config()->get(Config::Security_DatabasePasswordMinimumQuality).toInt(), 4);
        if (m_passwordEditWidget->getPasswordQuality() < static_cast<PasswordHealth::Quality>(minQuality)) {
            MessageBox::critical(this,
                                 tr("Weak password"),
                                 tr("The provided password does not meet the minimum quality requirement."),
                                 MessageBox::Ok,
                                 MessageBox::Ok);
            return false;
        }

        // Show warning if database password is weak or poor
        if (m_passwordEditWidget->getPasswordQuality() < PasswordHealth::Quality::Good) {
            auto dialogResult =
                MessageBox::warning(this,
                                    tr("Weak password"),
                                    tr("This is a weak password! For better protection of your secrets, "
                                       "you should choose a stronger password."),
                                    MessageBox::ContinueWithWeakPass | MessageBox::Cancel,
                                    MessageBox::Cancel);

            if (dialogResult == MessageBox::Cancel) {
                return false;
            }
        }
    }

    if (!addToCompositeKey(m_keyFileEditWidget, newKey, oldFileKey)) {
        return false;
    }

    if (!addToCompositeKey(m_yubiKeyEditWidget, newKey, oldChallengeResponse)) {
        return false;
    }

    if (newKey->keys().isEmpty() && newKey->challengeResponseKeys().isEmpty()) {
        MessageBox::critical(this,
                             tr("No encryption key added"),
                             tr("You must add at least one encryption key to secure your database!"),
                             MessageBox::Ok,
                             MessageBox::Ok);
        return false;
    }

    m_db->setKey(newKey, true, false, false);

    getQuickUnlock()->reset(m_db->publicUuid());

    emit editFinished(true);
    if (m_isDirty) {
        m_db->markAsModified();
    }

    // Reset fields
    initialize();

    return true;
}

void DatabaseSettingsWidgetDatabaseKey::discard()
{
    // Reset fields
    initialize();
    emit editFinished(false);
}

void DatabaseSettingsWidgetDatabaseKey::showAdditionalKeyOptions()
{
    setAdditionalKeyOptionsVisible(true);
}

void DatabaseSettingsWidgetDatabaseKey::setAdditionalKeyOptionsVisible(bool show)
{
    m_additionalKeyOptionsToggle->setVisible(!show);
    m_additionalKeyOptions->setVisible(show);
}

bool DatabaseSettingsWidgetDatabaseKey::addToCompositeKey(KeyComponentWidget* widget,
                                                          QSharedPointer<CompositeKey>& newKey,
                                                          QSharedPointer<Key>& oldKey)
{
    if (widget->visiblePage() == KeyComponentWidget::Edit) {
        QString error = tr("Unknown error");
        if (!widget->validate(error) || !widget->addToCompositeKey(newKey)) {
            MessageBox::critical(this, tr("Failed to change database credentials"), error, MessageBox::Ok);
            return false;
        }
    } else if (widget->visiblePage() == KeyComponentWidget::LeaveOrRemove) {
        Q_ASSERT(oldKey);
        newKey->addKey(oldKey);
    }
    return true;
}

bool DatabaseSettingsWidgetDatabaseKey::addToCompositeKey(KeyComponentWidget* widget,
                                                          QSharedPointer<CompositeKey>& newKey,
                                                          QSharedPointer<ChallengeResponseKey>& oldKey)
{
    if (widget->visiblePage() == KeyComponentWidget::Edit) {
        QString error = tr("Unknown error");
        if (!widget->validate(error) || !widget->addToCompositeKey(newKey)) {
            MessageBox::critical(this, tr("Failed to change database credentials"), error, MessageBox::Ok);
            return false;
        }
    } else if (widget->visiblePage() == KeyComponentWidget::LeaveOrRemove) {
        Q_ASSERT(oldKey);
        newKey->addChallengeResponseKey(oldKey);
    }
    return true;
}

void DatabaseSettingsWidgetDatabaseKey::markDirty()
{
    m_isDirty = true;
}
