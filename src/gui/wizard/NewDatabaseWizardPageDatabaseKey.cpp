/*
 *  Copyright (C) 2018 KeePassXC Team <team@keepassxc.org>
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

#include "NewDatabaseWizardPageDatabaseKey.h"
#include "ui_NewDatabaseWizardPage.h"

#include "core/Database.h"
#include "core/Metadata.h"
#include "gui/MessageBox.h"
#include "gui/dbsettings/DatabaseSettingsWidgetDatabaseKey.h"
#include "keys/CompositeKey.h"

#include <QButtonGroup>
#include <QLabel>
#include <QRadioButton>
#include <QVBoxLayout>

NewDatabaseWizardPageDatabaseKey::NewDatabaseWizardPageDatabaseKey(const QList<DeviceStorage::Device>& devices,
                                                                   QWidget* parent)
    : NewDatabaseWizardPage(parent)
    , m_devices(devices)
{
    setTitle(tr("Database Credentials"));
    setSubTitle(tr("A set of credentials known only to you that protects your database."));

    auto* credentials = new DatabaseSettingsWidgetDatabaseKey();
    if (m_devices.isEmpty()) {
        setPageWidget(credentials);
        return;
    }

    // How the vault will be unlocked, above the usual credentials (yb spec
    // 0056 S3).
    auto* content = new QWidget();
    auto* layout = new QVBoxLayout(content);
    layout->addWidget(new QLabel(tr("How will this vault be unlocked?"), content));
    auto* group = new QButtonGroup(content);
    for (const auto& device : m_devices) {
        auto* button = new QRadioButton(tr("With %1").arg(device.name()), content);
        group->addButton(button);
        layout->addWidget(button);
        m_deviceButtons << button;
    }
    auto* explanation = new QLabel(tr("Opened with the FIDO2 PIN and a touch: a key file kept on the security key "
                                      "replaces the master password.  You keep a recovery copy of the key file."),
                                   content);
    explanation->setWordWrap(true);
    explanation->setContentsMargins(24, 0, 0, 8);
    layout->addWidget(explanation);
    auto* password = new QRadioButton(tr("With a master password"), content);
    group->addButton(password);
    layout->addWidget(password);
    layout->addWidget(credentials);
    layout->addStretch();

    m_pageWidget = credentials;
    m_ui->pageContent->setWidget(content);

    connect(password, &QRadioButton::toggled, credentials, &QWidget::setEnabled);
    m_deviceButtons.first()->setChecked(true);
    credentials->setEnabled(false);
}

NewDatabaseWizardPageDatabaseKey::~NewDatabaseWizardPageDatabaseKey()
{
    m_keyFile.fill('\0');
}

bool NewDatabaseWizardPageDatabaseKey::validatePage()
{
    if (securityKey().isEmpty()) {
        return NewDatabaseWizardPage::validatePage();
    }

    // The vault's key file, made now, with its recovery copy; it is stored
    // on the security key, before the vault, at the first save (yb spec 0056
    // S3).
    auto vault = DeviceStorage::vaultName(m_db->metadata()->name());
    if (vault.isEmpty()) {
        vault = DeviceStorage::vaultName(tr("Passwords"));
    }
    m_keyFile.fill('\0');
    QString error;
    const auto key = DeviceStorage::instance()->makeKeyFile(vault, &m_keyFile, &error);
    if (!key) {
        MessageBox::warning(this, tr("No key file"), error, MessageBox::Ok, MessageBox::Ok);
        return false;
    }
    m_db->setKey(key);
    m_pageWidget->uninitialize();
    return true;
}

QString NewDatabaseWizardPageDatabaseKey::securityKey() const
{
    for (int i = 0; i < m_deviceButtons.size(); ++i) {
        if (m_deviceButtons.at(i)->isChecked()) {
            return m_devices.at(i).id();
        }
    }
    return {};
}

QByteArray NewDatabaseWizardPageDatabaseKey::takeKeyFile()
{
    auto keyFile = m_keyFile;
    m_keyFile.fill('\0');
    m_keyFile.clear();
    return keyFile;
}
