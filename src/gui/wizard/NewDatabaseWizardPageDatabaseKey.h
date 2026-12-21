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

#ifndef KEEPASSXC_NEWDATABASEWIZARDPAGEDATABASEKEY_H
#define KEEPASSXC_NEWDATABASEWIZARDPAGEDATABASEKEY_H

#include "NewDatabaseWizardPage.h"

#include "core/DeviceStorage.h"

class QRadioButton;

/**
 * The credentials page.  With a security key whose store can keep a key
 * file connected (`devices`), it first asks how the vault will be unlocked
 * (yb spec 0056 S3): by that security key (Done makes the vault's key file,
 * with its recovery copy; no master password) or by a master password (the
 * usual credentials, below).
 */
class NewDatabaseWizardPageDatabaseKey : public NewDatabaseWizardPage
{
    Q_OBJECT

public:
    explicit NewDatabaseWizardPageDatabaseKey(const QList<DeviceStorage::Device>& devices = {},
                                              QWidget* parent = nullptr);
    Q_DISABLE_COPY(NewDatabaseWizardPageDatabaseKey);
    ~NewDatabaseWizardPageDatabaseKey() override;

    bool validatePage() override;

    /// The security key chosen (`<family>/<serial>`), or empty: a master
    /// password.
    QString securityKey() const;
    /// The vault's key file, made when the page was validated with a
    /// security key chosen; the page keeps no copy.
    QByteArray takeKeyFile();

private:
    QList<DeviceStorage::Device> m_devices;
    QList<QRadioButton*> m_deviceButtons;
    QByteArray m_keyFile;
};

#endif // KEEPASSXC_NEWDATABASEWIZARDPAGEDATABASEKEY_H
