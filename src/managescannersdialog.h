// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QDialog>

QT_FORWARD_DECLARE_CLASS(QListWidget)

namespace AVRunner {

class AVConfig;

/**
 * @brief Dialog to enable/disable and reorder scanners.
 *
 * Shown from Settings > Scanner verwalten…
 * Changes are applied immediately to AVConfig when OK is pressed.
 */
class ManageScannersDialog : public QDialog
{
    Q_OBJECT

public:
    explicit ManageScannersDialog(AVConfig &config, QWidget *parent = nullptr);

Q_SIGNALS:
    /// Emitted when the user accepts changes that require tab rebuild.
    void scannersChanged();

private:
    void moveSelected(int direction);
    void apply();

    AVConfig &m_config;
    QListWidget *m_list { nullptr };
};

} // namespace AVRunner
