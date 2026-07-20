// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QDialog>

QT_FORWARD_DECLARE_CLASS(QCheckBox)
QT_FORWARD_DECLARE_CLASS(QComboBox)
QT_FORWARD_DECLARE_CLASS(QLineEdit)
QT_FORWARD_DECLARE_CLASS(QSpinBox)

namespace AVRunner {

class AVConfig;

/**
 * @brief Dialog for global scan options.
 *
 * Options:
 *   - ElevatedScan:  run all scanners via pkexec
 *   - VerboseLog:    enable per-file output for supported scanners
 *   - MaxFileSize:   skip files larger than N MiB
 *   - ScanArchives:  scan inside archives (ZIP, RAR, …)
 *   - DetectPUA:     detect Potentially Unwanted Applications / adware
 *
 * Each option shows which scanners it applies to, dynamically derived
 * from the configured scanner profiles.
 */
class ScanOptionsDialog : public QDialog
{
    Q_OBJECT

public:
    explicit ScanOptionsDialog(AVConfig &config, QWidget *parent = nullptr);

private Q_SLOTS:
    void onAccepted();

private:
    AVConfig   &m_config;
    QCheckBox  *m_elevatedScan  { nullptr };
    QCheckBox  *m_verboseLog    { nullptr };
    QSpinBox   *m_maxFileSize   { nullptr };
    QCheckBox  *m_scanArchives  { nullptr };
    QCheckBox  *m_detectPua     { nullptr };
    QCheckBox  *m_parallelScan  { nullptr };
    QCheckBox  *m_inhibitScreen { nullptr };
    QCheckBox  *m_showAllPartitions { nullptr };

    // FUSE filter tab
    QComboBox  *m_nsrlCombo       { nullptr };
    QCheckBox  *m_exposeAds       { nullptr };
    QComboBox  *m_adsFilterCombo  { nullptr };
    QLineEdit  *m_adsFilterExpr   { nullptr };
    QComboBox  *m_preFilterCombo  { nullptr };
    QLineEdit  *m_filterExpr      { nullptr };
};

} // namespace AVRunner
