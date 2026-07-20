// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "mountmanager.h"

#include <QDialog>

QT_FORWARD_DECLARE_CLASS(QDialogButtonBox)
QT_FORWARD_DECLARE_CLASS(QLabel)
QT_FORWARD_DECLARE_CLASS(QLineEdit)

namespace AVRunner {

/**
 * @brief Dialog that asks the user for a BitLocker recovery key or password.
 *
 * Layout:
 *
 *   ┌─────────────────────────────────────────────────────────────────┐
 *   │  🔒  BitLocker Encryption Detected                              │
 *   │                                                                 │
 *   │  Partition:  Data  (/dev/sdb2)   238 GiB                       │
 *   │                                                                 │
 *   │  This partition is encrypted with BitLocker.  Enter the         │
 *   │  48-digit recovery key or the BitLocker password to mount it    │
 *   │  read-only for virus scanning.                                  │
 *   │                                                                 │
 *   │  Key / Password:  [•••••••••••••••••••••••••••••••]  [👁 Show]  │
 *   │                                                                 │
 *   │  ℹ Don't have the key?                                          │
 *   │    [Open Microsoft Account Recovery Keys page in browser]       │
 *   │                                                                 │
 *   │                              [Unlock & Mount]  [Skip]  [Cancel] │
 *   └─────────────────────────────────────────────────────────────────┘
 *
 * Input mode is auto-detected:
 *   - Purely numeric input (digits + hyphens) → recovery key mode:
 *     auto-formats as XXXXXX-XXXXXX-…, validates 48 digits, Unlock
 *     enabled only when valid.
 *   - Any non-numeric character → password mode: Unlock enabled for
 *     any non-empty input, no formatting applied.
 *
 * "Skip" rejects with a skip result so the caller can continue with
 *  other partitions without treating it as a hard cancellation.
 *
 * The Microsoft recovery-key URL is opened by QDesktopServices::openUrl()
 * so the default browser is used without any extra dependency.
 */
class BitLockerDialog : public QDialog
{
    Q_OBJECT

public:
    enum class Result {
        Unlock, ///< User confirmed with a non-empty key
        Skip,   ///< User chose to skip this partition
        Cancel, ///< User cancelled the whole operation
    };

    explicit BitLockerDialog(const WindowsPartition &partition,
                             QWidget *parent = nullptr,
                             const QString &prefillKey = {});

    /// The recovery key the user entered (only meaningful when result == Unlock).
    [[nodiscard]] QString recoveryKey() const;

    /// Fine-grained result beyond accept/reject.
    [[nodiscard]] Result dialogResult() const { return m_result; }

private Q_SLOTS:
    void onUnlock();
    void onSkip();
    void onOpenMicrosoftPage();
    void onKeyTextChanged(const QString &text);
    void onToggleVisibility();

private:
    void setupUi(const WindowsPartition &partition, const QString &prefillKey);

    QLineEdit       *m_keyEdit    { nullptr };
    QDialogButtonBox *m_buttons   { nullptr };
    Result           m_result     { Result::Cancel };
};

} // namespace AVRunner
