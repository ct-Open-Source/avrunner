// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "config/scannerprofile.h"

#include <QObject>

namespace AVRunner {

/**
 * @brief Runs a one-shot health check for a scanner at startup.
 *
 * Three stages (each optional, each may be skipped if not configured):
 *   1. Binary-exists check  (synchronous)
 *   2. Licence/service check (asynchronous subprocess)
 *   3. EICAR probe scan      (asynchronous subprocess)
 *
 * Emits finished() when all stages are done.
 */
class HealthChecker : public QObject
{
    Q_OBJECT

public:
    enum class Status {
        Pending,         ///< Check has not run yet
        Healthy,         ///< All checks passed
        NoBinary,        ///< Scan binary not found / not executable
        LicenceFailed,   ///< Licence/service check failed
        EicarFailed,     ///< EICAR probe did not detect the test file
    };

    explicit HealthChecker(const ScannerProfile &profile, QObject *parent = nullptr);

    void start();

    [[nodiscard]] Status status() const { return m_status; }
    [[nodiscard]] QString statusMessage() const { return m_statusMessage; }

Q_SIGNALS:
    void finished(AVRunner::HealthChecker::Status status);

private:
    void runLicenceCheck();
    /// Retry a transiently-failed licence check (the status daemon is often
    /// briefly unavailable during/right after an update), or, once attempts
    /// are exhausted, fail with a concise message (@p rawOutput is logged,
    /// not shown, to avoid dumping raw JSON at the user).
    void retryOrFailLicence(const QString &reason, const QString &rawOutput);
    void runEicarProbe();
    void complete(Status status, const QString &message);

    ScannerProfile m_profile;
    Status m_status { Status::Pending };
    QString m_statusMessage;
    QString m_eicarDir;  ///< Temp dir holding the EICAR file
    int m_licenceAttempt { 0 };  ///< 0-based licence-check attempt counter
};

} // namespace AVRunner
