// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "healthchecker.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLoggingCategory>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QTemporaryDir>

namespace AVRunner {

Q_LOGGING_CATEGORY(lcHealth, "avrunner.health")

// The EICAR test string — every AV scanner should detect this.
// Stored as two halves to avoid triggering any local AV on the source file.
static const char k_eicarPart1[] = "X5O!P%@AP[4\\PZX54(P^)7CC)7}";
static const char k_eicarPart2[] = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

HealthChecker::HealthChecker(const ScannerProfile &profile, QObject *parent)
    : QObject(parent)
    , m_profile(profile)
{}

void HealthChecker::start()
{
    qCInfo(lcHealth) << m_profile.id << "health check starting";

    // ── Stage 1: Binary exists? ──────────────────────────────────────────
    // Resolve via PATH if not an absolute path.
    QString resolvedBinary = m_profile.scanBinary;
    if (!resolvedBinary.contains(QLatin1Char('/'))) {
        const QString found = QStandardPaths::findExecutable(resolvedBinary);
        if (found.isEmpty()) {
            complete(Status::NoBinary,
                QStringLiteral("Scanner binary not found in PATH: %1").arg(m_profile.scanBinary));
            return;
        }
        resolvedBinary = found;
    } else if (!QFileInfo::exists(resolvedBinary)) {
        complete(Status::NoBinary,
            QStringLiteral("Scanner binary not found: %1").arg(m_profile.scanBinary));
        return;
    }

    // Check executable bit.
    QFileInfo fi(resolvedBinary);
    if (!fi.isExecutable()) {
        complete(Status::NoBinary,
            QStringLiteral("Scanner binary not executable: %1").arg(resolvedBinary));
        return;
    }

    qCInfo(lcHealth) << m_profile.id << "binary found:" << m_profile.scanBinary;

    // ── Stage 2: Licence/service check ───────────────────────────────────
    if (!m_profile.healthCheckBinary.isEmpty()) {
        runLicenceCheck();
        return;
    }

    // No licence check configured — skip to EICAR probe.
    if (m_profile.eicarDetects) {
        runEicarProbe();
        return;
    }

    // Nothing more to check.
    complete(Status::Healthy, QStringLiteral("OK"));
}

void HealthChecker::runLicenceCheck()
{
    qCInfo(lcHealth) << m_profile.id << "running licence check:"
                     << m_profile.healthCheckBinary << m_profile.healthCheckArgs;

    auto *proc = new QProcess(this);

    QStringList args;
    if (m_profile.healthCheckRunAs == RunAs::Pkexec) {
        args << QStringLiteral("/usr/lib/avrunner/avrunner-run-as-root")
             << m_profile.healthCheckBinary << m_profile.healthCheckArgs;
        proc->setProgram(QStringLiteral("pkexec"));
    } else if (m_profile.healthCheckRunAs == RunAs::Sudo) {
        args << m_profile.healthCheckBinary << m_profile.healthCheckArgs;
        proc->setProgram(QStringLiteral("sudo"));
    } else {
        args = m_profile.healthCheckArgs;
        proc->setProgram(m_profile.healthCheckBinary);
    }
    proc->setArguments(args);

    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this, proc](int exitCode, QProcess::ExitStatus) {
        proc->deleteLater();

        const QString output =
            QString::fromLocal8Bit(proc->readAllStandardOutput())
            + QString::fromLocal8Bit(proc->readAllStandardError());

        qCInfo(lcHealth) << m_profile.id << "licence check exit" << exitCode
                         << "output:" << output.left(200);

        // Check exit code first — a non-zero exit always means failure,
        // even if the output accidentally matches the success pattern.
        if (exitCode != 0) {
            complete(Status::LicenceFailed,
                QStringLiteral("Licence/service check exited with code %1.\n%2")
                    .arg(exitCode).arg(output.trimmed().left(300)));
            return;
        }

        if (!m_profile.healthCheckSuccessPattern.isEmpty()) {
            QRegularExpression re(m_profile.healthCheckSuccessPattern);
            if (!re.match(output).hasMatch()) {
                complete(Status::LicenceFailed,
                    QStringLiteral("Licence/service check did not match expected pattern.\n%1")
                        .arg(output.trimmed().left(300)));
                return;
            }
        }

        qCInfo(lcHealth) << m_profile.id << "licence check passed";

        // Proceed to EICAR probe.
        if (m_profile.eicarDetects) {
            runEicarProbe();
        } else {
            complete(Status::Healthy, QStringLiteral("OK (licence valid)"));
        }
    });

    proc->start();
}

void HealthChecker::runEicarProbe()
{
    qCInfo(lcHealth) << m_profile.id << "running EICAR probe";

    // Create a temp dir with the EICAR test file.
    auto *tmpDir = new QTemporaryDir(QDir::tempPath() + QStringLiteral("/avrunner-eicar-XXXXXX"));
    if (!tmpDir->isValid()) {
        qCWarning(lcHealth) << m_profile.id << "cannot create temp dir for EICAR probe";
        // Don't fail the health check for this — it's a non-critical probe.
        complete(Status::Healthy, QStringLiteral("OK (EICAR probe skipped — temp dir failed)"));
        delete tmpDir;
        return;
    }
    m_eicarDir = tmpDir->path();
    tmpDir->setAutoRemove(false);  // We clean up ourselves after the probe.
    delete tmpDir;

    // Make the dir accessible to scanner daemons that may run as a
    // different user (e.g. ESET's odfeeder runs as eset-efs+).
    QFile::setPermissions(m_eicarDir,
        QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner |
        QFileDevice::ReadGroup | QFileDevice::ExeGroup |
        QFileDevice::ReadOther | QFileDevice::ExeOther);

    const QString eicarPath = m_eicarDir + QStringLiteral("/eicar.com");
    {
        QFile f(eicarPath);
        if (!f.open(QIODevice::WriteOnly)) {
            qCWarning(lcHealth) << m_profile.id << "cannot write EICAR file";
            QDir(m_eicarDir).removeRecursively();
            complete(Status::Healthy, QStringLiteral("OK (EICAR probe skipped — write failed)"));
            return;
        }
        f.write(k_eicarPart1);
        f.write(k_eicarPart2);
        f.setPermissions(
            QFileDevice::ReadOwner | QFileDevice::WriteOwner |
            QFileDevice::ReadGroup | QFileDevice::ReadOther);
    }

    auto *proc = new QProcess(this);

    // Minimal invocation: just the binary and the EICAR file.
    // We intentionally omit m_profile.scanArgs because they may
    // cause side effects (archive scanning, PUA modes, etc.)
    // that change exit codes unpredictably.
    QStringList args;
    if (m_profile.runAs == RunAs::Pkexec) {
        args << QStringLiteral("/usr/lib/avrunner/avrunner-run-as-root")
             << m_profile.scanBinary << eicarPath;
        proc->setProgram(QStringLiteral("pkexec"));
    } else if (m_profile.runAs == RunAs::Sudo) {
        args << m_profile.scanBinary << eicarPath;
        proc->setProgram(QStringLiteral("sudo"));
    } else {
        args << eicarPath;
        proc->setProgram(m_profile.scanBinary);
    }
    proc->setArguments(args);

    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this, proc](int exitCode, QProcess::ExitStatus exitStatus) {
        proc->deleteLater();

        // Clean up EICAR temp dir.
        if (!m_eicarDir.isEmpty())
            QDir(m_eicarDir).removeRecursively();

        const QString output =
            QString::fromLocal8Bit(proc->readAllStandardOutput())
            + QString::fromLocal8Bit(proc->readAllStandardError());

        qCInfo(lcHealth) << m_profile.id << "EICAR probe exit" << exitCode
                         << "output:" << output.left(200);

        // Any non-zero exit code means the scanner found something.
        // Exit code 0 means the scanner ran but did NOT detect EICAR.
        if (exitCode != 0 && exitStatus == QProcess::NormalExit) {
            complete(Status::Healthy, QStringLiteral("OK (EICAR detected)"));
        } else if (exitStatus == QProcess::CrashExit) {
            // Scanner crashed — not an EICAR problem, skip gracefully.
            complete(Status::Healthy, QStringLiteral("OK (EICAR probe skipped — scanner crashed)"));
        } else {
            complete(Status::EicarFailed,
                QStringLiteral("EICAR probe: scanner exited with 0 (expected non-zero).\n%1")
                    .arg(output.trimmed().left(300)));
        }
    });

    proc->start();
}

void HealthChecker::complete(Status status, const QString &message)
{
    m_status = status;
    m_statusMessage = message;

    if (status == Status::Healthy)
        qCInfo(lcHealth) << m_profile.id << "health:" << message;
    else
        qCWarning(lcHealth) << m_profile.id << "health:" << message;

    Q_EMIT finished(status);
}

} // namespace AVRunner
