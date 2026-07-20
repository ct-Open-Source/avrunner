// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "filecountmonitor.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QStandardPaths>

#include <KLocalizedString>

namespace AVRunner {

static constexpr QLatin1String HELPER_NAME("avrunner-filemon");

FileCountMonitor::FileCountMonitor(QObject *parent)
    : QObject(parent)
{
    connect(&m_process, &QProcess::readyReadStandardOutput,
            this, &FileCountMonitor::onReadyRead);
    connect(&m_process,
            QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, &FileCountMonitor::onFinished);
    connect(&m_process, &QProcess::errorOccurred,
            this, &FileCountMonitor::onError);
}

FileCountMonitor::~FileCountMonitor()
{
    stop();
}

void FileCountMonitor::start(qint64 scannerPid, const QStringList &mountPaths,
                             int intervalMs)
{
    if (m_process.state() != QProcess::NotRunning)
        stop();

    m_count = 0;

    if (mountPaths.isEmpty()) {
        Q_EMIT errorOccurred(i18n("File monitor: no mount path given."));
        return;
    }

    const QString helper = findHelper();
    if (helper.isEmpty()) {
        Q_EMIT errorOccurred(i18n("Helper binary '%1' not found.", QString(HELPER_NAME)));
        return;
    }

    QStringList args;
    // One --mount per scan target: the helper adds a fanotify mark for
    // each, so every FUSE proxy mount of a multi-target scan is counted,
    // not just the first.
    for (const QString &mp : mountPaths)
        args << QStringLiteral("--mount") << mp;
    args << QStringLiteral("--pid")   << QString::number(scannerPid)
         << QStringLiteral("--interval") << QString::number(intervalMs);

    if (m_logFiles)
        args << QStringLiteral("--log-files");
    if (m_pidTree)
        args << QStringLiteral("--pid-tree");
    for (qint64 ex : m_excludePids) {
        if (ex > 0)
            args << QStringLiteral("--exclude-pid") << QString::number(ex);
    }

    m_process.setProgram(helper);
    m_process.setArguments(args);
    m_process.setProcessChannelMode(QProcess::SeparateChannels);
    m_process.start();
}

void FileCountMonitor::stop()
{
    if (m_process.state() == QProcess::NotRunning)
        return;

    m_process.terminate();
    if (!m_process.waitForFinished(35000)) {
        m_process.kill();
        m_process.waitForFinished(-1);
    }
}

bool FileCountMonitor::isRunning() const
{
    return m_process.state() != QProcess::NotRunning;
}

// ── private slots ────────────────────────────────────────────────────────────

void FileCountMonitor::onReadyRead()
{
    while (m_process.canReadLine()) {
        const QByteArray raw = m_process.readLine().trimmed();
        if (raw.isEmpty())
            continue;

        // Protocol:  "COUNT <n>"  or  "DONE <n>"  or  "ERROR <msg>"
        //            "OVERFLOW <n>" (fanotify queue overflowed)
        if (raw.startsWith("COUNT ") || raw.startsWith("DONE ")) {
            bool ok = false;
            const qint64 val = QByteArray(raw).mid(raw.indexOf(' ') + 1)
                                   .toLongLong(&ok);
            if (ok) {
                m_count = val;
                Q_EMIT filesCounted(m_count);
            }
        } else if (raw.startsWith("OVERFLOW ")) {
            bool ok = false;
            const qint64 val = QByteArray(raw).mid(9).toLongLong(&ok);
            if (ok)
                Q_EMIT queueOverflow(val);
        } else if (raw.startsWith("FILE ")) {
            Q_EMIT fileAccessed(QString::fromUtf8(raw.mid(5)));
        } else if (raw.startsWith("ERROR ")) {
            Q_EMIT errorOccurred(QString::fromUtf8(raw.mid(6)));
        }
    }
}

void FileCountMonitor::onFinished(int exitCode, QProcess::ExitStatus exitStatus)
{
    Q_UNUSED(exitStatus)
    // Drain any remaining output.
    onReadyRead();

    if (exitCode != 0 && m_count == 0) {
        // Helper exited with an error and never produced a count —
        // this typically means CAP_SYS_ADMIN was missing.
        Q_EMIT errorOccurred(
            i18n("File monitor exited with code %1 (missing CAP_SYS_ADMIN?)",
                 QString::number(exitCode)));
    }

    Q_EMIT finished(m_count);
}

void FileCountMonitor::onError(QProcess::ProcessError error)
{
    if (error == QProcess::FailedToStart) {
        Q_EMIT errorOccurred(
            i18n("Failed to start file monitor: %1", m_process.errorString()));
    }
}

// ── static helpers ───────────────────────────────────────────────────────────

QString FileCountMonitor::findHelper()
{
    // 1. Look next to our own binary (build tree and installed layout).
    const QString appDir = QCoreApplication::applicationDirPath();
    const QString local = appDir + QLatin1Char('/') + HELPER_NAME;
    if (QFileInfo::exists(local))
        return local;

    // 2. Look in libexec (typical install location for helper binaries).
    // KDE convention: <prefix>/libexec/<app_id>/
    const QString libexec = appDir + QStringLiteral("/../libexec/avrunner/")
                            + HELPER_NAME;
    if (QFileInfo::exists(libexec))
        return libexec;

    // 3. Fall back to PATH.
    return QStandardPaths::findExecutable(HELPER_NAME);
}

} // namespace AVRunner
