// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QObject>
#include <QProcess>
#include <QList>
#include <QString>
#include <QStringList>

namespace AVRunner {

/**
 * @brief Monitors file-open events from a scanner subprocess via avrunner-filemon.
 *
 * Launches the avrunner-filemon helper (which uses fanotify to count file opens
 * by a specific PID on a mount point) and emits periodic count updates.
 *
 * Usage:
 *   1. Call start() with the scanner PID and mount path after the scan process
 *      has been launched.
 *   2. Connect to filesCounted() for periodic updates.
 *   3. The monitor stops automatically when the scanner exits, or call stop().
 *
 * If the helper binary is not found or lacks CAP_SYS_ADMIN, the monitor
 * silently fails — the scan proceeds without a file counter.
 */
class FileCountMonitor : public QObject
{
    Q_OBJECT

public:
    explicit FileCountMonitor(QObject *parent = nullptr);
    ~FileCountMonitor() override;

    /**
     * @brief Start monitoring file opens by the given PID across the given paths.
     *
     * One fanotify mark is added per path, so a multi-target scan (one
     * FUSE proxy mount per target) is fully covered — not just its first
     * mount.
     *
     * @param scannerPid  PID of the scanner process to track
     * @param mountPaths  Mount points or directories being scanned
     * @param intervalMs  Reporting interval in milliseconds (default 1000)
     */
    void start(qint64 scannerPid, const QStringList &mountPaths, int intervalMs = 1000);

    /// Enable file path logging.  When set, FILE <path> lines from
    /// the helper are collected and emitted via fileAccessed().
    /// Must be called before start().
    void setLogFiles(bool enabled) { m_logFiles = enabled; }

    /// Enable process tree tracking (monitor PID and all descendants).
    void setPidTree(bool enabled) { m_pidTree = enabled; }

    /// Set a list of PIDs (and their descendants) to *exclude* from
    /// counting.  Useful when the scanner is being monitored via
    /// scannerPid == 0 (count all events on a mount) but other
    /// scanners share the same mount and would otherwise inflate
    /// the count.  Must be called before start().
    void setExcludePids(const QList<qint64> &pids) { m_excludePids = pids; }

    /// Stop the monitor.  Safe to call even if not running.
    void stop();

    /// Returns true if the helper process is currently running.
    [[nodiscard]] bool isRunning() const;

    /// Returns the last known file count.
    [[nodiscard]] qint64 count() const { return m_count; }

Q_SIGNALS:
    /// Emitted periodically with the current file-open count.
    void filesCounted(qint64 count);

    /// Emitted when the monitor finishes (helper exited or was stopped).
    /// @param finalCount  The final file-open count.
    void finished(qint64 finalCount);

    /// Emitted when the helper could not start (binary missing, no capability, etc.).
    void errorOccurred(const QString &message);

    /// Emitted for each file access when logFiles mode is enabled.
    void fileAccessed(const QString &path);

    /// Emitted when the fanotify queue overflowed — events were lost.
    /// @param overflowCount  Number of overflow events detected.
    void queueOverflow(qint64 overflowCount);

private Q_SLOTS:
    void onReadyRead();
    void onFinished(int exitCode, QProcess::ExitStatus exitStatus);
    void onError(QProcess::ProcessError error);

private:
    /// Locate the helper binary.  Searches next to the application binary
    /// first, then falls back to PATH.
    [[nodiscard]] static QString findHelper();

    QProcess m_process;
    qint64   m_count { 0 };
    bool     m_logFiles { false };
    bool     m_pidTree  { false };
    QList<qint64> m_excludePids;
};

} // namespace AVRunner
