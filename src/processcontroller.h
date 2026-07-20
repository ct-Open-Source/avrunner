// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QStringList>

#include "config/scannerprofile.h"
#include "filecountmonitor.h"
#include "outputparser.h"

#include <QHash>
#include <QObject>
#include <QProcess>
#include <QRegularExpression>
#include <QTimer>

namespace AVRunner {

/**
 * @brief Wraps QProcess for controlled execution of scanner subprocesses.
 *
 * Two run modes are supported:
 *   - Update  : runs the update binary (e.g. freshclam)
 *   - Scan    : runs the scan binary   (e.g. clamscan <path>)
 *
 * Optional monitor subprocess:
 *   If ScannerProfile::monitorBinary is set, a second QProcess is run
 *   repeatedly (every monitorIntervalMs) while the scan is in progress.
 *   Its stdout is parsed and emitted as synthetic progress lines.
 *   {session_id} in monitorArgs is replaced with the value extracted from
 *   the scan process's first stdout line via scanInfoPattern.
 *
 * Graceful termination:
 *   1. stopProcess() sends SIGTERM and starts a watchdog timer.
 *   2. If the process has not exited within terminateTimeoutMs, SIGKILL is sent.
 *
 * All stdout/stderr lines are forwarded through OutputParser and emitted via
 * newLine() / lineParsed().
 */
class ProcessController : public QObject
{
    Q_OBJECT

public:
    enum class RunMode { Update, Scan };
    Q_ENUM(RunMode)

    enum class State { Idle, Running, Stopping };
    Q_ENUM(State)

    explicit ProcessController(QObject *parent = nullptr);
    ~ProcessController() override;

    void setProfile(const ScannerProfile &profile);
    void setTerminateTimeoutMs(int ms);

    [[nodiscard]] State       state() const { return m_state; }
    [[nodiscard]] RunMode     runMode() const { return m_runMode; }
    [[nodiscard]] bool        isRunning() const { return m_state == State::Running; }
    [[nodiscard]] OutputParser *parser() { return &m_parser; }

    /// Pre-scan file count from find/filemon (0 if not counted).
    [[nodiscard]] qint64 fileCount() const { return m_fileCount; }

    /// Final file access count from avrunner-filemon (-1 if not available).
    [[nodiscard]] qint64 fileMonitorFinalCount() const { return m_fileMonitorFinalCount; }

    /// True when the (delayed) all-PIDs file monitor never started because
    /// the scan finished before its start delay elapsed — i.e. the access
    /// count is unavailable specifically because the scan was too short.
    [[nodiscard]] bool fileMonitorSkippedShortScan() const { return m_fileMonitorSkippedShortScan; }

    /// Exit code of the last finished process (-1 if not finished).
    [[nodiscard]] int lastExitCode() const { return m_lastExitCode; }

    /// Start the update subprocess.
    void startUpdate();

    /// Start a filesystem scan over one or more target paths.
    /// An empty list scans the default target from the profile.
    void startScan(const QStringList &targetPaths = {});

    /// Inject a pre-counted file count so startScan() skips its own counting.
    void setPreCountedFiles(qint64 count);

    /// Enable file access logging in the file monitor.
    void setLogFileAccess(bool enabled) { m_logFileAccess = enabled; }

    /// Provide a pointer to the running-scanner-PIDs map from the
    /// pipeline context.  When MonitorAllPids=true, the filemon
    /// helper is started with the *other* scanners' PIDs as
    /// exclude roots, so it doesn't count their file opens on a
    /// shared FUSE-proxy mount.
    void setPeerScannerPids(const QHash<QString, qint64> *peers)
    {
        m_peerScannerPids = peers;
    }

    /// Whether scanners run in parallel.  A MonitorAllPids profile only
    /// delays arming its fanotify mark (to gather peer PIDs to exclude)
    /// when this is true; in sequential mode the mark is armed without
    /// delay so short scans aren't under-counted.
    void setParallelScan(bool parallel) { m_parallelScan = parallel; }

    /// PID of the running scanner QProcess (0 if not running).
    [[nodiscard]] qint64 processId() const { return m_process.processId(); }

    /// PID that the filemon helper actually tracks for this scanner.
    /// For direct scanners this equals processId(); for ESET it's
    /// the odfeeder daemon PID; for WithSecure (MonitorAllPids=true)
    /// it's 0 because the helper counts all events.  Zero before the
    /// monitor has started or if the daemon-process pgrep failed.
    [[nodiscard]] qint64 monitoredPid() const { return m_monitoredPid; }

    /// Request a clean shutdown (SIGTERM -> timeout -> SIGKILL).
    void stopProcess();

Q_SIGNALS:
    void stateChanged(AVRunner::ProcessController::State newState);

    /// Emitted once the filemon helper has been started with its final
    /// --pid argument.  For direct scanners this fires immediately
    /// after startScan(); for ESET it fires after the odfeeder pgrep
    /// retry loop succeeds.  Consumers use this to register the PID
    /// in the pipeline context so other monitors can exclude it.
    void monitoredPidReady(qint64 pid);

    /// Emitted for each file accessed by the scanner (when logFileAccess is enabled).
    void fileAccessed(const QString &path);

    /// Raw text line received from the process (stdout or stderr).
    void newLine(const QString &line);

    /// Structured JSON parsed from a raw line.
    void lineParsed(const QString &rawLine, const QJsonObject &parsed);

    /// Emitted when the process finishes (regardless of exit code / crash).
    void processFinished(int exitCode, QProcess::ExitStatus exitStatus);

    /// Emitted with a human-readable status message (suitable for status bar).
    void statusMessage(const QString &message);

    /// Emitted periodically with the live file-open count from the file monitor.
    /// @param scannedCount  Files opened by the scanner so far (from fanotify).
    ///                      -1 means "only update total, don't touch scanned".
    /// @param totalCount    Total files to scan (from pre-scan count, 0 if unknown).
    void scanProgress(qint64 scannedCount, qint64 totalCount);

private Q_SLOTS:
    void onReadyReadStdout();
    void onReadyReadStderr();
    void onProcessFinished(int exitCode, QProcess::ExitStatus exitStatus);
    void onKillTimeout();
    void onErrorOccurred(QProcess::ProcessError error);
    void onMonitorTick();
    void onMonitorFinished();
    void onPostScanFinished();
    void onFileMonitorCount(qint64 count);
    void onFileMonitorError(const QString &message);

private:
    void startProcess(const QString &binary, const QStringList &args, RunMode mode);
    void startMonitor();
    void stopMonitor();
    void startFileMonitor();
    void startFileMonitorWithRetry(int attempt);
    void stopFileMonitor();
    void startPostScan();
    /// Returns true if a post-scan step beyond the current one has args.
    [[nodiscard]] bool hasNextPostScanStep() const;
    void startScanProcess(); ///< Actually starts the scan after optional counting
    void processLine(const QString &line);
    void setState(State s);
    /// Send a signal to the running scanner.
    /// Non-elevated: direct ::kill on the QProcess child.
    /// Elevated: pkexec → avrunner-run-as-root → pkill -f <binary>,
    /// because pkexec/shell wrappers obscure the scanner's actual
    /// pid behind one or more fork() layers.
    /// Emits statusMessage at each step for diagnosis.
    bool signalScannerProcess(int signal);

    ScannerProfile  m_profile;
    OutputParser    m_parser;
    QProcess        m_process;
    QTimer          m_killTimer;
    State           m_state   { State::Idle };
    RunMode         m_runMode { RunMode::Scan };
    int             m_terminateTimeoutMs { 5000 };

    // ── Monitor (optional) ────────────────────────────────────────────────
    QTimer          m_monitorTimer;
    QProcess        m_monitorProcess;
    QString         m_sessionId;       ///< Extracted from scan stdout via scanInfoPattern
    QString         m_logName;         ///< Extracted from scan stdout via scanInfoPattern
    bool            m_scanInfoSeen { false }; ///< True once session_id has been extracted
    int             m_monitorScanned  { -1 };  ///< Last ProgressCount from monitor poll
    int             m_monitorDetected { -1 };  ///< Last DetectedCount from monitor poll

    // ── Post-scan (optional) ──────────────────────────────────────────────
    QProcess        m_postScanProcess;
    int             m_postScanStep { 0 }; ///< 0=not started, 1/2/3=step number
    int             m_lastExitCode { 0 }; ///< Saved exit code for deferred processFinished emit

    // ── File count (injected by pipeline) ─────────────────────────────────
    QStringList     m_pendingScanArgs;   ///< Saved scan args for startScanProcess
    qint64          m_fileCount { 0 };   ///< Authoritative pre-scan file count:
                                         ///< reported as preCountFiles and used
                                         ///< as the coverage denominator.
    qint64          m_progressTotal { 0 }; ///< Progress-bar total only; may be
                                         ///< inflated past m_fileCount for head-
                                         ///< room. Never fed back as preCount.
    bool            m_preCounted { false }; ///< True if count was injected externally

    // ── Live file counter (fanotify via avrunner-filemon) ─────────────────
    FileCountMonitor m_fileMonitor;
    QStringList      m_scanTargetPaths; ///< Saved for file monitor mount path
    bool             m_logFileAccess { false }; ///< Log individual file paths
    qint64           m_fileMonitorFinalCount { -1 }; ///< Final count from filemon
    bool             m_fileMonitorSkippedShortScan { false }; ///< Delayed monitor never started (scan too short)

    /// PID that the filemon helper actually tracks (see monitoredPid()).
    qint64           m_monitoredPid { 0 };

    /// Pointer into the pipeline context's running-scanner-PIDs map.
    /// nullptr when running outside a pipeline (e.g. unit tests).
    const QHash<QString, qint64> *m_peerScannerPids { nullptr };
    bool                          m_parallelScan { false };
};

} // namespace AVRunner
