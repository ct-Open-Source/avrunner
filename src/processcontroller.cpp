// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "processcontroller.h"
#include "scanargs.h"

#include <cerrno>
#include <cstring>
#include <signal.h>

#include <QCoreApplication>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>
#include <QLoggingCategory>
#include <QProcessEnvironment>
#include <QRegularExpression>

#include <KLocalizedString>

namespace AVRunner {

Q_LOGGING_CATEGORY(lcProc, "avrunner.processcontroller")

// ── helpers ──────────────────────────────────────────────────────────────────

/**
 * Emulate terminal carriage-return semantics for a raw line read from
 * QProcess.  Some scanners (e.g. IKARUS t3scan) use bare CR (\r) without
 * LF to animate a progress indicator.  QProcess::readLine() splits only on
 * LF, so the delivered buffer may contain embedded CRs:
 *
 *   "shortname1\r          \rshortname2\r          \r/full/path …\r\n"
 *
 * A real terminal would only show the text after the *last* CR.  This
 * helper approximates that by splitting on \r and returning the last
 * non-empty, trimmed segment.  For output that never contains bare CRs
 * this is a no-op.
 *
 * Note: the very last CR-progress frame before a bare \n survives this
 * resolution (it looks like a normal CRLF line).  Scanners that need
 * this suppressed should set SuppressUnmatched=true in their parser
 * profile so that unrecognised lines are hidden from the activity log.
 */
static QString resolveCarriageReturn(const QByteArray &raw)
{
    if (raw.contains('\r')) {
        const QList<QByteArray> segments = raw.split('\r');
        for (int i = segments.size() - 1; i >= 0; --i) {
            const QByteArray s = segments.at(i).trimmed();
            if (!s.isEmpty())
                return QString::fromLocal8Bit(s);
        }
        return {};
    }
    return QString::fromLocal8Bit(raw).trimmed();
}

ProcessController::ProcessController(QObject *parent)
    : QObject(parent)
{
    // Wire up QProcess signals.
    connect(&m_process, &QProcess::readyReadStandardOutput,
            this, &ProcessController::onReadyReadStdout);
    connect(&m_process, &QProcess::readyReadStandardError,
            this, &ProcessController::onReadyReadStderr);
    connect(&m_process,
            QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, &ProcessController::onProcessFinished);
    connect(&m_process, &QProcess::errorOccurred,
            this, &ProcessController::onErrorOccurred);

    // Kill watchdog: single-shot, fires only if stop() doesn't work in time.
    m_killTimer.setSingleShot(true);
    connect(&m_killTimer, &QTimer::timeout,
            this, &ProcessController::onKillTimeout);

    // Monitor timer: fires repeatedly to poll the monitor binary.
    m_monitorTimer.setSingleShot(false);
    connect(&m_monitorTimer, &QTimer::timeout,
            this, &ProcessController::onMonitorTick);

    // Monitor process: one-shot per tick, restarted by the timer.
    connect(&m_monitorProcess,
            QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, &ProcessController::onMonitorFinished);

    // Post-scan process: runs lslog after scan completes.
    connect(&m_postScanProcess,
            QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, &ProcessController::onPostScanFinished);
    connect(&m_postScanProcess, &QProcess::errorOccurred,
            this, [this](QProcess::ProcessError err) {
                Q_EMIT statusMessage(i18n("Post-scan process failed: %1",
                                          m_postScanProcess.errorString()));
                if (err == QProcess::FailedToStart) {
                    // The post-scan binary could not be started at all.
                    // Transition to Idle so the UI does not hang.
                    setState(State::Idle);
                    Q_EMIT processFinished(m_lastExitCode, QProcess::NormalExit);
                }
            });

    // File monitor: fanotify-based live file counter.
    connect(&m_fileMonitor, &FileCountMonitor::filesCounted,
            this, &ProcessController::onFileMonitorCount);
    connect(&m_fileMonitor, &FileCountMonitor::errorOccurred,
            this, &ProcessController::onFileMonitorError);
    connect(&m_fileMonitor, &FileCountMonitor::fileAccessed,
            this, &ProcessController::fileAccessed);
    connect(&m_fileMonitor, &FileCountMonitor::finished,
            this, [this](qint64 finalCount) {
                m_fileMonitorFinalCount = finalCount;
                if (finalCount > 0)
                    Q_EMIT statusMessage(
                        i18n("File monitor: %1 file accesses observed.",
                             QLocale().toString(finalCount)));
            });
    connect(&m_fileMonitor, &FileCountMonitor::queueOverflow,
            this, [this](qint64 overflowCount) {
                if (overflowCount > 0)
                    Q_EMIT statusMessage(
                        i18n("WARNING: fanotify queue overflowed %1 time(s) — "
                             "file access count may be inaccurate.",
                             QString::number(overflowCount)));
                else
                    Q_EMIT statusMessage(
                        i18n("File monitor: no fanotify queue overflow detected."));
            });

    // Forward parser output.
    connect(&m_parser, &OutputParser::lineParsed,
            this, &ProcessController::lineParsed);
}

ProcessController::~ProcessController()
{
    // Teardown re-entrancy guard.  This object is a value member of ScanSession,
    // which is a value member of ScannerTab (a widget): when the main window's
    // widget tree is destroyed, ~ProcessController runs and force-kills any
    // child process that is still alive — e.g. a hung update (atlantctl) the
    // user quit through.  The kill()+waitForFinished() below would otherwise let
    // QProcess emit finished() *right now*, re-entering onProcessFinished() /
    // onMonitorFinished() / onPostScanFinished() while our collaborators (the
    // parser's consumers, ScanSession, and the downstream widgets our signals
    // reach) are already partway through destruction.  That re-entrancy crashed
    // AVRunner with a jump through a stale pointer when the user quit mid-update.
    // We are tearing down, so no finished/readyRead/error handling is wanted any
    // more: silence the process (and file-monitor) signals before killing.
    // waitForFinished() still reaps the process; blockSignals() only suppresses
    // Qt signal emission, not the OS-level wait.
    m_process.blockSignals(true);
    m_monitorProcess.blockSignals(true);
    m_postScanProcess.blockSignals(true);
    m_fileMonitor.blockSignals(true);

    // Stop timer first so no new monitor poll is triggered during teardown.
    m_monitorTimer.stop();
    m_fileMonitor.stop();

    // Kill and wait for all subprocesses unconditionally.
    // QProcess::kill() is safe to call even if the process is not running.
    // Use a finite timeout to avoid blocking shutdown indefinitely
    // (e.g. if a pkexec-elevated process became orphaned).
    m_monitorProcess.kill();
    m_monitorProcess.waitForFinished(3000);

    m_postScanProcess.kill();
    m_postScanProcess.waitForFinished(3000);

    m_process.kill();
    m_process.waitForFinished(3000);
}

void ProcessController::setProfile(const ScannerProfile &profile)
{
    m_profile = profile;
    m_sessionId.clear();
    m_scanInfoSeen = false;
    // TODO: load parser profile from config – caller does this via parser().
}

void ProcessController::setTerminateTimeoutMs(int ms)
{
    m_terminateTimeoutMs = ms;
}

// ── public slots ──────────────────────────────────────────────────────────────

void ProcessController::startUpdate()
{
    if (m_state != State::Idle) {
        Q_EMIT statusMessage(i18n("Cannot start: a process is already running."));
        return;
    }
    if (m_profile.updateBinary.isEmpty()) {
        Q_EMIT statusMessage(i18n("No update binary configured for %1.",
                                  m_profile.displayName));
        return;
    }
    startProcess(m_profile.updateBinary, m_profile.updateArgs, RunMode::Update);
}

void ProcessController::startScan(const QStringList &targetPaths)
{
    if (m_state != State::Idle) {
        Q_EMIT statusMessage(i18n("Cannot start: a process is already running."));
        return;
    }
    if (m_profile.scanBinary.isEmpty()) {
        Q_EMIT statusMessage(i18n("No scan binary configured for %1.",
                                  m_profile.displayName));
        return;
    }

    // Build final scan args.  composeScanArgs() either appends the target
    // paths (classic, positional-path scanners) or substitutes them into a
    // "{target}" placeholder (flag-value-path scanners like THOR), so that
    // option flags appended after the path flag are not mistaken for the
    // path.
    m_scanTargetPaths = targetPaths;
    m_pendingScanArgs = composeScanArgs(m_profile.scanArgs, targetPaths);

    m_monitorScanned  = -1;
    m_monitorDetected = -1;
    // Fresh per scan: a stale value must not leak into a later (e.g. short)
    // run where the monitor produces no new count.
    m_fileMonitorFinalCount       = -1;
    m_fileMonitorSkippedShortScan = false;

    // Set the progress bar to the pre-counted total (drives 0…fileCount
    // ticking during the scan).  The corresponding 'X files (pre-counted)'
    // activity-log line used to be emitted here too, but it duplicates
    // what FileCountJob already wrote into the activity log a moment
    // earlier — readers reach the scan-start point and see the same
    // number twice in two consecutive lines.  Drop the duplicate; the
    // scanProgress signal still fires to set up the progress bar.
    if (m_preCounted && m_fileCount > 0) {
        Q_EMIT scanProgress(0, m_progressTotal);
        m_preCounted = false;
    }
    startScanProcess();
}

void ProcessController::setPreCountedFiles(qint64 count)
{
    m_fileCount     = count;
    m_progressTotal = count;
    m_preCounted    = true;
}

void ProcessController::startScanProcess()
{
    // ── Optional pre-scan configuration steps ────────────────────────────
    if (!m_profile.preScanBinary.isEmpty()) {
        Q_EMIT statusMessage(i18n("Configuring scanner options…"));

        // Collect all non-empty pre-scan argument sets.
        QList<QStringList> steps;
        if (!m_profile.preScanArgs.isEmpty())
            steps << m_profile.preScanArgs;
        if (!m_profile.preScanArgs2.isEmpty())
            steps << m_profile.preScanArgs2;
        if (!m_profile.preScanArgs3.isEmpty())
            steps << m_profile.preScanArgs3;

        for (const QStringList &stepArgs : steps) {
            QString binary = m_profile.preScanBinary;
            QStringList args = stepArgs;

            // Privilege escalation for pre-scan.
            if (m_profile.preScanRunAs == RunAs::Pkexec) {
                args.prepend(binary);
                args.prepend(
                    QStringLiteral("/usr/lib/avrunner/avrunner-run-as-root"));
                binary = QStringLiteral("pkexec");
            } else if (m_profile.preScanRunAs == RunAs::Sudo) {
                args.prepend(binary);
                binary = QStringLiteral("sudo");
            }

            QProcess preScan;
            qInfo().noquote() << "Pre-scan:" << binary << args.join(QLatin1Char(' '));
            preScan.start(binary, args);
            preScan.waitForFinished(15000);

            if (preScan.exitCode() != 0) {
                const QString err =
                    QString::fromLocal8Bit(preScan.readAllStandardError()).trimmed();
                Q_EMIT statusMessage(
                    i18n("Pre-scan configuration failed (exit code %1): %2",
                         QString::number(preScan.exitCode()),
                         err.isEmpty() ? preScan.errorString() : err));
                // Do not abort — remaining steps and scan may still work.
            }
        }
    }

    startProcess(m_profile.scanBinary, m_pendingScanArgs, RunMode::Scan);
}

// ── Phase 1 finished ─────────────────────────────────────────────────────

// Send a signal to the running scanner.
//
// Non-elevated scans: ::kill(pid, signal) on m_process's child pid.
// Direct, fast, no shell-out.
//
// Elevated scans (RunAs=Pkexec/Sudo): m_process's pid is NOT
// reliably the scanner's pid.  pkexec/polkit may double-fork
// during its auth handshake, and avrunner-run-as-root is a shell
// script (which the shell forks before exec'ing the target), so
// the actual scanner ends up several pid generations below
// m_process.processId() — sending a signal to that pid or to its
// process group hits ESRCH and reaches nothing.  Instead we shell
// out to pkexec → avrunner-run-as-root → pkill -f <ScanBinary>,
// which matches the scanner by its full command line and kills
// it as root regardless of how many fork/exec layers polkit and
// the wrapper interposed.
bool ProcessController::signalScannerProcess(int signal)
{
    const qint64 pid = m_process.processId();

    // Target the process for the *current run mode*: an update runs the update
    // binary under updateRunAs, a scan runs the scan binary under runAs.  Using
    // the scan pair unconditionally is why stopping a hung update used to do
    // nothing — the elevated pkill matched the scan binary, which wasn't even
    // running during an update.
    const bool    isUpdate = (m_runMode == RunMode::Update);
    const RunAs   runAs    = isUpdate ? m_profile.updateRunAs : m_profile.runAs;
    const QString binary   = isUpdate ? m_profile.updateBinary : m_profile.scanBinary;

    if (runAs == RunAs::None) {
        if (pid <= 0) {
            qCWarning(lcProc) << "signalScannerProcess: no process pid";
            return false;
        }
        if (::kill(static_cast<pid_t>(pid), signal) == 0) {
            qCDebug(lcProc) << "kill" << pid << "sig" << signal << "ok";
            return true;
        }
        qCWarning(lcProc).nospace()
            << "kill(" << pid << ", " << signal << ") failed: "
            << strerror(errno);
        return false;
    }

    if (binary.isEmpty()) {
        qCWarning(lcProc) << "signalScannerProcess: no binary path for run mode";
        return false;
    }

    // pkill -f matches the full command line.  For an update, append the update
    // args so the pattern is specific — e.g. "atlantctl update" and NOT a
    // concurrent "atlantctl status" health/date query that reuses the same
    // binary.  For a scan the binary path alone is unique (unchanged behaviour).
    QString pattern = binary;
    if (isUpdate && !m_profile.updateArgs.isEmpty())
        pattern += QLatin1Char(' ') + m_profile.updateArgs.join(QLatin1Char(' '));

    const QStringList args = {
        QStringLiteral("/usr/lib/avrunner/avrunner-run-as-root"),
        QStringLiteral("/usr/bin/pkill"),
        QStringLiteral("-") + QString::number(signal),
        QStringLiteral("-f"),
        pattern,
    };
    qCDebug(lcProc).noquote()
        << "elevated kill via:" << QStringLiteral("pkexec")
        << args.join(QLatin1Char(' '));
    const bool started = QProcess::startDetached(QStringLiteral("pkexec"), args);
    if (!started)
        qCWarning(lcProc) << "pkexec startDetached failed for elevated kill";
    return started;
}

void ProcessController::stopProcess()
{
    if (m_state != State::Running)
        return;

    stopMonitor();
    stopFileMonitor();
    setState(State::Stopping);

    Q_EMIT statusMessage(i18n("Sending SIGTERM to scanner…"));
    signalScannerProcess(SIGTERM);
    m_killTimer.start(m_terminateTimeoutMs);
}

// ── private slots ─────────────────────────────────────────────────────────────

void ProcessController::onReadyReadStdout()
{
    m_process.setReadChannel(QProcess::StandardOutput);
    while (m_process.canReadLine()) {
        const QString line = resolveCarriageReturn(m_process.readLine());

        // If scanInfoPattern is configured, suppress all stdout lines until
        // the session_id has been extracted. odscan prints the JSON info block
        // across multiple lines so we test every line until we get a match.
        if (!m_profile.scanInfoPattern.isEmpty() && !m_scanInfoSeen) {
            const QRegularExpression re(m_profile.scanInfoPattern);
            const QRegularExpressionMatch m = re.match(line);
            if (m.hasMatch()) {
                if (m_sessionId.isEmpty())
                    m_sessionId = m.captured(QStringLiteral("session_id"));
                if (m_logName.isEmpty())
                    m_logName = m.captured(QStringLiteral("log_name"));
                if (!m_sessionId.isEmpty() && !m_logName.isEmpty()) {
                    m_scanInfoSeen = true;
                    if (!m_profile.monitorBinary.isEmpty())
                        startMonitor();
                }
            }
            continue;
        }
        // Also suppress the closing brace that follows the JSON block.
        if (!m_profile.scanInfoPattern.isEmpty() && m_scanInfoSeen
            && line == QLatin1String("}")) {
            continue;
        }

        processLine(line);
    }
}

void ProcessController::onReadyReadStderr()
{
    m_process.setReadChannel(QProcess::StandardError);
    const ParserProfile &prof = m_parser.profile();
    while (m_process.canReadLine()) {
        const QString line = resolveCarriageReturn(m_process.readLine());
        if (line.isEmpty())
            continue;
        // Selectively lift stderr lines that look like wrapper-level
        // diagnostics into the Qt log.  This is the use case from the
        // field report: avrunner-run-as-root rejects a binary, pkexec
        // can't auth, etc.  Without this, those failures only surface
        // in the per-scanner activity widget — invisible to anyone
        // debugging from a saved log file.
        //
        // We deliberately do NOT lift *all* stderr lines: ClamAV's
        // --verbose mode writes its per-file scan progress to stderr,
        // not stdout, and a full scan with that on would flood the
        // log with hundreds of thousands of lines.  Filtering by
        // known wrapper prefixes (avrunner-*, pkexec:, sudo:) gets
        // the rare-but-important messages while staying immune to
        // verbose scanner traffic.
        if (line.startsWith(QStringLiteral("avrunner-"))
            || line.startsWith(QStringLiteral("pkexec:"))
            || line.startsWith(QStringLiteral("sudo:"))
            || line.startsWith(QStringLiteral("polkit-agent"))) {
            qCWarning(lcProc).noquote() << "wrapper stderr:" << line;
        }
        // When LogStderr=false, only pass through lines that match ErrorPattern.
        if (!prof.logStderr && !prof.errorPattern.isEmpty()) {
            const QRegularExpression reErr(prof.errorPattern);
            if (!reErr.match(line).hasMatch())
                continue;
        }
        processLine(line);
    }
}

void ProcessController::onProcessFinished(int exitCode, QProcess::ExitStatus exitStatus)
{
    m_killTimer.stop();
    stopMonitor();
    stopFileMonitor();

    // Flush any buffered multi-line finding record (e.g. THOR) that wasn't
    // terminated by a trailing boundary line before the process exited.
    m_parser.flush();

    // Emit a synthetic summary line from the last monitor poll so the
    // ResultAggregator can capture the scanned file count from ESET.
    if (m_monitorScanned >= 0) {
        const int det = qMax(0, m_monitorDetected);
        processLine(QStringLiteral("Scanned: %1 Detected: %2")
                        .arg(m_monitorScanned).arg(det));
        m_monitorScanned  = -1;
        m_monitorDetected = -1;
    }

    // Drain any remaining output.
    onReadyReadStdout();
    onReadyReadStderr();

    if (exitStatus == QProcess::CrashExit) {
        Q_EMIT statusMessage(m_runMode == RunMode::Update
            ? i18n("Update process crashed.")
            : i18n("Scan process crashed."));
        setState(State::Idle);
        Q_EMIT processFinished(exitCode, exitStatus);
        return;
    }

    if (m_runMode == RunMode::Scan) {
        if (exitCode == 0) {
            Q_EMIT statusMessage(i18n("Scan complete – no threats found."));
        } else if (exitCode == m_profile.exitCodeInfected) {
            Q_EMIT statusMessage(i18n("Scan complete – infected file(s) found!"));
        } else if (m_profile.partialExitCodes.contains(exitCode)) {
            Q_EMIT statusMessage(
                i18n("Scan complete – some files could not be scanned."));
        } else {
            Q_EMIT statusMessage(
                i18n("Scan finished (exit code: %1).",
                     QString::number(exitCode)));
        }

        // Run post-scan binary (e.g. lslog) before signalling completion.
        if (!m_profile.postScanBinary.isEmpty() && !m_logName.isEmpty()) {
            m_lastExitCode = exitCode;
            m_postScanStep = 1;
            startPostScan();
            return;
        }
    }
    // Update mode: deliberately NO statusMessage here.  The exit
    // code is unreliable across scanners (ESET upd reports 10,
    // IKARUS t3update_l64 reports 4, neither necessarily a failure),
    // so we cannot honestly print 'Updated.' or 'Update finished
    // with error.' based on it.  ScannerTab::onProcessFinished
    // takes over: it writes a single 'Updated, checking for new
    // signatures…' line into the activity log, kicks off the
    // signature-date polling, and lets the polling outcome
    // (Updated / AlreadyCurrent / Unconfirmed / Failed) provide
    // the authoritative final message.

    setState(State::Idle);
    Q_EMIT processFinished(exitCode, exitStatus);
}

void ProcessController::onKillTimeout()
{
    Q_EMIT statusMessage(i18n("Process did not respond to SIGTERM – sending SIGKILL."));
    signalScannerProcess(SIGKILL);
    // Best-effort cleanup of the QProcess wrapper itself.  For
    // elevated scans this hits EPERM (we own the wrapper pid but
    // it's setuid root); it is harmless either way.
    m_process.kill();
}

void ProcessController::onMonitorTick()
{
    // Don't start a new poll if the previous one hasn't finished yet.
    if (m_monitorProcess.state() != QProcess::NotRunning)
        return;

    QStringList args;
    for (const QString &arg : m_profile.monitorArgs) {
        args << QString(arg).replace(QLatin1String("{session_id}"), m_sessionId);
    }
    m_monitorProcess.setProgram(m_profile.monitorBinary);
    m_monitorProcess.setArguments(args);
    m_monitorProcess.setProcessChannelMode(QProcess::MergedChannels);
    m_monitorProcess.start();
}

void ProcessController::onMonitorFinished()
{
    const QByteArray raw = m_monitorProcess.readAllStandardOutput();
    const QString output = QString::fromLocal8Bit(raw).trimmed();
    if (output.isEmpty())
        return;

    // odscan --list returns a JSON array of running scan objects.
    // We log progress and detection counts but do NOT use them for the
    // progress bar — fanotify provides the primary progress source.
    const QJsonDocument doc = QJsonDocument::fromJson(raw);
    if (!doc.isArray())
        return;

    const QJsonArray arr = doc.array();
    for (const QJsonValue &val : arr) {
        if (!val.isObject()) continue;
        const QJsonObject obj = val.toObject();

        // Track scanner-reported progress for the summary log.
        const int progress = obj.value(QStringLiteral("ProgressCount")).toInt(-1);
        if (progress >= 0)
            m_monitorScanned = progress;

        // Emit detection count to the log (important information).
        const int detected = obj.value(QStringLiteral("DetectedCount")).toInt(-1);
        if (detected > 0) {
            m_monitorDetected = detected;
            processLine(QStringLiteral("Detected: %1").arg(detected));
        }
    }
}

void ProcessController::startMonitor()
{
    if (m_profile.monitorBinary.isEmpty())
        return;
    m_monitorTimer.setInterval(m_profile.monitorIntervalMs);
    m_monitorTimer.start();
    // Fire immediately for the first tick.
    onMonitorTick();
}

void ProcessController::stopMonitor()
{
    m_monitorTimer.stop();
    if (m_monitorProcess.state() != QProcess::NotRunning) {
        m_monitorProcess.kill();
        m_monitorProcess.waitForFinished(-1);
    }
    m_sessionId.clear();
    m_scanInfoSeen = false;
}

void ProcessController::startPostScan()
{
    const QStringList &args = (m_postScanStep == 1)
        ? m_profile.postScanArgs
        : (m_postScanStep == 2) ? m_profile.postScanArgs2
                                : m_profile.postScanArgs3;

    if (args.isEmpty()) {
        // No args for this step — skip to next or finish.
        if (m_postScanStep < 3 && hasNextPostScanStep()) {
            ++m_postScanStep;
            startPostScan();
        } else {
            setState(State::Idle);
            Q_EMIT processFinished(m_lastExitCode, QProcess::NormalExit);
        }
        return;
    }

    QStringList resolved;
    for (const QString &arg : args) {
        resolved << QString(arg)
                        .replace(QLatin1String("{log_name}"),   m_logName)
                        .replace(QLatin1String("{session_id}"), m_sessionId);
    }

    if (m_profile.postScanRunAs == RunAs::Pkexec) {
        m_postScanProcess.setProgram(QStringLiteral("pkexec"));
        resolved.prepend(m_profile.postScanBinary);
        resolved.prepend(
            QStringLiteral("/usr/lib/avrunner/avrunner-run-as-root"));
    } else if (m_profile.postScanRunAs == RunAs::Sudo) {
        m_postScanProcess.setProgram(QStringLiteral("sudo"));
        resolved.prepend(m_profile.postScanBinary);
    } else {
        m_postScanProcess.setProgram(m_profile.postScanBinary);
    }
    m_postScanProcess.setArguments(resolved);
    m_postScanProcess.setProcessChannelMode(QProcess::MergedChannels);
    // Suppress ANSI colour codes — lslog checks if stdout is a terminal.
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert(QStringLiteral("TERM"), QStringLiteral("dumb"));
    m_postScanProcess.setProcessEnvironment(env);
    qInfo().noquote() << "Post-scan:" << m_postScanProcess.program()
                      << m_postScanProcess.arguments().join(QLatin1Char(' '));
    m_postScanProcess.start();
}

void ProcessController::onPostScanFinished()
{
    // lslog --csv output: comma-separated, first line is header.
    //
    // Step 1 (--ods-detections): Erkennungszeit(0), Schweregrad(1),
    //                            Objekt-URI(2), Ereignis(3), ...
    // Step 2 (--ods-notscanned): Objekt-URI(0), Grund(1)
    // Step 3 (--scans):          Startzeit(0), Fortschritt(1), Gescannt(2),
    //                            Gesäubert(3), Ereignisse erkannt(4),
    //                            Dauer(5), Ausgelöst durch(6), Log-Name(7)
    //
    // eset.archive: lines report individual files inside a password-protected
    // archive — we skip them and only report the archive itself (file://).

    // Minimal CSV splitter: handles "quoted,fields" with "" as escaped quote.
    auto splitCsv = [](const QString &line) -> QStringList {
        QStringList fields;
        QString field;
        bool inQuote = false;
        for (int i = 0; i < line.size(); ++i) {
            const QChar c = line[i];
            if (c == QLatin1Char('"')) {
                if (inQuote && i + 1 < line.size()
                    && line[i + 1] == QLatin1Char('"')) {
                    field += QLatin1Char('"');
                    ++i;
                } else {
                    inQuote = !inQuote;
                }
            } else if (c == QLatin1Char(',') && !inQuote) {
                fields << field;
                field.clear();
            } else {
                field += c;
            }
        }
        fields << field;
        return fields;
    };

    const QString output = QString::fromLocal8Bit(
        m_postScanProcess.readAllStandardOutput());

    const QStringList lines = output.split(QLatin1Char('\n'), Qt::SkipEmptyParts);

    // Step 3 needs header-based column lookup because lslog localises
    // its CSV header (e.g. "Gescannt" vs "Scanned", "Log-Name" vs "Log name").
    int colScanned  = -1;
    int colDetected = -1;
    int colLogName  = -1;
    bool headerParsed = false;

    for (const QString &rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.isEmpty()) continue;

        const QStringList cols = splitCsv(line);

        if (!headerParsed) {
            headerParsed = true;

            if (m_postScanStep == 3) {
                // Identify columns by header names (case-insensitive).
                // Known headers across ESET localisations:
                //   EN: Scanned, Detected events, Log name
                //   DE: Gescannt, Ereignisse erkannt, Log-Name
                for (int i = 0; i < cols.size(); ++i) {
                    const QString h = cols[i].trimmed().toLower();
                    if (h.contains(QLatin1String("scann"))       // Scanned / Gescannt
                        || h == QLatin1String("scanned"))
                        colScanned = i;
                    else if (h.contains(QLatin1String("detect")) // Detected events / Ereignisse erkannt
                             || h.contains(QLatin1String("ereignis")))
                        colDetected = i;
                    else if (h.contains(QLatin1String("log")))   // Log name / Log-Name
                        colLogName = i;
                }
                if (colScanned < 0 || colLogName < 0)
                    qWarning("PostScan step 3: could not identify columns "
                             "(scanned=%d, detected=%d, logName=%d) in header: %s",
                             colScanned, colDetected, colLogName,
                             qPrintable(line));
            }
            continue;  // skip header row for all steps
        }

        // Skip archive-internal entries — only report the archive itself.
        if (line.startsWith(QLatin1String("eset.archive:"))) continue;

        if (m_postScanStep == 1) {
            // Detections: col[2]=URI, col[3]=Ereignis (signature name)
            if (cols.size() >= 4) {
                const QString uri       = cols[2].trimmed();
                const QString signature = cols[3].trimmed();
                if (uri.startsWith(QLatin1String("file://")) && !signature.isEmpty())
                    processLine(uri + QLatin1Char('\t') + signature
                                + QStringLiteral("\tFOUND"));
            }
        } else if (m_postScanStep == 2) {
            // Not-scanned: col[0]=URI, col[1]=Grund
            if (cols.size() >= 2) {
                const QString uri    = cols[0].trimmed();
                const QString reason = cols[1].trimmed();
                if (uri.startsWith(QLatin1String("file://")) && !reason.isEmpty())
                    processLine(uri + QLatin1Char('\t') + reason);
            }
        } else if (m_postScanStep == 3) {
            // Scan summary: find the row matching our log_name.
            if (colLogName >= 0 && colLogName < cols.size()
                && colScanned >= 0 && colScanned < cols.size()) {
                const QString logName = cols[colLogName].trimmed();
                if (logName == m_logName) {
                    bool ok = false;
                    const int scanned = cols[colScanned].trimmed().toInt(&ok);
                    if (ok && scanned >= 0) {
                        const int detected = (colDetected >= 0
                                              && colDetected < cols.size())
                            ? cols[colDetected].trimmed().toInt() : 0;
                        processLine(QStringLiteral("Scanned: %1 Detected: %2")
                                        .arg(scanned).arg(detected));
                    }
                }
            }
        }
    }

    // Advance to next step or finish.
    if (m_postScanStep < 3 && hasNextPostScanStep()) {
        ++m_postScanStep;
        // Delay Step 3 (scan summary) slightly — ESET may not have
        // finalised the scan statistics in its log database yet.
        if (m_postScanStep == 3) {
            QTimer::singleShot(2000, this, &ProcessController::startPostScan);
        } else {
            startPostScan();
        }
    } else {
        setState(State::Idle);
        Q_EMIT processFinished(m_lastExitCode, QProcess::NormalExit);
    }
}

bool ProcessController::hasNextPostScanStep() const
{
    switch (m_postScanStep) {
    case 1: return !m_profile.postScanArgs2.isEmpty()
                    || !m_profile.postScanArgs3.isEmpty();
    case 2: return !m_profile.postScanArgs3.isEmpty();
    default: return false;
    }
}

void ProcessController::startFileMonitor()
{
    if (m_scanTargetPaths.isEmpty())
        return;

    m_fileMonitor.setLogFiles(m_logFileAccess);

    if (m_profile.monitorAllPids) {
        // Count all FAN_OPEN events on the mount — no PID filter.
        // Safe only when the mount is exclusive to the scanner, which
        // is the case for FUSE-proxy mounts (/tmp/avrunner-fuse-…) but
        // NOT for direct NTFS mounts (/run/avrunner/…/ntfs).  The
        // latter may be browsed by Dolphin (Places sidebar entry) or
        // any other tool, whose opens would inflate the count.
        //
        // Detect the mount type by path prefix.  When the user
        // disabled the FUSE proxy (SkipFuseProxy=true), the scanner
        // gets the bare NTFS mount path here.  In that case we fall
        // back to PID-based tracking — using the direct-scanner branch
        // below, since the profile didn't ask for daemon-process or
        // root-daemon tracking either.
        const QString mountPath = m_scanTargetPaths.first();
        const bool isProxyMount =
            mountPath.contains(QStringLiteral("/avrunner-fuse-"));
        if (isProxyMount) {
            // Delay the helper start so peer scanners get a chance to
            // record their PIDs in the pipeline context's
            // runningScannerPids map.  Without the delay, an "early"
            // WithSecure (started before its peers) would see an
            // empty exclude list and count peer events anyway.
            //
            // 2500 ms is the worst-case slack: ESET's filemon resolves
            // its odfeeder PID via a pgrep retry loop (up to 10 s in
            // theory, but typically <200 ms because odfeeder is a
            // long-lived daemon already running before the scan).  The
            // delay must be longer than that resolution time, otherwise
            // WithSecure's exclude list will miss the odfeeder PID,
            // and ESET's file opens would inflate WithSecure's count.
            //
            // fanotify events Atlant generates in those first 2500 ms
            // (daemon handshake, init) are not counted because the
            // helper isn't yet listening — those are not file-scan
            // opens anyway.
            // The 2500 ms delay below exists ONLY to let concurrent peers
            // register their PIDs for exclusion (parallel mode, shared FUSE
            // proxy mount).  In sequential mode there are no concurrent peers,
            // so delaying just loses the scanner's early file opens and makes
            // short scans never reach the full count — arm the mark at once.
            const int monitorDelayMs = m_parallelScan ? 2500 : 0;
            const QString ownName = m_profile.displayName;
            QTimer::singleShot(monitorDelayMs, this, [this, ownName]() {
                // The scanner may have been stopped during the delay.
                // If so, don't start the helper on a mount that's about
                // to be torn down.  Record that the access count is
                // unavailable specifically because the scan finished
                // before this (delayed) all-PIDs monitor could start, so
                // the report can say so honestly instead of dropping the
                // row.  This is keyed on the generic delayed-monitor
                // mechanism, not on any particular scanner.
                if (m_state != State::Running) {
                    m_fileMonitorSkippedShortScan = true;
                    return;
                }

                QList<qint64> excludePids;
                if (m_peerScannerPids) {
                    for (auto it = m_peerScannerPids->constBegin();
                         it != m_peerScannerPids->constEnd(); ++it) {
                        if (it.key() != ownName && it.value() > 0)
                            excludePids.append(it.value());
                    }
                }
                if (!excludePids.isEmpty()) {
                    qInfo().noquote()
                        << "FileMonitor: excluding" << excludePids.size()
                        << "peer scanner PID(s) from count.";
                }
                m_fileMonitor.setExcludePids(excludePids);
                m_monitoredPid = 0;  // all-PIDs mode
                m_fileMonitor.start(0, m_scanTargetPaths);
                Q_EMIT monitoredPidReady(0);
            });
            return;
        }
        // Else fall through to direct-scanner PID tracking below.
        qInfo().noquote()
            << "MonitorAllPids requested but mount is not a FUSE proxy"
            << "(SkipFuseProxy active?) — falling back to direct PID"
            << "tracking.  File counts may be inaccurate for scanners"
            << "that spawn short-lived workers (e.g. WithSecure's"
            << "fsanalyze parallel wrapper).";
        const qint64 pid = m_process.processId();
        if (pid > 0) {
            // Track the wrapper's whole process tree so spawned
            // fsanalyze workers are counted.  Imperfect because new
            // worker PIDs appear after the initial pgrep, but
            // m_fileMonitor.setPidTree() lets the filemon follow
            // descendants live.
            m_fileMonitor.setPidTree(true);
            m_monitoredPid = pid;
            m_fileMonitor.start(pid, m_scanTargetPaths);
            Q_EMIT monitoredPidReady(pid);
        }
    } else if (!m_profile.scanDaemonProcess.isEmpty()) {
        // Client-server scanner (e.g. ESET): the daemon process
        // (odfeeder) may detach from the scanner process tree, so
        // --pid-tree on the root daemon won't see it.  Track the
        // actual file-accessing process directly.
        startFileMonitorWithRetry(0);
    } else if (!m_profile.scanDaemonRoot.isEmpty()) {
        // Long-lived root daemon: already running,
        // find immediately and track entire process tree.
        QProcess pgrep;
        pgrep.start(QStringLiteral("pgrep"),
                    { QStringLiteral("-x"), m_profile.scanDaemonRoot });
        pgrep.waitForFinished(3000);
        const QString output =
            QString::fromLocal8Bit(pgrep.readAllStandardOutput()).trimmed();
        const QString firstPid = output.section(QLatin1Char('\n'), 0, 0).trimmed();
        bool ok = false;
        const qint64 pid = firstPid.toLongLong(&ok);
        if (ok && pid > 0) {
            m_fileMonitor.setPidTree(true);
            m_monitoredPid = pid;
            m_fileMonitor.start(pid, m_scanTargetPaths);
            Q_EMIT monitoredPidReady(pid);
        } else {
            Q_EMIT statusMessage(
                i18n("File monitor: root daemon '%1' not found.",
                     m_profile.scanDaemonRoot));
        }
    } else {
        // Direct scanner: use the process we launched.
        //
        // When the scanner runs with elevated privileges (pkexec or
        // sudo via 'Run scans with elevated privileges' or a
        // profile-level RunAs=pkexec), m_process is the pkexec/sudo
        // wrapper, not the scanner itself.  Without pid-tree mode
        // filemon's pid_matches() would only ever match the wrapper
        // PID and miss every FAN_OPEN done by the actual scanner
        // child — counting zero files for the whole run.  Turn on
        // tree mode so filemon follows the parent chain up from each
        // event PID and matches descendants live.
        //
        // pkexec spawns the target as a direct child without
        // reparenting, so the chain stays intact:
        //   pkexec → avrunner-run-as-root → <scanner> → workers
        // 32 walk levels (filemon's hardcoded limit) is plenty.
        const qint64 pid = m_process.processId();
        if (pid > 0) {
            // Tree mode is needed both for elevated scanners (m_process is
            // the pkexec/sudo wrapper) and for scanners whose ScanBinary is
            // itself a shim that spawns the real worker (MonitorPidTree),
            // e.g. the YARA shim execing `yara`.  In both cases the file-
            // opening process is a descendant of the launched PID.
            if (m_profile.runAs != RunAs::None || m_profile.monitorPidTree)
                m_fileMonitor.setPidTree(true);
            m_monitoredPid = pid;
            m_fileMonitor.start(pid, m_scanTargetPaths);
            Q_EMIT monitoredPidReady(pid);
        }
    }
}

void ProcessController::startFileMonitorWithRetry(int attempt)
{
    static constexpr int kMaxAttempts = 50;
    static constexpr int kRetryIntervalMs = 200;

    QProcess pgrep;
    pgrep.start(QStringLiteral("pgrep"),
                { QStringLiteral("-x"), m_profile.scanDaemonProcess });
    pgrep.waitForFinished(3000);
    const QString output =
        QString::fromLocal8Bit(pgrep.readAllStandardOutput()).trimmed();
    const QString firstPid = output.section(QLatin1Char('\n'), 0, 0).trimmed();
    bool ok = false;
    const qint64 pid = firstPid.toLongLong(&ok);

    if (ok && pid > 0) {
        // Enable --pid-tree in case the daemon spawns child workers.
        m_fileMonitor.setPidTree(true);
        m_monitoredPid = pid;
        m_fileMonitor.start(pid, m_scanTargetPaths);
        Q_EMIT monitoredPidReady(pid);
        return;
    }

    if (attempt < kMaxAttempts && m_state == State::Running) {
        QTimer::singleShot(kRetryIntervalMs, this, [this, attempt]() {
            if (m_state == State::Running)
                startFileMonitorWithRetry(attempt + 1);
        });
    } else {
        Q_EMIT statusMessage(
            i18n("File monitor: could not find daemon process '%1'.",
                 m_profile.scanDaemonProcess));
    }
}

void ProcessController::stopFileMonitor()
{
    m_fileMonitor.stop();
}

void ProcessController::onFileMonitorCount(qint64 count)
{
    // Progress-bar total ONLY.  If the live count exceeds the current bar
    // total, give it headroom so the bar never sticks at 100% before the scan
    // finishes.  This must NOT touch m_fileCount — that is the authoritative
    // pre-scan count reported as preCountFiles and used as the coverage
    // denominator.  Inflating it turned a single fanotify overshoot (e.g. one
    // peer open leaking past PID exclusion on a shared parallel proxy mount)
    // into a 20%-too-high pre-count and a bogus low-coverage warning.
    if (count > m_progressTotal) {
        // Set the bar total to 120% of the current count to leave room.
        m_progressTotal = static_cast<qint64>(count * 1.2);
    }
    Q_EMIT scanProgress(count, m_progressTotal);
}

void ProcessController::onFileMonitorError(const QString &message)
{
    // Non-fatal: just inform the user, scan continues without counter.
    Q_EMIT statusMessage(i18n("File monitor: %1", message));
}

// ── private helpers ───────────────────────────────────────────────────────────

void ProcessController::startProcess(const QString &binary,
                                     const QStringList &args,
                                     RunMode mode)
{
    m_runMode      = mode;
    m_scanInfoSeen = false;
    m_sessionId.clear();
    m_logName.clear();
    m_postScanStep = 0;

    // ── Privilege escalation wrapper ──────────────────────────────────────
    //
    // RunAs::None   → exec binary directly
    // RunAs::Sudo   → sudo <binary> <args>
    //                 Requires a NOPASSWD entry in /etc/sudoers for the
    //                 scanner binary; sudo will not prompt interactively.
    // RunAs::Pkexec → pkexec <binary> <args>
    //                 Shows a graphical Polkit dialog on first call.
    //                 Requires the de.ct.avrunner.scan action to be installed
    //                 under /usr/share/polkit-1/actions/.
    //
    // In the sudo/pkexec cases QProcess::program() returns the wrapper
    // binary, not the scanner itself.  SIGTERM is sent to the wrapper,
    // which forwards it to the scanner child.

    // Updates and scans may have different elevation requirements.
    const RunAs effectiveRunAs = (mode == RunMode::Update)
        ? m_profile.updateRunAs
        : m_profile.runAs;

    QString     program;
    QStringList arguments;

    switch (effectiveRunAs) {
    case RunAs::Sudo:
        program   = QStringLiteral("sudo");
        arguments = QStringList{ QStringLiteral("--non-interactive"), binary } + args;
        break;
    case RunAs::Pkexec:
        program   = QStringLiteral("pkexec");
        arguments = QStringList{
            QStringLiteral("/usr/lib/avrunner/avrunner-run-as-root"),
            binary } + args;
        break;
    case RunAs::None:
    default:
        program   = binary;
        arguments = args;
        break;
    }

    m_process.setProgram(program);
    m_process.setArguments(arguments);
    m_process.setProcessChannelMode(QProcess::SeparateChannels);
    qInfo().noquote() << "Starting:" << program << arguments.join(QLatin1Char(' '));
    m_process.start();

    // Guard against an immediate (synchronous) start failure: if the process
    // already failed, onErrorOccurred() has finalised the run (Idle +
    // crashed-style processFinished).  Do not flip to Running or start the
    // monitor on top of that — a successful start leaves the process in
    // Starting/Running here, never NotRunning.
    if (m_process.state() == QProcess::NotRunning)
        return;

    setState(State::Running);

    // Start the fanotify-based file monitor for live file-open counting.
    // This is the primary progress source for all scanners.
    if (mode == RunMode::Scan)
        startFileMonitor();

    // Status message at scan start.  The non-elevated path used to
    // emit '%1 started.' here, which duplicated the 'Scan started
    // at %1' / 'Signature update started' line that ScannerTab
    // writes from its onStateChanged handler (scannertab.cpp).
    // We keep the message in the elevated case — that's information
    // the tab layer doesn't have, and users should see when root
    // privileges are actually in use.
    const bool elevated = (effectiveRunAs == RunAs::Sudo
                           || effectiveRunAs == RunAs::Pkexec);
    if (elevated) {
        const QString modeStr = (mode == RunMode::Update)
            ? i18n("Update") : i18n("Scan");
        Q_EMIT statusMessage(i18n("%1 started (elevated).", modeStr));
    }
}

void ProcessController::onErrorOccurred(QProcess::ProcessError error)
{
    if (error == QProcess::FailedToStart) {
        Q_EMIT statusMessage(i18n("Failed to start '%1': %2",
                                  m_process.program(),
                                  m_process.errorString()));

        // The process never ran, so QProcess will NOT emit finished() and
        // onProcessFinished() never fires.  Without a terminal signal the
        // ScanSession never builds a report and never emits scanFinished —
        // and a ScanJob in the sequential pipeline then waits forever at 0%
        // for a scanner that could not even start (the reported symptom when
        // a scanner was unable to launch during a multi-scanner run).  Drive
        // the run to a clean terminal state ourselves: stop the helpers, go
        // Idle and emit a crashed-style processFinished so the session
        // finalises (report marked Crashed) and the pipeline advances to the
        // next scanner instead of hanging.
        m_killTimer.stop();
        stopMonitor();
        stopFileMonitor();
        if (m_state != State::Idle)
            setState(State::Idle);
        Q_EMIT processFinished(-1, QProcess::CrashExit);
        return;
    }
    // Other errors (Crashed, Timedout, etc.) are handled via onProcessFinished.
}

void ProcessController::processLine(const QString &line)
{
    if (line.isEmpty())
        return;
    Q_EMIT newLine(line);
    m_parser.feedLine(line);
}

void ProcessController::setState(State s)
{
    if (m_state == s) return;
    m_state = s;
    Q_EMIT stateChanged(s);
}

} // namespace AVRunner
