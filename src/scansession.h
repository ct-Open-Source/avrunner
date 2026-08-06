// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "config/scanoptions.h"
#include "config/scannerprofile.h"
#include "powerinhibitor.h"
#include "processcontroller.h"
#include "resourcemonitor.h"
#include "resultaggregator.h"
#include "scanresult.h"

#include <QObject>
#include <QDateTime>
#include <QStringList>
#include <QTimer>
#include <functional>

namespace AVRunner {

/// Settled outcome of a single scanner's signature-update run.  Defined here
/// (rather than in the orchestrator) so that ScanSession owns and reports it;
/// every scanner in a run always settles into exactly one of these.
enum class UpdateOutcome {
    Updated,         ///< New signatures installed (date advanced past run start).
    AlreadyCurrent,  ///< Tool ran, signatures were already current.
    Failed,          ///< Tool reported failure / signatures did not advance.
    Unconfirmed,     ///< Tool returned but the change could not be confirmed.
    SkippedOffline,  ///< Not attempted — no network connectivity.
    Aborted,         ///< Not attempted / interrupted — user pressed Stop.
    Skipped,         ///< Not attempted — other reason (default).
};

/**
 * @brief GUI-free scan orchestration for a single scanner.
 *
 * ScanSession owns and wires ProcessController, ResultAggregator,
 * PowerInhibitor, and ResourceMonitor.  It manages the complete
 * lifecycle of one scan or update operation without any widget
 * dependency.
 *
 * Consumers (ScannerTab for GUI, HeadlessRunner for CLI) connect
 * to its signals and provide their own UI or output logic.
 *
 * Typical usage:
 * @code
 *   ScanSession session(scannerProfile, parserProfile);
 *   session.setTargets({"/mnt/win"});
 *   session.setTerminateTimeoutMs(5000);
 *   connect(&session, &ScanSession::scanReportReady, ...);
 *   session.startScan(options);
 * @endcode
 */
class ScanSession : public QObject
{
    Q_OBJECT

public:
    explicit ScanSession(const ScannerProfile &profile,
                         const ParserProfile &parserProfile,
                         QObject *parent = nullptr);
    ~ScanSession() override;

    /// Wall-time (in minutes) of no scanner activity after which the
    /// session emits escalationDue().  Measured from the last
    /// line/progress event, *independently* of the stall info-warning
    /// threshold.  Exposed so the GUI can phrase the escalation dialog
    /// with the same number it actually waits.
    static constexpr int kEscalationMinutes = 12;

    // ── Configuration ─────────────────────────────────────────────────────
    void setTargets(const QStringList &targets);

    /// Override the paths shown as the scan's targets in the report,
    /// independent of the paths actually handed to the scanner.  Used so
    /// the report shows the user's original scan targets even when the
    /// FUSE proxy rewrote them to internal mount points.  Empty (the
    /// default) makes the report fall back to the real scan targets.
    void setReportTargets(const QStringList &targets) { m_reportTargets = targets; }
    void setVolumeInfo(const QString &label, const QString &uuid,
                       const QString &device);

    /// Full list of scanned volumes (multi-target).  Shown in the report's
    /// Volume(s) row/JSON; empty falls back to the single setVolumeInfo()
    /// fields above.
    void setVolumeInfos(const QList<VolumeInfo> &volumes) { m_volumeInfos = volumes; }
    void setTerminateTimeoutMs(int ms);

    /// When true, the session skips its own PowerInhibitor management
    /// (the orchestrator handles it for the entire scan run).
    void setOrchestratedInhibit(bool orchestrated) { m_orchestratedInhibit = orchestrated; }

    // ── Operations ────────────────────────────────────────────────────────
    void startUpdate();
    void startScan(const ScanOptions &options);
    void stop();

    /// Report the settled outcome of this session's signature-update run.
    /// Still used by the GUI defensive path (a session with no backing tab).
    /// Re-emitted as updateOutcome() for the orchestrator.
    void reportUpdateOutcome(AVRunner::UpdateOutcome outcome);

    /// Cancel an in-progress post-update poll (used on abort).  Stops the
    /// poll timer and suppresses a poll that a just-killed update process
    /// would otherwise start.  Does NOT emit updateOutcome — the orchestrator
    /// records the Aborted outcome itself.
    void cancelUpdatePolling();

    /// Exit code of the most recent update tool process.
    [[nodiscard]] int lastUpdateExitCode() const { return m_lastUpdateExitCode; }

    /// True while the post-update confirmation poll is running (the update
    /// process has returned but the outcome is not yet settled).  The GUI
    /// keeps Update/Scan disabled and the spinner visible during this window.
    [[nodiscard]] bool isUpdatePolling() const { return m_updatePollingActive; }

    /// Read the current on-disk signature date (GUI-free).  File-based
    /// scanners (profile.signatureFiles) resolve synchronously; command-based
    /// scanners (profile.sigDateBinary) spawn an async helper and resolve via
    /// signatureDateRead().  Either way the result is stored and also
    /// available through onDiskSignatureDate().
    void refreshOnDiskSignatureDate();

    /// Most recent on-disk signature date read by refreshOnDiskSignatureDate().
    /// Invalid until the first successful read.
    [[nodiscard]] QDateTime onDiskSignatureDate() const { return m_onDiskSigDate; }

    /// Run the optional VersionBinary command (synchronously, short timeout)
    /// to learn the scanner's program version, for scanners that print none in
    /// their scan output.  No-op when VersionBinary is unset.  The result is
    /// available through queriedVersion() and used as the report's
    /// program-version fallback.
    void refreshQueriedVersion();

    /// Program version obtained from refreshQueriedVersion(); empty when no
    /// VersionBinary is configured or the query failed.
    [[nodiscard]] QString queriedVersion() const { return m_queriedVersion; }

    /// Reset accumulated results and the last scan report.
    /// Called when the user clears the tab.
    void clearResult();

    /// Restart the escalation watchdog from now and clear the
    /// escalation-due state, without requiring scanner activity.  Used
    /// when the user explicitly chooses to keep waiting at the
    /// escalation dialog, granting another full wall-time interval.
    /// No-op when the scan is not running.
    void rearmEscalation();

    // ── Accessors ─────────────────────────────────────────────────────────
    [[nodiscard]] bool isRunning() const;
    [[nodiscard]] const ScanResult &result() const;
    [[nodiscard]] const ScanReport &lastReport() const { return m_lastReport; }
    [[nodiscard]] ScanReport &lastReportMutable() { return m_lastReport; }

    [[nodiscard]] ProcessController &controller() { return m_controller; }
    [[nodiscard]] ResultAggregator  &aggregator() { return m_aggregator; }
    [[nodiscard]] const ScannerProfile &profile() const { return m_profile; }
    [[nodiscard]] const ParserProfile &parserProfile() const { return m_parserProfile; }

    /// Options that the current (or most recent) scan was started with.
    /// Empty/default before the first startScan call.
    [[nodiscard]] const ScanOptions &activeOptions() const { return m_activeOptions; }

    [[nodiscard]] QStringList targets() const { return m_targets; }
    [[nodiscard]] const QString &volumeLabel() const { return m_volumeLabel; }

    [[nodiscard]] QString scannerVersion() const { return m_aggregator.scannerVersion(); }
    [[nodiscard]] QString engineVersion()  const { return m_aggregator.engineVersion(); }
    [[nodiscard]] QString signatureDate()  const { return m_aggregator.signatureDate(); }

    /// Last known scan-progress numbers, as forwarded by ProcessController
    /// (scannedCount and totalCount).  Both zero until the first progress
    /// signal arrives.  Useful for annotating asynchronous notifications
    /// (e.g. resource warnings, stall detection) with the file count
    /// reached when the event fired.
    [[nodiscard]] qint64 lastScanned() const { return m_lastScanned; }
    [[nodiscard]] qint64 lastTotal()   const { return m_lastTotal;   }

Q_SIGNALS:
    // ── Forwarded from ProcessController ──────────────────────────────────
    void stateChanged(AVRunner::ProcessController::State newState);
    void newLine(const QString &line);
    void lineParsed(const QString &rawLine, const QJsonObject &parsed);
    void scanProgress(qint64 scannedCount, qint64 totalCount);
    void statusMessage(const QString &message);
    void processFinished(int exitCode, QProcess::ExitStatus exitStatus);

    // ── Session-level signals ─────────────────────────────────────────────

    /// Emitted after a scan finishes and the report has been built.
    void scanReportReady(const AVRunner::ScanReport &report);

    /// Emitted by endScan() with the completed result.
    void scanFinished(const AVRunner::ScanResult &result);

    /// Emitted once this session's signature-update run has settled (the
    /// post-update poll confirmed a change, found none, failed, or timed
    /// out).  The orchestrator listens to this to drive update-run
    /// completion — it no longer goes through the MainWindow.
    void updateOutcome(AVRunner::UpdateOutcome outcome);

    /// Emitted when the post-update confirmation poll begins (the update
    /// process has returned and the session is now watching the signature
    /// date).  GUI consumers switch to a "checking…" state.
    void updatePollingStarted();

    /// Emitted when an asynchronous on-disk signature-date read starts
    /// (command-based scanners only), so the GUI can show a transient state.
    void signatureDateChecking();

    /// Emitted when refreshOnDiskSignatureDate() has a result.  The date is
    /// invalid if the signatures were not found or the read failed.
    void signatureDateRead(const QDateTime &date);

    /// Emitted when no scanner output or file-count progress has been
    /// received for the stall info-warning threshold.  The message is
    /// human-readable.
    void stallDetected(const QString &message);

    /// Emitted when the scanner resumes activity after a stall warning.
    void stallResolved();

    /// Emitted when no activity has been seen for the (longer)
    /// escalation wall-time (kEscalationMinutes), measured from the last
    /// line/progress event — independent of the stall info-warning
    /// threshold.  The GUI aggregates this across all running sessions
    /// to decide when to offer intervention (stop / force shutdown).
    void escalationDue();

    /// Emitted when the scanner resumes activity after escalationDue.
    void escalationCleared();

    /// Emitted when a resource drops below the warning threshold.
    void resourceWarning(AVRunner::ResourceMonitor::Resource resource,
                         qint64 available, qint64 threshold);

    /// Emitted when a resource drops below the critical threshold.
    /// The consumer decides whether to stop the scan (GUI: dialog,
    /// headless: configurable, default stop).
    void resourceCritical(AVRunner::ResourceMonitor::Resource resource,
                          qint64 available, qint64 threshold);

private Q_SLOTS:
    void onStateChanged(AVRunner::ProcessController::State state);
    void onProcessFinished(int exitCode, QProcess::ExitStatus exitStatus);
    void onStallTimeout();
    void onEscalationTimeout();
    /// Watchdog: the update process ran past updateProcessTimeoutSeconds
    /// without returning — abort it and report a failed update.
    void onUpdateProcessTimeout();

    /// Matches the profile's UpdateAlreadyCurrentPattern on update output
    /// (latching m_updateToolReportedNoChange), then forwards as lineParsed.
    void onLineParsed(const QString &rawLine, const QJsonObject &parsed);

private:
    /// Apply ScanOptions to a copy of the scanner profile.
    /// Returns the modified profile ready for ProcessController.
    [[nodiscard]] ScannerProfile applyOptions(const ScanOptions &opts) const;

    /// Build the ScanReport from current state.
    [[nodiscard]] ScanReport buildScanReport(int exitCode) const;

    // ── Post-update signature-confirmation poll (owned here) ──────────────
    /// Capture a "signature fingerprint" (probe output, date value, or file
    /// mtime — in that priority) and deliver it via the callback.  Used to
    /// snapshot the signature state before the update and compare during the
    /// poll: a changed fingerprint means new signatures landed.
    void captureSignatureFingerprint(std::function<void(const QString &)> cb);
    /// Synchronous scanners: settle the outcome in one shot (no poll/timer).
    void settleUpdateImmediately();
    /// Begin the poll after the update process returns (async scanners).
    void startUpdatePolling();
    /// One poll iteration: re-read the on-disk date and decide / reschedule.
    void pollSignatureChange();
    /// Terminal step: emit updateOutcome() with the settled result.
    void finishUpdatePolling(AVRunner::UpdateOutcome outcome);

    ScannerProfile    m_profile;
    ParserProfile     m_parserProfile;
    ProcessController m_controller;
    ResultAggregator  m_aggregator;
    PowerInhibitor    m_inhibitor;
    bool              m_orchestratedInhibit { false };
    ResourceMonitor   m_resourceMonitor;

    QTimer            m_stallTimer;
    bool              m_stallWarningShown { false };
    QTimer            m_escalationTimer;
    bool              m_escalationDue { false };
    qint64            m_lastScanned { 0 };
    qint64            m_lastTotal   { 0 };

    QStringList       m_targets;
    QStringList       m_reportTargets;  ///< Display override for the report (see setReportTargets)
    QString           m_volumeLabel;
    QString           m_volumeUuid;
    QString           m_volumeDevice;
    QList<VolumeInfo> m_volumeInfos;

    ScanReport        m_lastReport;
    ScanOptions       m_activeOptions;   ///< Options used for the current scan
    bool              m_userAborted { false };
    qint64            m_filemonScanned { 0 };
    QDateTime         m_onDiskSigDate;   ///< Last on-disk signature date read
    QString           m_queriedVersion;  ///< Program version from VersionBinary

    // ── Update-confirmation poll state ────────────────────────────────────
    QTimer            m_pollTimer;                       ///< single-shot, reschedules
    QTimer            m_updateProcessTimer;              ///< single-shot update-process watchdog
    QDateTime         m_updateRunStartedAt;              ///< wall-clock at startUpdate()
    bool              m_updateToolReportedNoChange { false };
    bool              m_updateToolReportedSuccess { false };  ///< UpdateSucceededPattern matched
    bool              m_updatePollingActive { false };
    bool              m_updateAborting { false };
    int               m_lastUpdateExitCode { 0 };
    int               m_pollAttempt { 0 };
    QString           m_preUpdateFingerprint;   ///< signature fingerprint before update
    QString           m_currentFingerprint;     ///< latest fingerprint read during poll
};

} // namespace AVRunner
