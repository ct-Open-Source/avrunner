// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "config/scannerprofile.h"
#include "healthchecker.h"
#include "scansession.h"
#include "logview.h"

#include <QLoggingCategory>
#include <QWidget>
#include <functional>

QT_FORWARD_DECLARE_CLASS(QAction)
QT_FORWARD_DECLARE_CLASS(QLabel)
QT_FORWARD_DECLARE_CLASS(QProgressBar)
QT_FORWARD_DECLARE_CLASS(QTabWidget)
QT_FORWARD_DECLARE_CLASS(KMessageWidget)
QT_FORWARD_DECLARE_CLASS(QToolButton)
QT_FORWARD_DECLARE_CLASS(KActionCollection)

namespace AVRunner {

// Logging category for the signature-update lifecycle.  Defined in
// scannertab.cpp; declared here so mainwindow.cpp (which orchestrates
// the checklist updates) can log to the same category.
Q_DECLARE_LOGGING_CATEGORY(lcUpdate)

class AVConfig;
class ResultWidget;

/**
 * @brief One tab in the main window, representing a single scanner.
 *
 * Thin GUI layer on top of ScanSession.  All scan orchestration logic
 * (process lifecycle, aggregation, power inhibit, resource monitoring,
 * stall detection, report building) lives in ScanSession.  This class
 * provides the visual controls, log view, result table, and action
 * collection.
 *
 * All interactive operations (Update, Scan, Stop) are backed by
 * QActions registered in a per-tab KActionCollection.  The collection is
 * exposed via actionCollection() so MainWindow can attach it to the global
 * KShortcutsDialog.
 *
 * Action names follow the pattern  "<scannerId>_<verb>", e.g.:
 *   ClamAV_update   - start signature update
 *   ClamAV_scan     - start filesystem scan
 *   ClamAV_stop     - stop running process
 *   ClamAV_clear    - clear log view
 *
 * Default shortcuts (can be remapped by the user):
 *   update  Ctrl+U  (only active while this tab is shown)
 *   scan    Ctrl+Return
 *   stop    Escape
 *   clear   Ctrl+L
 */
class ScannerTab : public QWidget
{
    Q_OBJECT

public:
    explicit ScannerTab(const ScannerProfile &profile,
                        AVConfig &config,
                        QWidget *parent = nullptr);
    ~ScannerTab() override;

    [[nodiscard]] QString displayName() const { return m_profile.displayName; }
    /// Scanner ID from the avrunnerrc group key (e.g. "IKARUS", "ESET").
    /// Used by MainWindow to match this tab against the ScanJobs in the
    /// active pipeline so pre-scan activity notes only go to tabs whose
    /// scanner actually participates in the current run.
    [[nodiscard]] QString scannerId() const { return m_profile.id; }

    /// Per-tab action collection - hand this to the global KShortcutsDialog.
    [[nodiscard]] KActionCollection *actionCollection() const;

    /// The aggregator is exposed so MainWindow / ResultWidget can connect to it.
    [[nodiscard]] ResultAggregator *aggregator() { return &m_session.aggregator(); }

    /// The process controller is exposed so MainWindow can track state for tab icons.
    [[nodiscard]] ProcessController &controller() { return m_session.controller(); }

    /// The underlying scan session (GUI-free orchestration).
    [[nodiscard]] ScanSession &session() { return m_session; }

    /// Stop this tab's background SHA-256 hashing (drops queued jobs, waits for
    /// in-flight ones), releasing open handles on the scanned volume.  Call
    /// before unmounting so the hash threads do not keep the volume busy.
    void cancelHashing();

    /// Build a parenthesised progress suffix ("(at 42% – 1234 / 2940 files)")
    /// for asynchronous notifications such as resource warnings and stall
    /// detection.  Returns an empty string when no progress numbers are known
    /// yet — a leading space is prepended when non-empty, so it can be appended
    /// unconditionally to any message.  Public so the consolidated/overview
    /// view annotates its warnings with the same progress text the tab uses.
    [[nodiscard]] QString progressSuffix() const;

    /// Switch to the most relevant inner tab: Live Log while running,
    /// Scan Results when finished.
    void showActivityView();

    /// Outcome of the post-update signature-change poll (now run by
    /// ScanSession).  The tab maps ScanSession's UpdateOutcome onto this in
    /// onSessionUpdateOutcome() and forwards it to MainWindow's checklist.
    enum class UpdatePollingOutcome {
        Updated,         ///< Signature date changed — fresh signatures installed.
        AlreadyCurrent,  ///< Date unchanged, update tool exited 0 — DB was current.
        Failed,          ///< Date unchanged, update tool exited non-zero — failure.
        Unconfirmed,     ///< 15-second timeout reached without a date change.
    };
    Q_ENUM(UpdatePollingOutcome)

Q_SIGNALS:
    void statusMessage(const QString &message);

    /// Emitted after a scan finishes and the report has been built.
    void scanReportReady();

    /// Emitted when the user clears the tab's log and results.
    void resultsCleared();

    /// Emitted when the startup health check completes.
    void healthCheckFinished();

    /// Emitted when the user requests a scan from this tab's button.
    /// MainWindow handles this by building a single-scanner pipeline.
    void scanRequested(AVRunner::ScannerTab *tab);

    /// Emitted when the user requests an update from this tab's button.
    /// MainWindow handles this by building a single-scanner update pipeline.
    void updateRequested(AVRunner::ScannerTab *tab);

    /// Emitted after the update tool process has finished and the
    /// post-update poll cycle is about to begin.  Lets the MainWindow
    /// switch the consolidated checklist row into the "waiting for
    /// signature confirmation" intermediate state before the final
    /// outcome arrives via updatePollingFinished.
    ///
    /// Routing this through the tab — rather than through the
    /// orchestrator's updateFinished — gives us a single writer per
    /// checklist row.  Previously the orchestrator's updateFinished
    /// would race with updatePollingFinished and overwrite the
    /// AlreadyCurrent terminal state with a "waiting" running state
    /// in the WithSecure fast-exit case, because both signals fire
    /// within the same synchronous emit chain from processFinished.
    void updatePollingStarted();

    /// Emitted after the post-update poll cycle settles.  MainWindow
    /// listens to this to feed the consolidated checklist with the
    /// real outcome instead of trusting the orchestrator's exit-code
    /// heuristic (which doesn't know about async daemon updates).
    void updatePollingFinished(AVRunner::ScannerTab::UpdatePollingOutcome outcome);

public:
    /// Cancel an in-progress post-update poll cycle, and suppress the poll
    /// that a just-killed update process would otherwise start.  Called by
    /// MainWindow when the user aborts an update run; the orchestrator
    /// records the Aborted outcome separately, so this does NOT emit
    /// updatePollingFinished.
    void cancelUpdatePolling();

    /// Set the scan targets from the shared target panel.
    /// Called by MainWindow just before (or when) a scan is started.
    void setTargets(const QStringList &targets);

    /// Returns the current targets (forwarded to ScanSession).
    [[nodiscard]] QStringList targets() const { return m_session.targets(); }

    /// Set optional volume metadata for the current mount targets.
    void setVolumeInfo(const QString &label, const QString &uuid,
                       const QString &device);

    /// Set the full list of scanned volumes (multi-target) for the report.
    void setVolumeInfos(const QList<VolumeInfo> &volumes);

    /// Returns the volume label (e.g. "PRO25H2SAC_C").
    [[nodiscard]] const QString &volumeLabel() const { return m_session.volumeLabel(); }
    [[nodiscard]] QDateTime signatureDate() const { return m_signatureDate; }

    /// Returns the scan report from the last completed scan (empty if none).
    [[nodiscard]] const ScanReport &lastReport() const { return m_session.lastReport(); }

    /// Returns the health check status (Pending until check completes).
    [[nodiscard]] HealthChecker::Status healthStatus() const { return m_healthStatus; }

    /// Returns a human-readable health status message.
    [[nodiscard]] QString healthMessage() const { return m_healthMessage; }

    /// Clear all results, log, and scan report.  Resets the tab to its
    /// initial state.  Emits resultsCleared().
    void clearResults();

    /// Lock or unlock the scan/update buttons externally (e.g. while the
    /// orchestrator pipeline is preparing, before the session starts).
    void setLocked(bool locked);

    /// Append a pre-scan pipeline-step message to this tab's activity log.
    /// Called by MainWindow when the pipeline emits progress for a job
    /// that runs before the actual scanner process — without this the
    /// log stays empty during the FUSE proxy setup and file count, even
    /// on multi-minute pre-scan phases.  The message is prefixed with
    /// the pipeline step name so users see what phase is active.
    void appendPreScanLog(const QString &stepName, const QString &detail);

    /// Update the status label below the scanner controls with a
    /// live pre-scan detail line (e.g. "Vorfilter: find: Suche
    /// Hardlinks: 47 832 Dateien…").  Called from MainWindow on every
    /// jobProgress tick during the pre-scan phase.  ScanSession's own
    /// statusMessage signal still owns the label during scanning —
    /// it'll overwrite whatever the last pre-scan text was as soon
    /// as the scanner actually starts.
    void setPreScanStatus(const QString &text);

    /// Clear the deduplication memory used by appendPreScanLog.  Called
    /// by MainWindow at pipeline start so the very first message of a
    /// new run is never suppressed (it would be if the previous run
    /// ended with the same step name and detail).
    void resetPreScanLogDedup() { m_lastPreScanLog.clear(); }

    /// Determine the age of signature files and update m_sigAgeLabel.
    /// Public so MainWindow can refresh after orchestrated updates.
    /// Delegates the actual on-disk read to ScanSession; the result lands
    /// in onSignatureDateRead().
    void refreshSignatureAge();

    /// Slot: an async signature-date read has started (command-based).
    void onSignatureDateChecking();

    /// Slot: the session delivered an on-disk signature date (invalid if
    /// not found / read failed).
    void onSignatureDateRead(const QDateTime &date);

    void displaySignatureAge(const QDateTime &newest);

    /// Slot: the session's post-update poll has begun.  Switches the tab to
    /// a "checking…" state and forwards updatePollingStarted to MainWindow.
    void onSessionUpdatePollingStarted();

    /// Slot: the session's post-update poll settled with an outcome.  Renders
    /// the detail line, winds the animation down, and forwards the mapped
    /// UpdatePollingOutcome to MainWindow via updatePollingFinished.
    void onSessionUpdateOutcome(AVRunner::UpdateOutcome outcome);

    /// Hide the progress bar + elapsed label and stop the elapsed
    /// timer.  Called from the concrete lifecycle endpoints (scan
    /// finished cleanly, update poll settled) — NOT from
    /// onStateChanged, because the Idle state transition happens
    /// before we know whether a post-update poll is about to start.
    void hideRunAnimation();

private Q_SLOTS:
    void onStartUpdate();
    void onStartScan();
    void onStop();
    void onStateChanged(AVRunner::ProcessController::State state);
    void onProcessFinished(int exitCode, QProcess::ExitStatus status);
    void onScanProgress(qint64 scannedCount, qint64 totalCount);
    void onResourceWarning(AVRunner::ResourceMonitor::Resource res,
                           qint64 available, qint64 threshold);
    void onResourceCritical(AVRunner::ResourceMonitor::Resource res,
                            qint64 available, qint64 threshold);
    void onStallDetected(const QString &message);

private:
    void setupActions();
    void setupUi();
    void connectSession();
    void updateActionState();
    void appendStatusLine(const QString &msg);
    /// Append a line to the log view *only*, without overwriting the
    /// status label (file counter).  Used for asynchronous notifications
    /// that have their own UI surface (the resource banner), so that
    /// the file counter remains visible alongside the warning instead
    /// of getting clobbered by it.
    void appendLogLine(const QString &msg);
    void updateElapsedLabel();
    /// Check for a running update daemon that would block manual updates.
    /// Returns the lock file path that exists, or an empty string if clear.
    [[nodiscard]] QString updateDaemonLockFile() const;
    /// Append the formatted scan report block to the activity log.
    void appendReportToLog(const ScanReport &report);
    /// Check if scan targets are readable; returns false if user cancels.
    [[nodiscard]] bool checkTargetReadability();
    /// Run the licence/service check (deferred from startup).
    /// Calls the callback with true if the check passed or was skipped.
    void runLicenceCheckIfNeeded(std::function<void(bool ok)> callback);

    ScannerProfile    m_profile;
    AVConfig         &m_config;
    ScanSession       m_session;
    KActionCollection *m_actions  { nullptr };

    // ── Health check ─────────────────────────────────────────────────────
    HealthChecker::Status m_healthStatus { HealthChecker::Status::Pending };
    QString m_healthMessage;
    bool m_licenceChecked { false };

    // ── actions ───────────────────────────────────────────────────────────
    QAction *m_updateAction { nullptr };
    QAction *m_scanAction   { nullptr };
    QAction *m_stopAction   { nullptr };
    bool     m_locked       { false };  ///< externally locked (pipeline preparing)

    // ── widgets ───────────────────────────────────────────────────────────
    QLabel          *m_statusLabel   { nullptr };
    QLabel          *m_sigAgeLabel   { nullptr };
    QDateTime        m_signatureDate;
    QLabel          *m_elapsedLabel  { nullptr };  ///< Scan/update elapsed time
    QProgressBar    *m_progressBar   { nullptr };
    QTimer           m_elapsedTimer;               ///< 1 s tick for elapsed display

    /// Start time of the currently-running scan *or* update.  Set when
    /// the controller enters Running, used by updateElapsedLabel().
    /// Independent of m_session.result().startedAt, which only tracks
    /// scans — without this member, an update run would erroneously
    /// resurrect the previous scan's elapsed time in the toolbar.
    QDateTime        m_currentRunStartedAt;
    /// Wall-clock when the post-update signature poll began, so the elapsed
    /// label can show "elapsed (of timeout)" during the poll, mirroring the
    /// overview countdown.  Invalid outside a poll.
    QDateTime        m_updatePollStartedAt;

    KMessageWidget  *m_resourceBanner { nullptr };
    QTabWidget   *m_innerTabs     { nullptr };
    LogView      *m_logView       { nullptr };
    ResultWidget *m_resultWidget  { nullptr };

    /// Last pre-scan log line ("<stepName>│<detail>") — used by
    /// appendPreScanLog() to suppress consecutive duplicates.
    QString       m_lastPreScanLog;
};

} // namespace AVRunner
