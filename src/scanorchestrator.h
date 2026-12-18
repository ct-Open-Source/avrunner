// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "config/avconfig.h"
#include "config/scanoptions.h"
#include "pipelinecontext.h"
#include "pipelinerunner.h"
#include "powerinhibitor.h"
#include "scansession.h"

#include <QHash>
#include <QList>
#include <QObject>
#include <QStringList>

namespace AVRunner {

class ScanJob;

/// Per-scanner result of a signature-update run.  The settled outcome
/// (UpdateOutcome, defined in scansession.h) incorporates the post-update
/// signature-confirmation poll, plus first-class "not attempted" values
/// (offline, aborted) so every scanner always ends with exactly one.
struct ScannerUpdateResult {
    QString       scannerId;
    QString       displayName;
    UpdateOutcome outcome { UpdateOutcome::Skipped };
};

/**
 * @brief Runs multiple ScanSessions sequentially or in parallel.
 *
 * Internally uses PipelineRunner with FileCountJob + ScanJobs.
 * The external API is unchanged from the pre-pipeline version.
 *
 * Two ways to populate the session list:
 *
 * 1. addScanner() -- creates and owns a new ScanSession (headless mode).
 * 2. addSession() -- borrows an existing ScanSession without taking
 *    ownership (GUI mode, where ScannerTab owns the sessions).
 *
 * Supports both scans and signature updates.
 */
class ScanOrchestrator : public QObject
{
    Q_OBJECT

public:
    enum Mode {
        Sequential,  ///< One scanner at a time, in order added.
        Parallel,    ///< All scanners start simultaneously.
    };
    Q_ENUM(Mode)

    explicit ScanOrchestrator(QObject *parent = nullptr);
    ~ScanOrchestrator() override;

    /// Create and own a new ScanSession (headless mode).
    ScanSession *addScanner(const ScannerProfile &profile,
                            const ParserProfile &parserProfile);

    /// Borrow an existing ScanSession without taking ownership (GUI mode).
    /// The caller must ensure the session outlives the orchestrator.
    void addSession(ScanSession *session);

    /// Set targets for all owned sessions.
    /// Has no effect on borrowed sessions (they get targets from their tab).
    void setTargets(const QStringList &targets);

    /// Indicate that at least one scan target is on an NTFS volume.
    void setHasNtfsTargets(bool ntfs) { m_hasNtfsTargets = ntfs; }

    /// Set volume info for all owned sessions.
    void setVolumeInfo(const QString &label, const QString &uuid,
                       const QString &device);

    /// Set the full list of scanned volumes (multi-target) for all owned
    /// sessions.  Complements setVolumeInfo(); the report shows all of
    /// these, while the single setVolumeInfo() value stays the primary one
    /// used for the consolidated header and coverage.
    void setVolumeInfos(const QList<VolumeInfo> &volumes);

    /// Set terminate timeout for all sessions.
    void setTerminateTimeoutMs(int ms);

    /// Start scans on all sessions in the given mode.
    void startAllScans(Mode mode, const ScanOptions &options,
                       bool skipFileCount = false);

    /// Check if the system has internet connectivity.
    /// Returns true if online or status is unknown (graceful fallback).
    /// Returns false only if definitely offline.
    [[nodiscard]] static bool isNetworkAvailable();

    /// Start signature updates on all sessions (always parallel).
    void startAllUpdates();

    /// Record a single scanner's settled update outcome into the run.  Fed
    /// by onSessionUpdateOutcome() from ScanSession::updateOutcome (Stage 2a:
    /// the poll still lives in ScannerTab, which reports to its session).
    /// Idempotent per session and ignored once the run is no longer active,
    /// so a late poll firing after an abort cannot resurrect a finished run.
    void notifyUpdateOutcome(ScanSession *session, UpdateOutcome outcome);

    /// Abort a running update: every not-yet-settled scanner is marked
    /// Aborted, any still-running update process is stopped, and the run is
    /// finished through the normal updateRunFinished() path.  The caller is
    /// responsible for cancelling any GUI-side poll cycles first.
    void abortUpdates();

    /// True while a signature-update run is in progress.
    [[nodiscard]] bool isUpdatingRun() const { return m_updateRunActive; }

    /// Stop all running sessions.
    void stopAll();

    /// Alias for startAllScans() (backward compat with HeadlessRunner).
    void startAll(Mode mode, const ScanOptions &options) { startAllScans(mode, options, true); }

    [[nodiscard]] const QList<ScanSession *> &sessions() const { return m_sessions; }
    [[nodiscard]] bool isRunning() const;
    [[nodiscard]] int completedCount() const { return m_completed; }
    [[nodiscard]] int totalCount() const { return m_sessions.size(); }
    [[nodiscard]] bool wasStopped() const { return m_stopped; }

    /// Name of the job that caused the pipeline to abort (empty if user-stopped).
    [[nodiscard]] QString failedJobName() const {
        return m_pipeline ? m_pipeline->failedJobName() : QString();
    }

    /// Disconnect all signals from borrowed sessions.
    /// Call before deleteLater() to avoid stale connections.
    void disconnectSessions();

    /// Access the pipeline runner (for checklist integration).
    /// Returns nullptr before startAllScans() is called.
    [[nodiscard]] PipelineRunner *pipeline() const { return m_pipeline; }

Q_SIGNALS:
    /// Emitted when a single scan session finishes.
    void sessionFinished(int index, const AVRunner::ScanReport &report);

    /// Emitted when a single update finishes.
    void updateFinished(int index, bool success);

    /// Emitted when all sessions have finished (scans or updates).
    void allFinished();

    /// Emitted exactly once when a signature-update run has fully settled —
    /// for normal completion, offline-skip, and abort alike.  Carries one
    /// result per scanner, in session order.  This is the single
    /// authoritative "update run done" signal the GUI tears down on.
    void updateRunFinished(const QList<AVRunner::ScannerUpdateResult> &results);

    /// Forwarded scan progress from individual sessions.
    void progress(int index, qint64 scannedCount, qint64 totalCount);

private Q_SLOTS:
    void onUpdateProcessFinished(int exitCode, QProcess::ExitStatus status);

    /// Receives a session's settled update outcome and feeds it into the run
    /// via notifyUpdateOutcome().  Replaces the old MainWindow forwarding.
    void onSessionUpdateOutcome(AVRunner::UpdateOutcome outcome);

private:
    void logFileListDiff();

    /// Build the result list and emit updateRunFinished() exactly once,
    /// then reset all update-run state.  Safe to call from the offline path,
    /// the all-settled path, and abortUpdates().
    void finishUpdateRun();

private:
    QList<ScanSession *> m_sessions;
    QList<bool>          m_owned;       ///< true if we created it, false if borrowed

    QStringList          m_targets;
    QString              m_volumeLabel;
    QString              m_volumeUuid;
    QString              m_volumeDevice;
    QList<VolumeInfo>    m_volumeInfos;
    int                  m_terminateTimeoutMs { 5000 };
    int                  m_completed  { 0 };
    bool                 m_isUpdating { false };
    bool                 m_stopped    { false };  ///< user pressed Stop

    // ── Update-run lifecycle (owner of completion + abort) ────────────────
    bool                 m_updateRunActive { false };
    QHash<ScanSession *, UpdateOutcome> m_updateOutcomes; ///< settled scanners
    bool                 m_hasNtfsTargets { false };
    bool                 m_active     { false };  ///< orchestrator has been started
    bool                 m_sessionsDisconnected { false };  ///< disconnectSessions() ran
    PowerInhibitor       m_inhibitor;

    // Pipeline infrastructure (created in startAllScans, destroyed on finish)
    PipelineRunner      *m_pipeline { nullptr };
    PipelineContext      m_pipelineContext;
};

} // namespace AVRunner
