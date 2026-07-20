// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "orchestratorjob.h"
#include "pipelinecontext.h"

#include <QElapsedTimer>
#include <QList>
#include <QObject>

#include <functional>

namespace AVRunner {

/**
 * @brief Runs an ordered list of OrchestratorJobs in three phases.
 *
 * Phase layout:
 *   1. Pre-scan  (always sequential): FUSE proxy setup, file count, ...
 *   2. Scan      (sequential or parallel per scanMode): scanner jobs
 *   3. Post-scan (always sequential): FUSE teardown, result preparation, ...
 *
 * Jobs are added to one of the three phases via addPreScanJob(),
 * addScanJob(), addPostScanJob().  The runner exposes allJobs() in
 * pipeline order so the checklist can be built with a simple loop.
 *
 * Usage:
 * @code
 *   PipelineRunner runner;
 *   runner.setContext(&ctx);
 *   runner.addPreScanJob(fileCountJob);
 *   runner.addScanJob(scanJobA);
 *   runner.addScanJob(scanJobB);
 *   runner.addPostScanJob(resultsJob);
 *   runner.run(PipelineRunner::Parallel);
 * @endcode
 */
class PipelineRunner : public QObject
{
    Q_OBJECT

public:
    enum Mode { Sequential, Parallel };
    Q_ENUM(Mode)

    explicit PipelineRunner(QObject *parent = nullptr);
    ~PipelineRunner() override;

    /// Set the shared context.  Must be called before run().
    /// The runner does NOT take ownership — the caller manages lifetime.
    void setContext(PipelineContext *ctx) { m_context = ctx; }
    [[nodiscard]] PipelineContext *context() const { return m_context; }

    /// Add a job to the pre-scan phase (always sequential).
    void addPreScanJob(OrchestratorJob *job);

    /// Add a job to the scan phase (sequential or parallel per mode).
    void addScanJob(OrchestratorJob *job);

    /// Add a job to the post-scan phase (always sequential).
    void addPostScanJob(OrchestratorJob *job);

    /// All jobs in pipeline order: preScan + scan + postScan.
    [[nodiscard]] QList<OrchestratorJob *> allJobs() const;

    /// Total number of jobs.
    [[nodiscard]] int jobCount() const;

    /// Index of a job in the pipeline-order list.
    [[nodiscard]] int indexOf(OrchestratorJob *job) const;

    /// Set an optional callback that runs after all pre-scan jobs
    /// and before the scan phase starts.  Used by the orchestrator
    /// to rewrite scan targets after FUSE proxy setup.
    void setPreToScanCallback(std::function<void()> cb) { m_preToScanCb = std::move(cb); }

    /// Start the pipeline.
    void run(Mode mode);

    /// Stop all running jobs and abort the pipeline.
    void stop();

    [[nodiscard]] bool isRunning() const { return m_running; }
    [[nodiscard]] bool wasStopped() const { return m_stopped; }

    /// Name of the job that caused the pipeline to abort (empty if user-stopped or completed).
    [[nodiscard]] QString failedJobName() const { return m_failedJobName; }

Q_SIGNALS:
    /// Emitted when all jobs have finished (or were stopped).
    void finished();

    /// Emitted when a job's state changes — for checklist updates.
    /// @p index is the position in allJobs().
    void jobFinished(int index, bool success);

    /// Forwarded from OrchestratorJob::progressChanged.
    /// @p index is the position in allJobs().
    void jobProgress(int index, const QString &detail);

    /// Forwarded from OrchestratorJob::activityNote.
    /// @p index is the position in allJobs().
    void jobActivityNote(int index, const QString &note);

private:
    void startNextPreScan();
    void startScanPhase();
    void startNextScanSequential();
    void startNextPostScan();
    void onJobFinished(OrchestratorJob *job, bool success);
    void finishPipeline();

    QList<OrchestratorJob *> m_preScanJobs;
    QList<OrchestratorJob *> m_scanJobs;
    QList<OrchestratorJob *> m_postScanJobs;

    PipelineContext *m_context { nullptr };
    Mode  m_mode    { Sequential };
    bool  m_running { false };
    bool  m_stopped { false };
    QString m_failedJobName;
    QElapsedTimer m_pipelineTimer;
    std::function<void()> m_preToScanCb;

    // Phase tracking
    int   m_preScanNext  { 0 };
    int   m_scanNext     { 0 };  ///< For sequential scan mode
    int   m_scanDone     { 0 };  ///< Completed scan jobs (parallel + sequential)
    int   m_postScanNext { 0 };
};

} // namespace AVRunner
