// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "pipelinerunner.h"

#include <QLoggingCategory>

namespace AVRunner {

Q_LOGGING_CATEGORY(lcPipeline, "avrunner.pipeline")

PipelineRunner::PipelineRunner(QObject *parent)
    : QObject(parent)
{
}

PipelineRunner::~PipelineRunner()
{
    // Jobs are parented to us (added via addXxxJob), so Qt deletes them.
}

// -- Job registration ---------------------------------------------------------

void PipelineRunner::addPreScanJob(OrchestratorJob *job)
{
    job->setParent(this);
    m_preScanJobs.append(job);
}

void PipelineRunner::addScanJob(OrchestratorJob *job)
{
    job->setParent(this);
    m_scanJobs.append(job);
}

void PipelineRunner::addPostScanJob(OrchestratorJob *job)
{
    job->setParent(this);
    m_postScanJobs.append(job);
}

QList<OrchestratorJob *> PipelineRunner::allJobs() const
{
    QList<OrchestratorJob *> all;
    all.reserve(m_preScanJobs.size() + m_scanJobs.size() + m_postScanJobs.size());
    all << m_preScanJobs << m_scanJobs << m_postScanJobs;
    return all;
}

int PipelineRunner::jobCount() const
{
    return m_preScanJobs.size() + m_scanJobs.size() + m_postScanJobs.size();
}

int PipelineRunner::indexOf(OrchestratorJob *job) const
{
    int idx = m_preScanJobs.indexOf(job);
    if (idx >= 0)
        return idx;

    idx = m_scanJobs.indexOf(job);
    if (idx >= 0)
        return m_preScanJobs.size() + idx;

    idx = m_postScanJobs.indexOf(job);
    if (idx >= 0)
        return m_preScanJobs.size() + m_scanJobs.size() + idx;

    return -1;
}

// -- Run / Stop ---------------------------------------------------------------

void PipelineRunner::run(Mode mode)
{
    Q_ASSERT(m_context);

    m_mode         = mode;
    m_running      = true;
    m_stopped      = false;
    m_failedJobName.clear();
    m_preScanNext  = 0;
    m_scanNext     = 0;
    m_scanDone     = 0;
    m_postScanNext = 0;

    // Wire up signals for all jobs.
    const auto jobs = allJobs();
    for (int i = 0; i < jobs.size(); ++i) {
        auto *job = jobs[i];
        connect(job, &OrchestratorJob::finished,
                this, [this, job](bool success) {
                    onJobFinished(job, success);
                });
        connect(job, &OrchestratorJob::progressChanged,
                this, [this, job](const QString &detail) {
                    const int idx = indexOf(job);
                    if (idx >= 0)
                        Q_EMIT jobProgress(idx, detail);
                });
        connect(job, &OrchestratorJob::activityNote,
                this, [this, job](const QString &note) {
                    const int idx = indexOf(job);
                    if (idx >= 0)
                        Q_EMIT jobActivityNote(idx, note);
                });
    }

    qCInfo(lcPipeline) << "Pipeline started:" << m_preScanJobs.size() << "pre-scan,"
                       << m_scanJobs.size() << "scan,"
                       << m_postScanJobs.size() << "post-scan jobs,"
                       << "mode:" << (mode == Parallel ? "parallel" : "sequential");

    m_pipelineTimer.start();

    if (!m_preScanJobs.isEmpty()) {
        startNextPreScan();
    } else {
        startScanPhase();
    }
}

void PipelineRunner::stop()
{
    qCInfo(lcPipeline) << "Pipeline stop requested";
    m_stopped = true;

    // Stop all currently running jobs.
    const auto jobs = allJobs();
    for (auto *job : jobs) {
        if (job->state() == OrchestratorJob::State::Running)
            job->stop();
    }
}

// -- Phase transitions --------------------------------------------------------

void PipelineRunner::startNextPreScan()
{
    if (m_stopped) {
        finishPipeline();
        return;
    }
    if (m_preScanNext >= m_preScanJobs.size()) {
        startScanPhase();
        return;
    }

    auto *job = m_preScanJobs[m_preScanNext];
    job->setState(OrchestratorJob::State::Running);
    qCInfo(lcPipeline) << "Pre-scan job starting:" << job->name();
    job->start();
}

void PipelineRunner::startScanPhase()
{
    if (m_stopped) {
        finishPipeline();
        return;
    }

    // Run the pre-to-scan callback (e.g. rewrite targets after FUSE proxy).
    if (m_preToScanCb)
        m_preToScanCb();

    if (m_scanJobs.isEmpty()) {
        startNextPostScan();
        return;
    }

    if (m_mode == Parallel) {
        qCInfo(lcPipeline) << "Starting" << m_scanJobs.size() << "scan jobs in parallel";
        for (auto *job : m_scanJobs) {
            job->setState(OrchestratorJob::State::Running);
            job->start();
        }
    } else {
        startNextScanSequential();
    }
}

void PipelineRunner::startNextScanSequential()
{
    if (m_stopped) {
        finishPipeline();
        return;
    }
    if (m_scanNext >= m_scanJobs.size()) {
        startNextPostScan();
        return;
    }

    auto *job = m_scanJobs[m_scanNext];
    job->setState(OrchestratorJob::State::Running);
    qCInfo(lcPipeline) << "Scan job starting (sequential):" << job->name();
    job->start();
}

void PipelineRunner::startNextPostScan()
{
    if (m_postScanNext >= m_postScanJobs.size()) {
        finishPipeline();
        return;
    }

    auto *job = m_postScanJobs[m_postScanNext];
    job->setState(OrchestratorJob::State::Running);
    qCInfo(lcPipeline) << "Post-scan job starting:" << job->name();
    job->start();
}

// -- Job completion -----------------------------------------------------------

void PipelineRunner::onJobFinished(OrchestratorJob *job, bool success)
{
    job->setState(success ? OrchestratorJob::State::Done
                          : OrchestratorJob::State::Failed);

    const int idx = indexOf(job);
    const qint64 ms = job->elapsedMs();
    const QString duration = ms >= 0
        ? QStringLiteral("%1.%2s").arg(ms / 1000).arg(ms % 1000, 3, 10, QLatin1Char('0'))
        : QStringLiteral("n/a");
    qCInfo(lcPipeline) << "Job finished:" << job->name()
                       << (success ? "(ok)" : "(failed)")
                       << "duration:" << duration
                       << "index:" << idx;
    Q_EMIT jobFinished(idx, success);

    if (m_stopped) {
        // Mark remaining pending jobs as skipped.
        const auto jobs = allJobs();
        bool allDone = true;
        for (auto *j : jobs) {
            if (j->state() == OrchestratorJob::State::Running) {
                allDone = false;  // Still waiting for a running job to finish
            } else if (j->state() == OrchestratorJob::State::Pending) {
                j->setState(OrchestratorJob::State::Skipped);
            }
        }
        if (allDone)
            finishPipeline();
        return;
    }

    // Determine which phase this job belongs to and advance.
    if (m_preScanJobs.contains(job)) {
        ++m_preScanNext;
        if (!success) {
            // Pre-scan failure aborts the pipeline.
            qCWarning(lcPipeline) << "Pre-scan job failed, aborting pipeline:" << job->name();
            m_stopped = true;
            m_failedJobName = job->name();
            finishPipeline();
            return;
        }
        startNextPreScan();
    } else if (m_scanJobs.contains(job)) {
        ++m_scanDone;
        if (m_mode == Parallel) {
            if (m_scanDone >= m_scanJobs.size())
                startNextPostScan();
        } else {
            ++m_scanNext;
            startNextScanSequential();
        }
    } else if (m_postScanJobs.contains(job)) {
        ++m_postScanNext;
        startNextPostScan();
    }
}

void PipelineRunner::finishPipeline()
{
    if (!m_running)
        return;  // Guard against double finish

    m_running = false;
    const qint64 ms = m_pipelineTimer.elapsed();
    qCInfo(lcPipeline) << "Pipeline finished"
                       << (m_stopped ? "(stopped)" : "(completed)")
                       << "total:" << QStringLiteral("%1.%2s")
                              .arg(ms / 1000)
                              .arg(ms % 1000, 3, 10, QLatin1Char('0'));
    Q_EMIT finished();
}

} // namespace AVRunner
