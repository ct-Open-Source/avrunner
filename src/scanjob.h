// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "orchestratorjob.h"
#include "pipelinecontext.h"
#include "scansession.h"

namespace AVRunner {

/**
 * @brief Pipeline job that wraps a ScanSession scan operation.
 *
 * Adapter between the job interface and the existing ScanSession/
 * ProcessController scan engine.  start() calls session->startScan()
 * with options from the PipelineContext.  Before starting, it injects
 * the pre-counted file count from PipelineContext so the controller
 * skips its own counting.
 *
 * The ScanJob does NOT own the ScanSession — it borrows it.
 */
class ScanJob : public OrchestratorJob
{
    Q_OBJECT

public:
    explicit ScanJob(ScanSession *session, PipelineContext *ctx,
                     QObject *parent = nullptr)
        : OrchestratorJob(parent)
        , m_session(session)
        , m_context(ctx)
    {
        connect(m_session, &ScanSession::scanFinished,
                this, &ScanJob::onScanFinished);

        connect(m_session, &ScanSession::scanProgress,
                this, [this](qint64 scanned, qint64 total) {
                    if (total > 0) {
                        const int pct = static_cast<int>(100 * scanned / total);
                        Q_EMIT progressChanged(QStringLiteral("%1%").arg(pct));
                    }
                });
    }

    void start() override
    {
        setState(State::Running);

        // Inject the current run's file count so the controller doesn't run
        // its own find process.  ALWAYS inject — including 0 when the count
        // could not be determined (e.g. an empty local path) — because the
        // controller's total is otherwise sticky: it is never reset per scan,
        // so a guarded (fileCount > 0) injection would leave a previous scan's
        // count in place when switching to a target that yields no pre-count.
        m_session->controller().setPreCountedFiles(m_context->fileCount);

        // Enable file access logging if requested.
        if (m_context->options.logFileList) {
            m_session->controller().setLogFileAccess(true);
            // Pre-size the set to the known pre-count so the inserts during a
            // large scan (one per accessed file) don't trigger repeated
            // rehash storms on the GUI thread.
            if (m_context->fileCount > 0)
                m_context->accessedFiles.reserve(
                    static_cast<int>(m_context->fileCount));
            connect(&m_session->controller(), &ProcessController::fileAccessed,
                    this, [this](const QString &path) {
                        // Remap proxy-mount paths to the original namespace
                        // *here*, while the scan is running and proxyMounts is
                        // still populated.  This must NOT be deferred to the
                        // end-of-scan coverage diff: the TeardownJob clears
                        // proxyMounts before logFileListDiff() runs, so a
                        // deferred remap silently no-ops and leaves accessed
                        // paths in the proxy namespace — the diff then finds
                        // zero overlap and reports every scanned file as
                        // "skipped".  remapToOriginal() is cheap next to the
                        // file open it shadows, and logFileList is opt-in QA
                        // mode, so per-file remapping here is fine.
                        if (!m_context->proxyMounts.isEmpty())
                            m_context->accessedFiles.insert(
                                m_context->remapToOriginal(path));
                        else
                            m_context->accessedFiles.insert(path);
                    });
        }

        // Apply scan targets from context (FUSE proxy may have rewritten them).
        if (!m_context->scanTargets.isEmpty())
            m_session->setTargets(m_context->scanTargets);

        // The report should show the user's original scan targets, not the
        // internal proxy mount paths the scanner is actually pointed at.
        // originalTargets is empty when no proxy ran, which makes the report
        // fall back to the real (already correct) scan targets.
        m_session->setReportTargets(m_context->originalTargets);

        // Set up path remapping if FUSE proxy is active.
        if (!m_context->proxyMounts.isEmpty()) {
            m_session->aggregator().setPathRemapper(
                [this](const QString &path) {
                    return m_context->remapToOriginal(path);
                });
        }

        // Pass the running-peer-PIDs map so the controller can hand
        // the right exclude list to the filemon helper.  Only matters
        // for profiles with MonitorAllPids=true (currently WithSecure).
        m_session->controller().setPeerScannerPids(&m_context->runningScannerPids);
        m_session->controller().setParallelScan(m_context->parallelScan);

        // Register our *monitored* PID in the running-scanners map so
        // peer scanners' filemon helpers can exclude it.  This is
        // *not* the same as the QProcess PID for client-server
        // scanners like ESET, where the actual file-opening process
        // is a separate daemon (odfeeder).  ProcessController emits
        // monitoredPidReady once it knows which PID its own helper
        // tracks — that's the PID peers need to exclude, because
        // that's the PID the events will appear as.
        const QString displayName = m_session->profile().displayName;
        connect(&m_session->controller(),
                &ProcessController::monitoredPidReady,
                this, [this, displayName](qint64 pid) {
                    if (pid > 0)
                        m_context->runningScannerPids.insert(displayName, pid);
                });

        m_session->startScan(m_context->options);
    }

    void stop() override
    {
        m_session->stop();
    }

    [[nodiscard]] QString name() const override
    {
        return m_session->profile().displayName;
    }

    [[nodiscard]] ScanSession *session() const { return m_session; }

private Q_SLOTS:
    void onScanFinished(const ScanResult &result)
    {
        // Inject pipeline context info into the report.
        ScanReport &rpt = m_session->lastReportMutable();
        rpt.preFilters = m_context->activeFilterNames();
        rpt.adsStreams  = m_context->proxyAdsStreams;
        rpt.prescanTotalFiles  = m_context->prescanTotalFiles;
        rpt.prescanExcluded    = m_context->prescanExcluded;
        rpt.prescanDedupHidden = m_context->prescanDedupHidden;
        rpt.prescanEfsEncrypted = m_context->prescanEfsEncrypted;

        // Remove our PID from the running-peers set.
        m_context->runningScannerPids.remove(m_session->profile().displayName);

        const bool success = (result.state != ScanResult::State::Crashed);
        setState(success ? State::Done : State::Failed);
        Q_EMIT finished(success);
    }

private:
    ScanSession    *m_session;
    PipelineContext *m_context;
};

} // namespace AVRunner
