// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "orchestratorjob.h"
#include "pipelinecontext.h"

#include <QProcess>

QT_FORWARD_DECLARE_CLASS(QTimer)

namespace AVRunner {

/**
 * @brief Pipeline job that counts files for the scan progress display.
 *
 * Runs `find <targets> -type f -print` once and tallies newlines in the
 * stdout stream.  The counted total is written into PipelineContext —
 * which field depends on the phase the job was constructed for:
 *
 *   * Phase::Source    — walks the original source filesystem (proxyMounts
 *                        values).  Writes to prescanTotalFiles unless the
 *                        proxy already filled it via mount_ready; in that
 *                        case the job short-circuits to a no-op so we don't
 *                        walk the same tree twice.  Used as the user-visible
 *                        "scan scope" step.
 *   * Phase::Mount     — walks the proxy mount (proxyMounts keys).  Writes
 *                        to fileCount.  This is the count the scanner
 *                        actually sees, after dedup and filtering.  Used as
 *                        the user-visible "filtered scan scope" step.
 *   * Phase::Standalone — walks scanTargets directly (no proxy in pipeline).
 *                         Writes to fileCount.  Single-step pre-scan.
 *
 * Each job instance performs at most ONE find pass.  The pipeline runner
 * arranges them in the right order — Source then Mount when both are
 * present.
 *
 * Live feedback: when the targets are mount roots, `df -i` is queried up
 * front for an inode upper bound; combined with the streaming newline
 * counter this drives a "Counting: N (X%)" detail string fired every
 * 250 ms.  For sub-directory targets only the bare counter shows.  Live
 * ticks go via progressChanged; one activityNote is fired at the start
 * and one at the end so the activity log gets a clean two-line summary
 * per phase instead of dozens of ticks.
 *
 * Why `-print` and not `-printf "\n"`: glibc block-buffers stdout when
 * the destination is a pipe, so emitting just one byte per file means
 * the buffer takes thousands of files to flush.  Full paths give roughly
 * one buffer flush per ~40 files, enough for the live counter to feel
 * continuous.
 */
class FileCountJob : public OrchestratorJob
{
    Q_OBJECT

public:
    enum class Phase {
        Source,     ///< Count files on source FS (proxyMounts values)
        Mount,      ///< Count files visible through proxy mount (proxyMounts keys)
        Standalone, ///< Count scanTargets directly (no proxy active)
    };

    explicit FileCountJob(PipelineContext *ctx, Phase phase,
                          QObject *parent = nullptr);

    void start() override;
    void stop() override;
    [[nodiscard]] QString name() const override;
    [[nodiscard]] QString detail() const override;

private Q_SLOTS:
    void onFindFinished(int exitCode, QProcess::ExitStatus exitStatus);
    void onFindStdoutReadable();
    void onProgressTick();

private:
    void finalize(bool success);

    /// Sum of `df -i`'s IUsed for every target that *is* a mount root.
    /// Returns 0 if any target is not a mount root, df fails, or returns
    /// no useful values.
    [[nodiscard]] qint64 estimateInodeCount(const QStringList &targets) const;

    PipelineContext *m_context;
    Phase            m_phase;
    QProcess         m_findProcess;
    QString          m_detail;
    /// When logFileList QA mode is on, find output is also buffered for
    /// path parsing in onFindFinished.
    QByteArray       m_pathBuffer;

    // ── Live progress ─────────────────────────────────────────────────
    qint64           m_filesCountedSoFar { 0 };
    qint64           m_inodeEstimate     { 0 };  ///< 0 = no estimate
    QTimer          *m_progressTimer     { nullptr };
};

} // namespace AVRunner
