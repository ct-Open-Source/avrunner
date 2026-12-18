// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "orchestratorjob.h"
#include "pipelinecontext.h"

#include <QProcess>

QT_FORWARD_DECLARE_CLASS(QSocketNotifier)

namespace AVRunner {

/**
 * @brief Pre-scan pipeline job that starts a FUSE filter proxy for one target.
 *
 * One FuseProxyJob is created per scan target.  It spawns
 * `avrunner-fuse-proxy` with `--progress-fd` and parses JSON-line
 * progress events.  On mount_ready, the job registers the
 * proxy→original mapping in PipelineContext::proxyMounts.
 *
 * The orchestrator replaces scanTargets with the proxy mount points
 * after all FuseProxyJobs have completed.
 */
class FuseProxyJob : public OrchestratorJob
{
    Q_OBJECT

public:
    /// @param sourceTarget  The original scan target (e.g. /tmp/avrunner-12345/.../ntfs)
    /// @param ctx           Shared pipeline context
    explicit FuseProxyJob(const QString &sourceTarget, PipelineContext *ctx,
                          QObject *parent = nullptr);
    ~FuseProxyJob() override;

    void start() override;
    void stop() override;
    [[nodiscard]] QString name() const override;
    [[nodiscard]] QString detail() const override;

    [[nodiscard]] const QString &sourceTarget() const { return m_sourceTarget; }
    [[nodiscard]] const QString &mountPoint() const { return m_mountPoint; }

private Q_SLOTS:
    void onProgressReadable();
    void onStderrReadable();
    void onProcessFinished(int exitCode, QProcess::ExitStatus exitStatus);
    /// Launch/exec-time failures (QProcess::FailedToStart) emit no finished()
    /// signal, so without this the proxy failing to start was completely
    /// silent — no avrunner.log entry, only a brief GUI flash.
    void onProcessError(QProcess::ProcessError error);

private:
    void parseProgressLine(const QByteArray &line);
    void handleStderrLine(const QByteArray &line);
    QStringList buildArguments() const;
    /// Query df -i for an upper-bound inode count on m_sourceTarget's
    /// filesystem.  Returns 0 if no useful estimate is available
    /// (FAT/exFAT, df failure, etc.) so callers can fall back to a
    /// bare counter display.  Also sets m_targetIsSubdir as a side
    /// effect (df reports per-filesystem, so the estimate is only the
    /// target's own count when the target *is* the mount point).
    qint64 estimateSourceInodes();

    QString          m_sourceTarget;    ///< The original source path
    PipelineContext *m_context;
    QProcess         m_process;
    int              m_progressReadFd { -1 };
    int              m_progressWriteFd { -1 };
    QByteArray       m_progressBuffer;
    QByteArray       m_stderrBuffer;     ///< Live stderr line-assembly buffer
    QString          m_stderrLog;        ///< Accumulated stderr (for final error reporting)
    qint64           m_proxyFdHighWater { -1 };  ///< Max 'fds' seen in proxy health lines
    qint64           m_proxyFdLimit { -1 };      ///< 'fd_limit' last reported by the proxy
    bool             m_proxyFdWarned { false };  ///< Near-limit warning emitted once
    QString          m_detail;
    QString          m_mountPoint;      ///< Created by us, passed to proxy
    bool             m_mountReady { false };
    qint64           m_remaining { 0 };  ///< Files remaining after filtering (this job)
    qint64           m_adsStreams { 0 }; ///< ADS streams exposed (this job)
    qint64           m_prescanTotalFiles { 0 }; ///< files field from prescan_done
    qint64           m_prescanExcluded { 0 };   ///< excluded field from prescan_done
    qint64           m_prescanDedupHidden { 0 }; ///< dedup_hidden field from prescan_done
    qint64           m_efsEncrypted { 0 };       ///< efs_encrypted field from mount_ready
    /// expected_mount_files from mount_ready (proxy Stufe 9): the
    /// proxy's authoritative count of what `find -type f` through
    /// the mount would see, with all proxy-side filter layers
    /// already applied.  Used by the FileCountJob Mount-phase
    /// short-circuit; 0 means the proxy didn't supply the field
    /// (older proxy version), then we fall back to the component
    /// formula.
    qint64           m_expectedMountFiles { 0 };
    /// df -i estimate of total inodes on the source filesystem.  Set
    /// once in start(), used by source_walk_progress to render
    /// "X von ~Y" completion hints.  0 = no estimate available.
    qint64           m_sourceInodeEstimate { 0 };
    /// True when m_sourceTarget is a subdirectory of its filesystem (not
    /// the mount point itself).  Then m_sourceInodeEstimate covers the
    /// whole volume, not the target, so the walk display labels it as a
    /// volume-wide figure instead of presenting it as the target total.
    bool             m_targetIsSubdir { false };
    /// Most recent source_walk_progress phase seen — used to fire one
    /// activityNote per phase change rather than per tick.
    QString          m_lastWalkPhase;
    QSocketNotifier *m_notifier { nullptr };
};

} // namespace AVRunner
