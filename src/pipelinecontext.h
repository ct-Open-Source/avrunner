// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "config/scanoptions.h"

#include <QHash>
#include <QSet>
#include <QStringList>

namespace AVRunner {

/**
 * @brief Shared state passed to all jobs in a pipeline.
 *
 * Jobs read and write this context to communicate:
 * - FuseProxyJob adds entries to proxyMounts.
 * - FileCountJob writes fileCount.
 * - ScanJob reads fileCount and scanTargets.
 */
struct PipelineContext {
    QStringList scanTargets;         ///< Updated by FUSE proxy jobs
    QStringList originalTargets;     ///< Preserved for path remap and reports
    qint64      fileCount { 0 };     ///< Set by file count job
    ScanOptions options;
    QString     volumeLabel;
    QString     volumeUuid;
    QString     volumeDevice;

    // ── FUSE proxy state ───────────────────────────────────────────────

    /// Maps proxy mount point → original source path.
    /// One entry per FuseProxyJob that completed successfully.
    /// Example: { "/tmp/avrunner-fuse-aB3x" → "/tmp/avrunner-12345/avrunner-VOL_C/ntfs" }
    QHash<QString, QString> proxyMounts;

    /// Accumulated remaining file count from all proxy pre-scans (excl. ADS).
    qint64      proxyRemaining { 0 };
    /// Total ADS streams exposed by all proxies.
    qint64      proxyAdsStreams { 0 };

    /// Total file count seen by the proxy's pre-scan walker, summed across
    /// all FuseProxyJobs.  This is the file population on the source
    /// filesystem before any filtering — i.e. what a plain `find -type f`
    /// would return on the source.  Used by the report to show what the
    /// pre-filtering saved.
    qint64      prescanTotalFiles { 0 };
    /// Files excluded by NSRL and predicate filters during pre-scan,
    /// summed across all FuseProxyJobs.  prescanTotalFiles - prescanExcluded
    /// is what the proxy mount would expose if --dedup-hardlinks were off;
    /// the actual mount view (and thus the scanner-visible count, kept in
    /// fileCount) is generally smaller because of hardlink dedup.
    qint64      prescanExcluded { 0 };
    /// Hardlink paths hidden by --dedup-hardlinks during pre-scan,
    /// summed across all FuseProxyJobs.  This is the saving the proxy
    /// achieves by collapsing same-inode paths in the mount view.
    qint64      prescanDedupHidden { 0 };

    /// EFS-encrypted files hidden by the proxy on NTFS (efs_encrypted
    /// from mount_ready).  Not scannable — read() returns raw ciphertext.
    qint64      prescanEfsEncrypted { 0 };

    /// Authoritative count of what `find -type f` through the mount
    /// would see, as reported by the proxy in mount_ready.  Summed
    /// across all FuseProxyJobs.  This is the proxy's single source of
    /// truth — it knows about all its own filter layers (dedup,
    /// predicate-chain, NSRL, ADS visibility rules, ads-filter chain)
    /// and aggregates them into one final number we can trust without
    /// re-doing the arithmetic on our side.  See proxy Stufe 9.
    ///
    /// 0 means the proxy didn't supply the field (older proxy version)
    /// — callers fall back to the previous formula
    /// `prescanTotalFiles − prescanExcluded − prescanDedupHidden
    ///   + proxyAdsStreams` in that case.
    qint64      expectedMountFiles { 0 };

    /// True if the symlink filter was implicitly added for NTFS targets.
    bool        implicitSymlinkFilter { false };

    /// NSRL database label and version (set by FuseProxyJob after --nsrl-info).
    QString     nsrlLabel;
    QString     nsrlVersion;

    /// Human-readable list of active pre-filters (for reports).
    [[nodiscard]] QStringList activeFilterNames() const {
        QStringList names;
        if (!options.nsrlDatPath.isEmpty()) {
            if (!nsrlLabel.isEmpty())
                names << QStringLiteral("NSRL: %1").arg(nsrlLabel);
            else if (!nsrlVersion.isEmpty())
                names << QStringLiteral("NSRL: %1").arg(nsrlVersion);
            else {
                const int slash = options.nsrlDatPath.lastIndexOf(QLatin1Char('/'));
                const QString dbName = (slash >= 0)
                    ? options.nsrlDatPath.mid(slash + 1) : options.nsrlDatPath;
                names << QStringLiteral("NSRL (%1)").arg(dbName);
            }
        }
        if (options.exposeAds)
            names << QStringLiteral("NTFS Alternate Data Streams");
        if (implicitSymlinkFilter)
            names << QStringLiteral("NTFS symlink filter");
        if (!options.filterExpr.isEmpty()
            && options.filterExpr != QStringLiteral("-not -type l"))
            names << QStringLiteral("find: %1").arg(options.filterExpr);
        return names;
    }

    /// Remap a path from the proxy mount back to the original source.
    /// Returns the input unchanged if no proxy mapping applies.
    [[nodiscard]] QString remapToOriginal(const QString &proxyPath) const;

    /// Check if a path refers to an ADS file exposed by the proxy.
    /// ADS files end with ':' (e.g. "peter.txt:ads.iso:").
    /// Returns the path of the parent file (without the ADS suffix).
    [[nodiscard]] static bool isAdsPath(const QString &path);
    [[nodiscard]] static QString adsParentPath(const QString &path);

    // ── File list logging (QA/debug) ───────────────────────────────────
    /// All files on the original volume (before proxy filtering).
    /// Only populated when ScanOptions::logFileList is true.
    QSet<QString> enumeratedFiles;

    /// All files visible through the proxy mount (after filtering).
    /// Only populated when logFileList is true AND proxy is active.
    /// Paths are remapped to the original namespace.
    QSet<QString> proxyFiles;

    /// All files accessed by scanners (from FileMonitor / fanotify).
    /// Only populated when ScanOptions::logFileList is true.
    /// Paths are remapped to the original namespace.
    QSet<QString> accessedFiles;

    // ── Cross-scanner peer tracking ────────────────────────────────────
    /// Active scanner-process PIDs by scanner display-name.  Each ScanJob
    /// inserts its PID once the QProcess has started (and clears it
    /// when the scan ends).  Used by scanners with MonitorAllPids=true
    /// to know which *other* PIDs to exclude from their fanotify count,
    /// so they don't pick up file opens from peer scanners sharing the
    /// same FUSE proxy mount.
    QHash<QString, qint64> runningScannerPids;

    /// True when scanners run in parallel (sharing the FUSE proxy mount).
    /// MonitorAllPids profiles (WithSecure) delay arming their fanotify
    /// mark only in this case, to let peers register PIDs for exclusion;
    /// in sequential mode there are no concurrent peers, so the mark is
    /// armed immediately and short scans aren't under-counted.
    bool parallelScan { false };
};

} // namespace AVRunner
