// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <algorithm>
#include <QDateTime>
#include <QJsonObject>
#include <QList>
#include <QString>

namespace AVRunner {

/**
 * @brief Identifying info for one scanned volume.
 */
struct VolumeInfo {
    QString label;   ///< Filesystem/volume label (may be empty)
    QString uuid;    ///< Partition UUID
    QString device;  ///< Device path, e.g. /dev/sdb3
};

/**
 * @brief One finding reported by a scanner.
 */
struct ScanFinding {
    enum class Type { Infected, Skipped };  ///< Infected = threat found; Skipped = not scanned

    Type     type      { Type::Infected }; ///< Finding category
    QString  file;        ///< Absolute path of the affected file
    QString  signature;   ///< Malware signature name (Infected only)
    QString  skipReason;  ///< Human-readable reason for skipping (Skipped only)
    QString  status;      ///< Raw status word if present (e.g. "FOUND")
    QString  sha256;      ///< SHA-256 hex digest, filled asynchronously
    qint64   fileSize { -1 }; ///< File size in bytes, filled asynchronously
    QJsonObject raw;      ///< Complete parsed JSON for future extension
};

/**
 * @brief Summary line data (type "summary").
 */
struct ScanSummary {
    int     infectedCount { -1 }; ///< -1 = not yet received
    int     scannedCount  { -1 };
    int     errorCount    { -1 };
    int     itemCount     { -1 }; ///< Sub-objects inside scanned files
                                  ///< (e.g. archive members); -1 = not reported
    QString rawText;              ///< Original summary line(s)
};

/**
 * @brief Aggregated result of one complete scanner run.
 *
 * Populated incrementally by ResultAggregator as JSON events arrive.
 */
struct ScanResult {
    enum class State { Running, Finished, Aborted, Crashed };

    QString     scannerId;      ///< Profile id ("ClamAV", ...)
    QString     scannerName;    ///< Human-readable display name
    QString     targetPath;     ///< Path passed to the scan binary
    QDateTime   startedAt;
    QDateTime   finishedAt;
    State       state { State::Finished };

    QList<ScanFinding> findings;   ///< All findings (Infected + Skipped)
    QList<QString>     warnings;   ///< System warnings (low RAM/disk)
    ScanSummary        summary;

    // ── convenience ───────────────────────────────────────────────────────
    [[nodiscard]] int findingCount() const { return findings.size(); }
    [[nodiscard]] int infectedCount() const {
        return static_cast<int>(std::count_if(findings.begin(), findings.end(),
            [](const ScanFinding &f){ return f.type == ScanFinding::Type::Infected; }));
    }
    [[nodiscard]] int skippedCount() const {
        return static_cast<int>(std::count_if(findings.begin(), findings.end(),
            [](const ScanFinding &f){ return f.type == ScanFinding::Type::Skipped; }));
    }
    [[nodiscard]] bool hasFindings() const { return !findings.isEmpty(); }
    [[nodiscard]] bool isRunning()   const { return state == State::Running; }
};

/**
 * @brief AVRunner's own scan assessment, independent of the scanner's summary.
 *
 * Collected per scanner run and appended to the activity log after the scan.
 * Also included in the consolidated HTML export as a report header.
 */
struct ScanReport {
    // ── Scanner identity ──────────────────────────────────────────────────
    QString scannerName;          ///< Display name (e.g. "IKARUS cmd.scan")
    int     runNumber { 0 };      ///< Stable 1-based run number = the
                                  ///< scanner's position in the orchestrator
                                  ///< session list.  0 = unset (fall back to
                                  ///< list position).
    QString scannerVersion;       ///< Version string extracted from output
    QString engineVersion;        ///< Engine version if distinct from scanner
    QString signatureDate;        ///< Scanner's own raw self-reported VDB/signature string (native format)
    QDateTime signatureDateTime;  ///< Canonical signature timestamp (newest SignatureFiles mtime / SigDate helper)

    // ── Scanner-specific coverage note ─────────────────────────────────
    QString coverageNote;         ///< From ScannerProfile, shown on low coverage
    int     coverageThreshold { 0 }; ///< Profile threshold (0 = use global 90%)
    bool    coverageFromScannerCount { false }; ///< Use the scanner's own
                                  ///< scanned count (not the fanotify count) as
                                  ///< the coverage numerator.  Per-profile
                                  ///< opt-in for scanners whose self-report is
                                  ///< 1:1 with the pre-count (e.g. WithSecure).

    // ── Timing ────────────────────────────────────────────────────────────
    QDateTime startedAt;
    QDateTime finishedAt;
    [[nodiscard]] qint64 durationSecs() const {
        return startedAt.isValid() && finishedAt.isValid()
            ? startedAt.secsTo(finishedAt) : -1;
    }

    // ── Targets & volume info ─────────────────────────────────────────────
    QStringList targetPaths;
    QString volumeLabel;          ///< NTFS volume label (if applicable)
    QString volumeUuid;           ///< Partition UUID (if applicable)
    QString volumeDevice;         ///< Device path, e.g. /dev/sdb3
    QList<VolumeInfo> volumes;    ///< All scanned volumes (multi-target); empty → use the single fields above

    // ── File counts ───────────────────────────────────────────────────────
    qint64 preCountFiles  { -1 }; ///< Files counted by find/filemon before scan
    int    scannerScanned { -1 }; ///< Files the scanner reports as scanned
    int    scannerItems   { -1 }; ///< Sub-objects inside scanned files the
                                  ///< scanner reports (e.g. archive members);
                                  ///< -1 = not reported
    qint64 fileMonitorCount { -1 }; ///< File accesses observed by avrunner-filemon
    bool   fileMonitorSkippedShortScan { false }; ///< Count unavailable because the scan ended before the delayed monitor started
    qint64 adsStreams     { 0 };  ///< ADS streams included in the count
    /// Total files seen by the proxy's pre-scan walker (before NSRL/policy/dedup).
    /// 0 if no proxy was active.
    qint64 prescanTotalFiles { 0 };
    /// Files excluded by NSRL + policy filters during pre-scan.
    /// 0 if no proxy was active.
    qint64 prescanExcluded { 0 };
    /// Hardlink paths hidden by --dedup-hardlinks during pre-scan.
    /// 0 if no proxy was active or --dedup-hardlinks was off.
    qint64 prescanDedupHidden { 0 };
    qint64 prescanEfsEncrypted { 0 };
    int    scannerInfected{ -1 }; ///< Infected count from scanner summary
    int    avrunnerInfected { 0 };///< Infected findings collected by avrunner
    int    avrunnerSkipped  { 0 };///< Skipped findings collected by avrunner

    // ── Scan options ──────────────────────────────────────────────────────
    bool   elevated       { false };
    bool   verboseLog     { false };
    int    maxFileSizeMiB { 0 };  ///< 0 = no limit / scanner default
    bool   scanArchives   { true };
    bool   detectPua      { false };

    // ── Pre-filter info ────────────────────────────────────────────────────
    QStringList preFilters;        ///< Active pre-filters, e.g. "NSRL (nsrl.dat)", "ADS"

    // ── Outcome ───────────────────────────────────────────────────────────
    ScanResult::State state { ScanResult::State::Finished };
    int    exitCode         { -1 };
    int    exitCodeInfected { -1 }; ///< From profile; -1 if profile didn't set it
    QList<int> partialExitCodes;    ///< From profile; exit codes meaning "scan ran, some files skipped"

    /// Overall verdict — three-stage outcome assessment.
    ///
    /// Failed:  scanner did not complete a meaningful scan.
    ///          Triggered by: crash, user abort, unexpected exit code
    ///          (anything other than 0 or exitCodeInfected), or
    ///          bestScannedCount() == 0 (scanner produced no scanned-file
    ///          count at all — it didn't get going).
    ///
    /// Warning: scan completed but with caveats worth flagging.
    ///          Triggered by: hasCoverageWarning() — the scanner accessed
    ///          significantly fewer files (observed via fanotify) than the
    ///          pre-scan count.
    ///
    /// Ok:      scan completed cleanly.  ("Clean" vs. "THREATS FOUND"
    ///          is a separate dimension layered on top of Ok via
    ///          threatsFound(), which consults the scanner's own infected
    ///          count and exit code, not only avrunner's detections.)
    enum class Verdict { Ok, Warning, Failed };

    [[nodiscard]] Verdict verdict() const {
        // Crash or user abort: hard failure.
        if (state != ScanResult::State::Finished)
            return Verdict::Failed;

        // Unexpected exit code: only 0 (clean) and exitCodeInfected
        // (threats found, scanner reports it via this distinct code)
        // are "expected".  Anything else means the scanner is
        // telling us something went wrong — even if state == Finished
        // (QProcess::NormalExit covers any 0..255 exit).
        //
        // Exception: declared "partial scan" codes (e.g. ESET odscan 10 =
        // "some files could not be scanned") mean the scan ran but skipped
        // some files — a coverage Warning below, not a failure.
        const bool isPartial =
            exitCode >= 0 && partialExitCodes.contains(exitCode);
        if (exitCode >= 0 && exitCode != 0 && exitCode != exitCodeInfected
            && !isPartial)
            return Verdict::Failed;

        // No files scanned at all — even if exit code was clean, the
        // scanner produced nothing.  This is the "ESET odscan exit 100
        // before scanning a single file" case from the field report.
        if (bestScannedCount() == 0)
            return Verdict::Failed;

        // Significantly fewer files than expected, or the scanner reported
        // that it had to skip some files (partial exit code).
        if (hasCoverageWarning() || isPartial)
            return Verdict::Warning;

        return Verdict::Ok;
    }

    /// Whether the scan should be reported as "THREATS FOUND".
    ///
    /// This is a separate dimension from verdict() (Ok/Warning/Failed).
    /// It must consult *every* authoritative infection signal, not just
    /// avrunner's own per-file detections: a scanner can report infections
    /// solely through its end-of-scan summary count and/or its exit code
    /// without emitting a per-file line for each hit (e.g. IKARUS without
    /// '-v' prints "13 files infected" but no per-file "detected:" lines).
    /// Keying the verdict on avrunnerInfected alone produced a false
    /// "Clean" in exactly that case.
    [[nodiscard]] bool threatsFound() const {
        return avrunnerInfected > 0
            || scannerInfected > 0
            || (exitCodeInfected >= 0 && exitCode == exitCodeInfected);
    }

    // ── Summary ────────────────────────────────────────────────────────────
    /// Best available scanned file count: scanner's own count if available,
    /// otherwise the fanotify-observed count.
    [[nodiscard]] qint64 bestScannedCount() const {
        if (scannerScanned >= 0) return scannerScanned;
        if (fileMonitorCount >= 0) return fileMonitorCount;
        return -1;
    }

    /// Coverage numerator: how many files the scan is credited with
    /// having examined.  Normally this is avrunner's own fanotify count
    /// (a uniform, scanner-agnostic measure, like-for-like with the
    /// pre-count).  The scanner's *self-reported* count is NOT used by
    /// default because its semantics vary per scanner (e.g. IKARUS counts
    /// an archive as one "file scanned" plus its members as separate
    /// "items"), so it is not comparable to the pre-count and produced
    /// false low-coverage warnings.  A profile may opt in via
    /// coverageFromScannerCount when its self-report IS 1:1 with the
    /// pre-count (WithSecure): there the fanotify count is the fragile one
    /// (timing-sensitive) and the scanner's honest count is more accurate.
    [[nodiscard]] qint64 coverageCount() const {
        if (coverageFromScannerCount && scannerScanned >= 0)
            return scannerScanned;
        return fileMonitorCount;
    }

    /// True if the scan examined significantly fewer files than the
    /// pre-count (below coverageThreshold percent, default 90%).
    [[nodiscard]] bool hasCoverageWarning() const {
        const qint64 n = coverageCount();
        if (preCountFiles <= 0 || n < 0)
            return false;
        const double threshold = (coverageThreshold > 0)
            ? (coverageThreshold / 100.0) : 0.9;
        return n < preCountFiles * threshold;
    }
    [[nodiscard]] int coveragePercent() const {
        const qint64 n = coverageCount();
        if (preCountFiles <= 0 || n < 0) return 100;
        return static_cast<int>(100LL * n / preCountFiles);
    }

    /// Formatted duration as "Xm Ys" or "Xs".
    [[nodiscard]] QString durationString() const {
        const qint64 secs = durationSecs();
        if (secs < 0) return {};
        if (secs >= 60)
            return QStringLiteral("%1m %2s").arg(secs / 60).arg(secs % 60);
        return QStringLiteral("%1s").arg(secs);
    }

    /// Scan speed in files/second (uses best available count).
    [[nodiscard]] double filesPerSecond() const {
        const qint64 secs = durationSecs();
        const qint64 scanned = bestScannedCount();
        if (secs <= 0 || scanned <= 0)
            return 0.0;
        return static_cast<double>(scanned) / secs;
    }
};

} // namespace AVRunner

// Register types for QSignalSpy / Qt meta-type system.
Q_DECLARE_METATYPE(AVRunner::ScanFinding)
Q_DECLARE_METATYPE(AVRunner::ScanSummary)
Q_DECLARE_METATYPE(AVRunner::ScanResult)
Q_DECLARE_METATYPE(AVRunner::ScanReport)
