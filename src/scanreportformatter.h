// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "scanresult.h"
#include "pathutils.h"

#include <KLocalizedString>

#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QLocale>
#include <QPair>
#include <QString>

namespace AVRunner {

/**
 * @brief Extracts structured label/value pairs from a ScanReport.
 *
 * Centralises the logic that was previously duplicated across
 * ScannerTab (activity log), HtmlReportGenerator, and
 * HeadlessRunner (text + JSON output).
 *
 * Each field is produced as a Row with a label, a value, and an
 * optional section tag for grouping.
 */
class ScanReportFormatter
{
public:
    enum class Section { Header, Counts, Options, PreFilters };

    struct Row {
        Section section;
        QString label;
        QString value;
        bool    warning { false };  ///< True for coverage warnings etc.
    };

    /// Localised outcome text for the report's state + verdict combination.
    ///
    /// Centralises the switch statement that used to live (with subtle
    /// drift) in ScannerTab, HtmlReportGenerator, and the checklist
    /// fail-step handler.  The returned text is suitable for direct
    /// display in any UI surface and never empty.
    ///
    /// @p includeExitCode  If true, appends "  (exit code N)" when the
    ///                     report has a recorded exit code.  Useful in
    ///                     compact contexts (checklist) to suppress;
    ///                     useful in full-report contexts to include.
    [[nodiscard]] static QString outcomeText(const ScanReport &rpt,
                                             bool includeExitCode = true)
    {
        QString outcome;
        switch (rpt.state) {
        case ScanResult::State::Aborted:
            outcome = i18n("Aborted by user");
            break;
        case ScanResult::State::Crashed:
            outcome = i18n("Scanner crashed");
            break;
        case ScanResult::State::Finished:
            switch (rpt.verdict()) {
            case ScanReport::Verdict::Failed:
                outcome = (rpt.bestScannedCount() == 0)
                    ? i18n("Scan failed (no files scanned)")
                    : i18n("Scan failed");
                break;
            case ScanReport::Verdict::Warning:
                outcome = rpt.threatsFound()
                    ? i18n("THREATS FOUND (with warnings)")
                    : i18nc("scan result: no threats, but with warnings",
                            "Clean (with warnings)");
                break;
            case ScanReport::Verdict::Ok:
                outcome = rpt.threatsFound()
                    ? i18n("THREATS FOUND")
                    : i18nc("scan result: no threats", "Clean");
                break;
            }
            break;
        default:
            outcome = i18n("Unknown");
            break;
        }
        if (includeExitCode && rpt.exitCode >= 0)
            outcome += i18nc("appended to outcome text: exit code N",
                             "  (exit code %1)", rpt.exitCode);
        return outcome;
    }

    /// Build the full list of rows from a report.
    [[nodiscard]] static QList<Row> format(const ScanReport &rpt)
    {
        QList<Row> rows;

        // ── Header ──────────────────────────────────────────────────
        QString scannerLine = rpt.scannerName;
        if (!rpt.scannerVersion.isEmpty())
            scannerLine += QStringLiteral("  v") + rpt.scannerVersion;
        if (!rpt.engineVersion.isEmpty()
            && rpt.engineVersion != rpt.scannerVersion)
            scannerLine += QStringLiteral("  (") + rpt.engineVersion + QLatin1Char(')');
        rows.append({ Section::Header, i18n("Scanner"), scannerLine });

        // Canonical signature timestamp, uniform across scanners (date +
        // time, matching the in-app display).  Fall back to the scanner's
        // own raw string only if no canonical timestamp is available.
        if (rpt.signatureDateTime.isValid())
            rows.append({ Section::Header, i18n("Signatures"),
                          QLocale().toString(rpt.signatureDateTime,
                                             QLocale::ShortFormat) });
        else if (!rpt.signatureDate.isEmpty())
            rows.append({ Section::Header, i18n("Signatures"), rpt.signatureDate });

        rows.append({ Section::Header, i18n("Target(s)"),
                      rpt.targetPaths.join(QStringLiteral(", ")) });

        // One line per scanned volume (multi-target); fall back to the
        // single volume fields when the per-volume list is empty.
        const auto fmtVol = [](const QString &label, const QString &uuid,
                               const QString &device) {
            QString s;
            if (!label.isEmpty())  s  = label;
            if (!uuid.isEmpty())   { if (!s.isEmpty()) s += QStringLiteral("  "); s += QStringLiteral("UUID=") + canonicalUuid(uuid); }
            if (!device.isEmpty()) { if (!s.isEmpty()) s += QStringLiteral("  "); s += device; }
            return s;
        };
        QStringList volLines;
        if (!rpt.volumes.isEmpty()) {
            for (const VolumeInfo &v : rpt.volumes) {
                const QString line = fmtVol(v.label, v.uuid, v.device);
                if (!line.isEmpty()) volLines << line;
            }
        } else {
            const QString line = fmtVol(rpt.volumeLabel, rpt.volumeUuid,
                                        rpt.volumeDevice);
            if (!line.isEmpty()) volLines << line;
        }
        if (!volLines.isEmpty())
            rows.append({ Section::Header, i18n("Volume(s)"),
                          volLines.join(QStringLiteral(";  ")) });

        rows.append({ Section::Header, i18n("Duration"), rpt.durationString() });

        if (rpt.filesPerSecond() > 0)
            rows.append({ Section::Header, i18n("Speed"),
                          i18n("%1 files/s",
                               QLocale().toString(rpt.filesPerSecond(), 'f', 0)) });

        // ── Counts ──────────────────────────────────────────────────

        // Pre-filter breakdown (only when a proxy was active and ran a
        // prescan): show where the scanner's workload came from and
        // what the filters saved.  The four numbers tell a story:
        //   Source files       — total files on the source filesystem
        //   Excluded by filter — what NSRL/policy filters removed
        //   Hardlink dedup     — what --dedup-hardlinks collapsed
        //   Pre-count          — what the scanner actually sees in the
        //                        mount view (already measured by
        //                        FileCountJob via find through the mount)
        //
        // Source - Excluded - Dedup ≈ Pre-count (modulo ADS streams,
        // which are added on top of the mount view).
        if (rpt.prescanTotalFiles > 0) {
            rows.append({ Section::Counts, i18n("Source files"),
                          i18n("%1 files",
                               QLocale().toString(rpt.prescanTotalFiles)) });
            if (rpt.prescanExcluded > 0)
                rows.append({ Section::Counts, i18n("Excluded by filters"),
                              i18n("%1 files",
                                   QLocale().toString(rpt.prescanExcluded)) });
            if (rpt.prescanDedupHidden > 0)
                rows.append({ Section::Counts, i18n("Hardlink duplicates hidden"),
                              i18n("%1 files",
                                   QLocale().toString(rpt.prescanDedupHidden)) });
            if (rpt.prescanEfsEncrypted > 0)
                rows.append({ Section::Counts, i18n("EFS encrypted (not scannable)"),
                              i18n("%1 files",
                                   QLocale().toString(rpt.prescanEfsEncrypted)) });
        }

        if (rpt.preCountFiles >= 0) {
            QString countStr;
            if (rpt.preCountFiles == 0 && rpt.prescanExcluded > 0) {
                // All source files were removed by the pre-filters — there was
                // nothing to scan.  Spell that out so the "0" (and the scanner
                // reporting no findings) reads as expected, not as an error.
                countStr =
                    i18n("0 (all source files excluded by the pre-filters)");
            } else {
                countStr = i18n("%1 files",
                                QLocale().toString(rpt.preCountFiles));
                if (rpt.adsStreams > 0)
                    countStr += i18n(" (incl. %1 Alternate Data Streams)",
                                     QLocale().toString(rpt.adsStreams));
            }
            rows.append({ Section::Counts, i18n("Pre-count"), countStr });
        }

        if (rpt.scannerScanned >= 0)
            rows.append({ Section::Counts, i18n("Scanned (scanner)"),
                          i18n("%1 files",
                               QLocale().toString(rpt.scannerScanned)) });

        if (rpt.scannerItems >= 0)
            rows.append({ Section::Counts, i18n("Contained items (scanner)"),
                          i18n("%1 items",
                               QLocale().toString(rpt.scannerItems)) });

        if (rpt.fileMonitorCount >= 0)
            rows.append({ Section::Counts, i18n("Scanned (observed)"),
                          i18n("%1 file accesses",
                               QLocale().toString(rpt.fileMonitorCount)) });
        else if (rpt.fileMonitorSkippedShortScan)
            rows.append({ Section::Counts, i18n("Scanned (observed)"),
                          i18n("not available (scan too short)") });

        if (rpt.hasCoverageWarning()) {
            const int pct = rpt.coveragePercent();
            QString coverageText;
            if (!rpt.coverageNote.isEmpty()) {
                // Scanner-specific explanation from the profile.
                coverageText = QStringLiteral("\u26a0 %1% \u2013 ").arg(pct)
                             + rpt.coverageNote;
            } else {
                coverageText = i18n("\u26a0 %1% \u2013 scanner examined significantly "
                                    "fewer files than expected", pct);
            }
            rows.append({ Section::Counts, i18n("Coverage"),
                          coverageText, true });
        }

        QString infectedText;
        if (rpt.avrunnerInfected > 0) {
            infectedText = QString::number(rpt.avrunnerInfected);
        } else if (rpt.scannerInfected > 0) {
            // No per-file detections were parsed (e.g. IKARUS without
            // '-v'), but the scanner's own summary reported infections.
            // Show that count, qualified, so it does not read as our own
            // per-file tally.
            infectedText = i18nc("%1 = infected count reported by the scanner itself",
                                 "%1 (scanner-reported)",
                                 QString::number(rpt.scannerInfected));
        } else if (rpt.threatsFound()) {
            // Exit code flags infection but neither side gave a count.
            infectedText = i18nc("threats flagged via exit code, no count available",
                                 "detected (no count reported)");
        } else {
            infectedText = QString::number(0);
        }
        rows.append({ Section::Counts, i18n("Infected"), infectedText });

        if (rpt.avrunnerSkipped > 0)
            rows.append({ Section::Counts, i18n("Not scanned"),
                          QString::number(rpt.avrunnerSkipped) });

        // ── Options ─────────────────────────────────────────────────
        QStringList opts;
        if (rpt.elevated)      opts << i18n("elevated privileges");
        if (rpt.maxFileSizeMiB > 0)
            opts << i18n("max file size: %1 MiB", rpt.maxFileSizeMiB);
        if (!rpt.scanArchives) opts << i18n("archives disabled");
        if (rpt.detectPua)     opts << i18n("PUA detection");
        if (rpt.verboseLog)    opts << i18n("verbose logging");

        rows.append({ Section::Options, i18n("Options"),
                      opts.isEmpty() ? i18n("defaults")
                                     : opts.join(QStringLiteral(", ")) });

        // ── Pre-filters ─────────────────────────────────────────────
        if (!rpt.preFilters.isEmpty())
            rows.append({ Section::PreFilters, i18n("Pre-filters"),
                          rpt.preFilters.join(QStringLiteral(", ")) });

        return rows;
    }

    // ── Convenience renderers ───────────────────────────────────────

    /// Render as plain text lines (for activity log / headless text).
    [[nodiscard]] static QStringList toTextLines(const ScanReport &rpt)
    {
        QStringList lines;
        const auto rows = format(rpt);
        // Find max label width for alignment.
        int maxLabel = 0;
        for (const Row &r : rows)
            maxLabel = qMax(maxLabel, r.label.size());

        for (const Row &r : rows)
            lines << QStringLiteral("%1  %2")
                      .arg(r.label + QLatin1Char(':'), -(maxLabel + 1))
                      .arg(r.value);
        return lines;
    }

    /// Render as JSON object.
    /// Per-report metadata as JSON: scanner identity, timing, counts,
    /// options, pre-filters and the outcome (state/verdict/exit code).
    /// Findings and skipped files are deliberately NOT included here — in a
    /// consolidated report they are merged across scanners and emitted once
    /// at the document root by generateJsonReport().
    [[nodiscard]] static QJsonObject reportToJson(const ScanReport &rpt)
    {
        QJsonObject json;

        // Scanner info.
        QJsonObject scanner;
        scanner[QLatin1String("name")]    = rpt.scannerName;
        scanner[QLatin1String("version")] = rpt.scannerVersion;
        if (!rpt.engineVersion.isEmpty())
            scanner[QLatin1String("engine")] = rpt.engineVersion;
        if (rpt.signatureDateTime.isValid())
            scanner[QLatin1String("signature_date")] =
                rpt.signatureDateTime.toString(Qt::ISODate);
        if (!rpt.signatureDate.isEmpty())
            scanner[QLatin1String("signature_db")] = rpt.signatureDate;
        json[QLatin1String("scanner")] = scanner;

        // Targets.
        json[QLatin1String("targets")] = QJsonArray::fromStringList(rpt.targetPaths);

        // Volumes (multi-target).  Always a list — even a single volume is
        // emitted as a one-element array.  Falls back to the single volume
        // fields when the per-volume list is empty (e.g. headless).
        QJsonArray vols;
        if (!rpt.volumes.isEmpty()) {
            for (const VolumeInfo &v : rpt.volumes) {
                QJsonObject o;
                o[QLatin1String("label")]  = v.label;
                o[QLatin1String("uuid")]   = v.uuid;
                o[QLatin1String("device")] = v.device;
                vols.append(o);
            }
        } else if (!rpt.volumeLabel.isEmpty() || !rpt.volumeUuid.isEmpty()
                   || !rpt.volumeDevice.isEmpty()) {
            QJsonObject o;
            o[QLatin1String("label")]  = rpt.volumeLabel;
            o[QLatin1String("uuid")]   = rpt.volumeUuid;
            o[QLatin1String("device")] = rpt.volumeDevice;
            vols.append(o);
        }
        if (!vols.isEmpty())
            json[QLatin1String("volumes")] = vols;

        // Timing.
        QJsonObject timing;
        timing[QLatin1String("start")]      = rpt.startedAt.toString(Qt::ISODate);
        timing[QLatin1String("end")]        = rpt.finishedAt.toString(Qt::ISODate);
        timing[QLatin1String("duration_s")] = rpt.durationSecs();
        if (rpt.filesPerSecond() > 0)
            timing[QLatin1String("files_per_s")] = rpt.filesPerSecond();
        json[QLatin1String("timing")] = timing;

        // Counts.
        QJsonObject counts;
        counts[QLatin1String("pre_count")]          = rpt.preCountFiles;
        counts[QLatin1String("ads_streams")]         = rpt.adsStreams;
        counts[QLatin1String("prescan_total")]       = rpt.prescanTotalFiles;
        counts[QLatin1String("prescan_excluded")]    = rpt.prescanExcluded;
        counts[QLatin1String("prescan_dedup_hidden")] = rpt.prescanDedupHidden;
        counts[QLatin1String("prescan_efs_encrypted")] = rpt.prescanEfsEncrypted;
        counts[QLatin1String("scanned")]            = rpt.scannerScanned;
        counts[QLatin1String("contained_items")]     = rpt.scannerItems;
        counts[QLatin1String("file_monitor_count")]  = rpt.fileMonitorCount;
        if (rpt.fileMonitorCount < 0 && rpt.fileMonitorSkippedShortScan)
            counts[QLatin1String("file_monitor_unavailable")] =
                QLatin1String("scan_too_short");
        counts[QLatin1String("scanner_infected")]    = rpt.scannerInfected;
        counts[QLatin1String("avrunner_infected")]   = rpt.avrunnerInfected;
        counts[QLatin1String("avrunner_skipped")]    = rpt.avrunnerSkipped;
        json[QLatin1String("counts")] = counts;

        // Options.
        QJsonObject opts;
        opts[QLatin1String("elevated")]        = rpt.elevated;
        opts[QLatin1String("verbose")]         = rpt.verboseLog;
        opts[QLatin1String("max_filesize_mib")] = rpt.maxFileSizeMiB;
        opts[QLatin1String("scan_archives")]   = rpt.scanArchives;
        opts[QLatin1String("detect_pua")]      = rpt.detectPua;
        json[QLatin1String("options")] = opts;

        // Pre-filters.
        if (!rpt.preFilters.isEmpty())
            json[QLatin1String("pre_filters")] = QJsonArray::fromStringList(rpt.preFilters);

        // Outcome.
        QString stateStr;
        switch (rpt.state) {
        case ScanResult::State::Finished: stateStr = QLatin1String("finished"); break;
        case ScanResult::State::Aborted:  stateStr = QLatin1String("aborted");  break;
        case ScanResult::State::Crashed:  stateStr = QLatin1String("crashed");  break;
        default:                          stateStr = QLatin1String("unknown");  break;
        }
        json[QLatin1String("state")]     = stateStr;
        json[QLatin1String("exit_code")] = rpt.exitCode;

        // Three-stage verdict layered on top of state.  state is the
        // technical process lifecycle (running/finished/aborted/crashed);
        // verdict is the assessment (ok/warning/failed) computed from
        // state, exit code, and scanned-file count.
        QString verdictStr;
        switch (rpt.verdict()) {
        case ScanReport::Verdict::Ok:      verdictStr = QLatin1String("ok");      break;
        case ScanReport::Verdict::Warning: verdictStr = QLatin1String("warning"); break;
        case ScanReport::Verdict::Failed:  verdictStr = QLatin1String("failed");  break;
        }
        json[QLatin1String("verdict")] = verdictStr;

        // 'clean' kept for backward-compatible JSON consumers, but
        // tightened: clean means verdict==Ok and no threats found by any
        // signal (avrunner detections, scanner summary count, or infected
        // exit code).  Previously this was just (avrunnerInfected==0 &&
        // Ok), which missed scanners that report infections only via their
        // summary/exit code (e.g. IKARUS without '-v').
        json[QLatin1String("clean")]     = (!rpt.threatsFound()
                                            && rpt.verdict() == ScanReport::Verdict::Ok);
        if (rpt.hasCoverageWarning()) {
            json[QLatin1String("coverage_percent")] = rpt.coveragePercent();
            if (!rpt.coverageNote.isEmpty())
                json[QLatin1String("coverage_note")] = rpt.coverageNote;
        }

        return json;
    }
};

} // namespace AVRunner
