// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "htmlreportgenerator.h"
#include "scanreportformatter.h"
#include "hashutils.h"
#include "pathutils.h"

#include <algorithm>

#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>
#include <QTextStream>

#ifdef AVRUNNER_NO_KI18N
#  define i18n(s, ...) QStringLiteral(s)
#  define i18nc(ctx, s, ...) QStringLiteral(s)
#else
#  include <KLocalizedString>
#endif

namespace AVRunner {

/// Render the inner HTML of a report Hash cell for every state: a real hash
/// (VirusTotal link), "n/a" (unreadable), em-dash (archive member), the
/// too-large marker, and the empty "not computed" case (a not-scanned file
/// whose hash was never requested, or the batch was cancelled before reaching
/// it).  Not-scanned files are no longer hashed during the scan, so the
/// not-computed states are the common ones in the skipped table.
static QString hashCellHtml(const QString &sha256)
{
    if (!sha256.isEmpty()
        && sha256 != QLatin1String("n/a")
        && sha256 != QStringLiteral("—")
        && sha256 != reportHashTooLargeMarker()) {
        return QStringLiteral(
            "<a href=\"https://www.virustotal.com/gui/file/%1\">%2…</a>")
            .arg(sha256, sha256.left(16));
    }
    if (sha256 == QLatin1String("n/a"))
        return i18n("n/a");
    if (sha256 == QStringLiteral("—"))
        return QStringLiteral("—");
    if (sha256 == reportHashTooLargeMarker())
        return i18n("not computed (too large)");
    return i18n("not computed");
}

QList<ReportFinding> collectFindings(
    const QList<QPair<QString, ScanResult>> &results,
    int &hashErrors)
{
    // Deduplicate by file path.
    QHash<QString, ReportFinding> byPath;

    for (int i = 0; i < results.size(); ++i) {
        const QString &scannerName = results[i].first;
        const ScanResult &result   = results[i].second;
        const int runNumber        = i + 1;

        for (const ScanFinding &sf : result.findings) {
            if (sf.type != ScanFinding::Type::Infected)
                continue;
            auto it = byPath.find(sf.file);
            if (it == byPath.end()) {
                ReportFinding rf;
                rf.filePath = sf.file;
                rf.signatures.insert(sf.signature);
                rf.scanners.insert(scannerName);
                rf.runNumbers.insert(runNumber);
                byPath.insert(sf.file, rf);
            } else {
                it->signatures.insert(sf.signature);
                it->scanners.insert(scannerName);
                it->runNumbers.insert(runNumber);
            }
        }
    }

    QList<ReportFinding> findings = byPath.values();

    // Compute SHA-256 hashes and file sizes.
    hashErrors = 0;
    for (ReportFinding &f : findings) {
        const HashResult hr = computeFileHash(f.filePath);
        f.sha256   = hr.sha256;
        f.fileSize = hr.fileSize;
        if (hr.isError)
            ++hashErrors;
        // Use the corrected path if fuzzy matching resolved it.
        if (!hr.resolvedPath.isEmpty())
            f.filePath = hr.resolvedPath;
    }

    return findings;
}

// A run that did not finish cleanly must not look like a completed scan in the
// report — mark it so the reader knows its results are partial (we deliberately
// keep the partial findings rather than drop them: a threat flagged before an
// abort is still a real threat).
static QString runStateMark(const ScanReport &rpt)
{
    switch (rpt.state) {
    case ScanResult::State::Aborted:
        return i18n(" — aborted (partial results)");
    case ScanResult::State::Crashed:
        return i18n(" — crashed (partial results)");
    default:
        return {};
    }
}

QList<ReportSkipped> collectSkipped(
    const QList<QPair<QString, ScanResult>> &results)
{
    QHash<QString, ReportSkipped> byPath;

    for (int i = 0; i < results.size(); ++i) {
        const QString &scannerName = results[i].first;
        const ScanResult &result   = results[i].second;

        for (const ScanFinding &sf : result.findings) {
            if (sf.type != ScanFinding::Type::Skipped)
                continue;
            auto it = byPath.find(sf.file);
            if (it == byPath.end()) {
                ReportSkipped rs;
                rs.filePath = sf.file;
                rs.reasons.insert(sf.skipReason);
                rs.scanners.insert(scannerName);
                byPath.insert(sf.file, rs);
            } else {
                it->reasons.insert(sf.skipReason);
                it->scanners.insert(scannerName);
            }
        }
    }

    QList<ReportSkipped> skipped = byPath.values();

    // Compute SHA-256 hashes and file sizes.
    for (ReportSkipped &s : skipped) {
        const HashResult hr = computeFileHash(s.filePath);
        s.sha256   = hr.sha256;
        s.fileSize = hr.fileSize;
    }

    // Sort by file path.
    std::sort(skipped.begin(), skipped.end(),
              [](const ReportSkipped &a, const ReportSkipped &b) {
                  return a.filePath.compare(b.filePath, Qt::CaseInsensitive) < 0;
              });

    return skipped;
}

QString generateHtmlReport(
    const QList<ScanReport> &reports,
    QList<ReportFinding> findings,
    const QList<ReportSkipped> &skipped,
    [[maybe_unused]] const QString &volumeLabel,   // per-path labelling made this
                                                   // redundant here; kept for
                                                   // symmetry with the JSON API
    int hashErrors)
{
    // Sort findings by file path for consistent output.
    std::sort(findings.begin(), findings.end(),
              [](const ReportFinding &a, const ReportFinding &b) {
                  return a.filePath.compare(b.filePath, Qt::CaseInsensitive) < 0;
              });

    QString html;
    QTextStream out(&html);

    out << "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
        << "<meta charset=\"utf-8\">\n"
        << "<title>AVRunner – " << i18n("Report") << "</title>\n"
        << "<style>\n"
        << "body { font-family: sans-serif; font-size: 13px; }\n"
        << "table { border-collapse: collapse; width: 100%; table-layout: fixed; }\n"
        << "th, td { border: 1px solid #ccc; padding: 4px 8px; text-align: left;\n"
        << "         overflow-wrap: break-word; word-break: break-all; }\n"
        << "th { background: #f0f0f0; }\n"
        << "tr:nth-child(even) { background: #f9f9f9; }\n"
        << ".multi { color: #cc0000; font-weight: bold; }\n"
        << ".warning { color: #cc6600; font-weight: bold; }\n"
        << "a { color: #0055cc; }\n"
        << ".run-link { text-decoration: none; }\n"
        << ".toc { margin-bottom: 24px; }\n"
        << ".toc li { margin-bottom: 4px; }\n"
        << ".report-section { margin-bottom: 24px; }\n"
        << ".report-table { width: auto; table-layout: auto; margin-bottom: 16px; }\n"
        << ".report-table th { text-align: right; white-space: nowrap; "
           "padding-right: 12px; width: 1%; word-break: normal; }\n"
        << ".report-table td { text-align: left; word-break: normal; }\n"
        << ".clean-result { background: #e8f5e9; border-left: 4px solid #4caf50;\n"
        << "  padding: 12px 16px; margin: 16px 0; font-size: 14px; }\n"
        << ".build-footer { margin-top: 32px; padding-top: 12px;\n"
        << "  border-top: 1px solid #e0e0e0; color: #888; font-size: 11px; }\n"
        << "</style>\n</head>\n<body>\n"
        << "<h1>AVRunner – " << i18n("Report") << "</h1>\n";

    // ── Target & volume info ─────────────────────────────────────────────
    if (!reports.isEmpty()) {
        const ScanReport &first = reports.first();

        if (!first.targetPaths.isEmpty()) {
            out << "<table class=\"report-table\">\n"
                << "<tr><th>" << i18n("Target(s)") << "</th><td>"
                << first.targetPaths.join(QStringLiteral(", ")).toHtmlEscaped()
                << "</td></tr>\n";

            // One row listing every scanned volume (multi-target), one per
            // line; fall back to the single volume fields when empty.
            const auto fmtVol = [](const QString &label, const QString &uuid,
                                   const QString &device) {
                QString s;
                if (!label.isEmpty()) s = label;
                if (!uuid.isEmpty()) {
                    if (!s.isEmpty()) s += QStringLiteral("  ");
                    s += QStringLiteral("UUID=") + canonicalUuid(uuid);
                }
                if (!device.isEmpty())
                    s += QStringLiteral("  (") + device + QLatin1Char(')');
                return s;
            };
            QStringList volLines;
            if (!first.volumes.isEmpty()) {
                for (const VolumeInfo &v : first.volumes) {
                    const QString line = fmtVol(v.label, v.uuid, v.device);
                    if (!line.isEmpty()) volLines << line.toHtmlEscaped();
                }
            } else {
                const QString line = fmtVol(first.volumeLabel, first.volumeUuid,
                                            first.volumeDevice);
                if (!line.isEmpty()) volLines << line.toHtmlEscaped();
            }
            if (!volLines.isEmpty())
                out << "<tr><th>" << i18n("Volume(s)") << "</th><td>"
                    << volLines.join(QStringLiteral("<br>")) << "</td></tr>\n";
            out << "</table>\n";
        }

        // ── Table of contents ────────────────────────────────────────────
        out << "<nav class=\"toc\">\n"
            << "<h2>" << i18n("Contents") << "</h2>\n<ol>\n";
        for (int i = 0; i < reports.size(); ++i) {
            const ScanReport &rpt = reports.at(i);
            const int num = rpt.runNumber > 0 ? rpt.runNumber : i + 1;
            out << "<li><a href=\"#run-" << num << "\">"
                << rpt.scannerName.toHtmlEscaped()
                << runStateMark(rpt)
                << "</a> – " << rpt.durationString().toHtmlEscaped()
                << ", ";
            if (rpt.avrunnerInfected > 0)
                out << rpt.avrunnerInfected << " " << i18n("findings");
            else if (rpt.threatsFound())
                out << i18nc("TOC entry: scanner flagged threats, no per-file count",
                             "threats found").toHtmlEscaped();
            else
                out << "0 " << i18n("findings");
            out << "</li>\n";
        }
        out << "<li><a href=\"#findings\">"
            << i18n("All findings") << "</a> ("
            << findings.size() << ")</li>\n";
        if (!skipped.isEmpty()) {
            out << "<li><a href=\"#skipped\">"
                << i18n("Scanner warnings") << "</a> ("
                << skipped.size() << ")</li>\n";
        }
        out << "</ol>\n</nav>\n";

        // ── Per-scanner blocks ───────────────────────────────────────────
        out << "<div class=\"report-section\">\n";
        for (int i = 0; i < reports.size(); ++i) {
            const ScanReport &rpt = reports.at(i);
            const int num = rpt.runNumber > 0 ? rpt.runNumber : i + 1;

            out << "<h3 id=\"run-" << num << "\">#" << num << " "
                << rpt.scannerName.toHtmlEscaped() << runStateMark(rpt)
                << "</h3>\n"
                << "<table class=\"report-table\">\n";

            if (rpt.startedAt.isValid())
                out << "<tr><th>" << i18n("Started") << "</th><td>"
                    << QLocale().toString(rpt.startedAt,
                                          QStringLiteral("dd.MM.yyyy HH:mm:ss"))
                       .toHtmlEscaped()
                    << "</td></tr>\n";

            out << "<tr><th>" << i18n("Duration") << "</th><td>"
                << rpt.durationString().toHtmlEscaped();
            if (rpt.filesPerSecond() > 0)
                out << " (" << QLocale().toString(rpt.filesPerSecond(), 'f', 0)
                    << " " << i18n("files/s") << ")";
            out << "</td></tr>\n";

            QString ver = rpt.scannerVersion;
            // Render all report rows from the formatter.
            const auto rows = ScanReportFormatter::format(rpt);
            for (const auto &row : rows) {
                if (row.warning) {
                    out << "<tr><th>" << row.label.toHtmlEscaped()
                        << "</th><td class=\"warning\">"
                        << row.value.toHtmlEscaped() << "</td></tr>\n";
                } else {
                    out << "<tr><th>" << row.label.toHtmlEscaped()
                        << "</th><td>" << row.value.toHtmlEscaped()
                        << "</td></tr>\n";
                }
            }

            // Outcome: see ScanReportFormatter::outcomeText for the
            // single source of truth that this used to duplicate.
            // The HTML report includes the exit code; the toHtmlEscaped
            // step below remains, since the helper returns plain text.
            QString outcome = ScanReportFormatter::outcomeText(rpt);
            out << "<tr><th>" << i18n("Result") << "</th><td>"
                << outcome.toHtmlEscaped() << "</td></tr>\n";

            out << "</table>\n";
        }
        out << "</div>\n";
    }

    // Stable run-number lookup: reports may be in completion order and, once
    // aborted runs are excluded, may have gaps — resolve each run's scanner by
    // its own runNumber, never by list position.
    QHash<int, QString> runToName;
    for (int i = 0; i < reports.size(); ++i) {
        const int rn = reports[i].runNumber > 0 ? reports[i].runNumber : i + 1;
        runToName[rn] = reports[i].scannerName;
    }

    // ── Findings table ───────────────────────────────────────────────────
    out << "<h2 id=\"findings\">" << i18n("Findings") << "</h2>\n"
        << "<table>\n"
        << "<colgroup>"
        << "<col style=\"width:3em\">"
        << "<col>"
        << "<col style=\"width:15em\">"
        << "<col style=\"width:5em\">"
        << "<col style=\"width:11em\">"
        << "</colgroup>\n"
        << "<thead><tr>"
        << "<th>" << i18n("Run") << "</th>"
        << "<th>" << i18n("File") << "</th>"
        << "<th>" << i18n("Virus Signature") << "</th>"
        << "<th>" << i18n("Size") << "</th>"
        << "<th>SHA-256</th>"
        << "</tr></thead>\n<tbody>\n";

    if (findings.isEmpty()) {
        out << "</tbody>\n</table>\n"
            << "<div class=\"clean-result\">"
            << i18n("No threats were found during this scan.")
            << "</div>\n";
    } else {

    for (int row = 0; row < findings.size(); ++row) {
        const ReportFinding &f = findings.at(row);

        // Run number links
        QList<int> sortedRuns(f.runNumbers.begin(), f.runNumbers.end());
        std::sort(sortedRuns.begin(), sortedRuns.end());

        QString runCell;
        for (int r : sortedRuns) {
            if (!runCell.isEmpty()) runCell += QStringLiteral(" ");
            const QString scannerTitle = runToName.value(r).toHtmlEscaped();
            runCell += QStringLiteral(
                "<a href=\"#run-%1\" title=\"%2\" class=\"run-link\">%1</a>")
                    .arg(r).arg(scannerTitle);
        }

        // Signatures
        QStringList sigList(f.signatures.begin(), f.signatures.end());
        sigList.sort();
        const QString signatures = sigList.join(QStringLiteral(", ")).toHtmlEscaped();

        // Size
        const QString sizeCell = formatFileSize(f.fileSize);

        // Hash
        const QString hashCell = hashCellHtml(f.sha256);

        out << "<tr>"
            << "<td style=\"text-align:center\">" << runCell << "</td>"
            << "<td>" << prettifyPath(f.filePath)
                          .toHtmlEscaped() << "</td>"
            << "<td>" << signatures << "</td>"
            << "<td style=\"text-align:right\">"
            << (f.fileSize >= 0 ? sizeCell.toHtmlEscaped()
                                : QStringLiteral("\u2014"))
            << "</td>"
            << "<td>" << hashCell << "</td>"
            << "</tr>\n";
    }

    out << "</tbody>\n</table>\n";

    } // end if (!findings.isEmpty())

    // ── Hash notes ─────────────────────────────────────────────────────────
    // Count archive-member entries (em-dash) separately from real errors (n/a).
    int archiveMembers = 0;
    for (const ReportFinding &f : findings) {
        if (f.sha256 == QStringLiteral("\u2014"))
            ++archiveMembers;
    }

    if (hashErrors > 0) {
        out << "<p style=\"color:#cc6600;font-style:italic;\">"
            << i18n("Note: SHA-256 hashes could not be computed for %1 file(s) "
                    "(n/a). This is typically caused by encoding errors in the "
                    "scanner's file path output.", hashErrors)
            << "</p>\n";
    }

    if (archiveMembers > 0) {
        out << "<p style=\"font-style:italic;\">"
            << i18n("%1 finding(s) are archive contents reported by the scanner "
                    "(\u2014). SHA-256 hashes cannot be computed for individual "
                    "archive members.", archiveMembers)
            << "</p>\n";
    }

    // ── Skipped files ─────────────────────────────────────────────────────
    if (!skipped.isEmpty()) {
        out << "<h2 id=\"skipped\">" << i18n("Scanner Warnings")
            << " (" << skipped.size() << ")</h2>\n";

        // Build scanner name → run number map for linking.
        QHash<QString, int> scannerRunNum;
        for (int i = 0; i < reports.size(); ++i)
            scannerRunNum[reports[i].scannerName] =
                reports[i].runNumber > 0 ? reports[i].runNumber : i + 1;

        out << "<table>\n"
            << "<colgroup>"
            << "<col>"
            << "<col style=\"width:20em\">"
            << "<col style=\"width:8em\">"
            << "<col style=\"width:5em\">"
            << "<col style=\"width:11em\">"
            << "</colgroup>\n"
            << "<thead><tr>"
            << "<th>" << i18n("File") << "</th>"
            << "<th>" << i18n("Reason") << "</th>"
            << "<th>" << i18n("Scanner") << "</th>"
            << "<th>" << i18n("Size") << "</th>"
            << "<th>SHA-256</th>"
            << "</tr></thead>\n<tbody>\n";

        for (const ReportSkipped &s : skipped) {
            out << "<tr>";
            out << "<td>"
                << prettifyPath(s.filePath).toHtmlEscaped()
                << "</td>";

            // Reasons
            QStringList reasonList(s.reasons.begin(), s.reasons.end());
            reasonList.sort();
            out << "<td>" << reasonList.join(QLatin1String(", ")).toHtmlEscaped()
                << "</td>";

            // Scanners — link each name to its scanner block
            QStringList scannerList(s.scanners.begin(), s.scanners.end());
            scannerList.sort();
            out << "<td>";
            for (int si = 0; si < scannerList.size(); ++si) {
                if (si > 0) out << ", ";
                const QString &name = scannerList[si];
                const int runNum = scannerRunNum.value(name, 0);
                if (runNum > 0)
                    out << "<a href=\"#run-" << runNum << "\">"
                        << name.toHtmlEscaped() << "</a>";
                else
                    out << name.toHtmlEscaped();
            }
            out << "</td>";

            // Size
            out << "<td>";
            if (s.fileSize >= 0)
                out << formatFileSize(s.fileSize);
            out << "</td>";

            // Hash
            out << "<td>" << hashCellHtml(s.sha256) << "</td>";

            out << "</tr>\n";
        }

        out << "</tbody>\n</table>\n";

        // Summary table by reason
        QHash<QString, int> reasonCounts;
        for (const ReportSkipped &s : skipped)
            for (const QString &r : s.reasons)
                ++reasonCounts[r];
        QStringList reasons(reasonCounts.keyBegin(), reasonCounts.keyEnd());
        reasons.sort();

        out << "<h3>" << i18n("Summary") << "</h3>\n"
            << "<table style=\"table-layout:auto; width:auto;\">\n"
            << "<thead><tr>"
            << "<th style=\"text-align:left\">" << i18n("Reason") << "</th>"
            << "<th style=\"text-align:right; padding-left:2em;\">"
            << i18n("Count") << "</th>"
            << "</tr></thead>\n<tbody>\n";
        for (const QString &reason : reasons) {
            out << "<tr><td>" << reason.toHtmlEscaped() << "</td>"
                << "<td style=\"text-align:right\">"
                << reasonCounts[reason] << "</td></tr>\n";
        }
        out << "</tbody>\n</table>\n";
    }

    // ── Duplicate files ──────────────────────────────────────────────────
    {
        QHash<QString, QList<int>> byHash;
        for (int row = 0; row < findings.size(); ++row) {
            const QString &hash = findings.at(row).sha256;
            if (hash.isEmpty() || hash == QLatin1String("n/a"))
                continue;
            byHash[hash].append(row);
        }

        QList<QString> dupeHashes;
        for (auto it = byHash.cbegin(); it != byHash.cend(); ++it) {
            if (it.value().size() > 1)
                dupeHashes.append(it.key());
        }

        if (!dupeHashes.isEmpty()) {
            std::sort(dupeHashes.begin(), dupeHashes.end());
            out << "<h2>" << i18n("Duplicate Files") << "</h2>\n"
                << "<p>" << i18n("The following files have identical content "
                                 "(same SHA-256 hash):") << "</p>\n";

            for (const QString &hash : dupeHashes) {
                const QList<int> &rows = byHash[hash];
                out << "<h3>"
                    << "<a href=\"https://www.virustotal.com/gui/file/"
                    << hash << "\">" << hash.left(16)
                    << "\u2026</a></h3>\n<ul>\n";
                for (int row : rows) {
                    out << "<li>"
                        << prettifyPath(findings.at(row).filePath)
                               .toHtmlEscaped()
                        << "</li>\n";
                }
                out << "</ul>\n";
            }
        }
    }

    out << "<p class=\"build-footer\">"
        << i18nc("HTML report footer with build identification — keep terse",
                 "Generated by AVRunner %1 (git %2)",
                 QLatin1String(APP_VERSION),
                 QLatin1String(APP_GIT_COMMIT))
        << "</p>\n";

    out << "</body>\n</html>\n";
    return html;
}

QString generateJsonReport(
    const QList<ScanReport> &reports,
    QList<ReportFinding> findings,
    const QList<ReportSkipped> &skipped,
    const QString &volumeLabel,
    int hashErrors)
{
    // Sort by path for stable output, exactly like generateHtmlReport().
    std::sort(findings.begin(), findings.end(),
              [](const ReportFinding &a, const ReportFinding &b) {
                  return a.filePath.compare(b.filePath, Qt::CaseInsensitive) < 0;
              });
    QList<ReportSkipped> skippedSorted = skipped;
    std::sort(skippedSorted.begin(), skippedSorted.end(),
              [](const ReportSkipped &a, const ReportSkipped &b) {
                  return a.filePath.compare(b.filePath, Qt::CaseInsensitive) < 0;
              });

    const auto setToArray = [](const QSet<QString> &set) {
        QStringList list(set.begin(), set.end());
        list.sort(Qt::CaseInsensitive);
        return QJsonArray::fromStringList(list);
    };
    // Mirror the HTML's "is this a real hash" test so placeholders ("n/a",
    // em-dash for archive members, the too-large marker, empty for
    // not-computed) are omitted rather than serialised.
    const auto realHash = [](const QString &h) {
        return !h.isEmpty() && h != QLatin1String("n/a")
            && h != QStringLiteral("\u2014")
            && h != reportHashTooLargeMarker();
    };

    QJsonObject root;
    if (!volumeLabel.isEmpty())
        root[QLatin1String("volume_label")] = volumeLabel;
    if (hashErrors > 0)
        root[QLatin1String("hash_errors")] = hashErrors;

    // Per-scanner metadata (same fields the HTML shows in each scanner block).
    QJsonArray reportsArr;
    for (const ScanReport &rpt : reports)
        reportsArr.append(ScanReportFormatter::reportToJson(rpt));
    root[QLatin1String("reports")] = reportsArr;

    // Consolidated findings, merged across scanners (the HTML findings table).
    QJsonArray findingsArr;
    for (const ReportFinding &f : findings) {
        QJsonObject obj;
        obj[QLatin1String("file")]       = f.filePath;
        obj[QLatin1String("signatures")] = setToArray(f.signatures);
        obj[QLatin1String("scanners")]   = setToArray(f.scanners);
        QList<int> runs(f.runNumbers.begin(), f.runNumbers.end());
        std::sort(runs.begin(), runs.end());
        QJsonArray runArr;
        for (int r : runs) runArr.append(r);
        obj[QLatin1String("run_numbers")] = runArr;
        if (realHash(f.sha256))
            obj[QLatin1String("sha256")] = f.sha256;
        if (f.fileSize >= 0)
            obj[QLatin1String("file_size")] = f.fileSize;
        findingsArr.append(obj);
    }
    root[QLatin1String("findings")]      = findingsArr;
    root[QLatin1String("finding_count")] = findingsArr.size();

    // Consolidated skipped / not-scanned files (the HTML skipped table).
    QJsonArray skippedArr;
    for (const ReportSkipped &s : skippedSorted) {
        QJsonObject obj;
        obj[QLatin1String("file")]     = s.filePath;
        obj[QLatin1String("reasons")]  = setToArray(s.reasons);
        obj[QLatin1String("scanners")] = setToArray(s.scanners);
        if (realHash(s.sha256))
            obj[QLatin1String("sha256")] = s.sha256;
        if (s.fileSize >= 0)
            obj[QLatin1String("file_size")] = s.fileSize;
        skippedArr.append(obj);
    }
    root[QLatin1String("skipped")]       = skippedArr;
    root[QLatin1String("skipped_count")] = skippedArr.size();

    return QString::fromUtf8(
        QJsonDocument(root).toJson(QJsonDocument::Indented));
}

} // namespace AVRunner
