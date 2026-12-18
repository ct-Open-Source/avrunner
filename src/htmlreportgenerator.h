// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "scanresult.h"

#include <QList>
#include <QPair>
#include <QSet>
#include <QString>

namespace AVRunner {

/// Sentinel stored in a report row's sha256 to mark a hash that was
/// deliberately not computed because the file exceeds the export-time size cap
/// (see ConsolidatedWidget::computeSkippedHashes).  Rendered as
/// "not computed (too large)" in HTML and omitted from JSON (like every
/// non-hash marker).  Not a real hash, so FindingCellRoles::hashIsReal() and
/// the report's realHash() must both treat it as "no hash".
[[nodiscard]] inline QString reportHashTooLargeMarker()
{
    return QStringLiteral("too-large");
}

/// One row of the findings table for report generation.
struct ReportFinding {
    QString       filePath;
    QSet<QString> signatures;
    QSet<QString> scanners;
    QSet<int>     runNumbers;
    QString       sha256;
    qint64        fileSize { -1 };
};

/// One row of the skipped files table for report generation.
struct ReportSkipped {
    QString       filePath;
    QSet<QString> reasons;
    QSet<QString> scanners;
    QString       sha256;
    qint64        fileSize { -1 };
};

/// Build a deduplicated list of findings from scan results.
[[nodiscard]] QList<ReportFinding> collectFindings(
    const QList<QPair<QString, ScanResult>> &results,
    int &hashErrors);

/// Build a deduplicated list of skipped files from scan results.
[[nodiscard]] QList<ReportSkipped> collectSkipped(
    const QList<QPair<QString, ScanResult>> &results);

/// Generate a complete HTML report.
[[nodiscard]] QString generateHtmlReport(
    const QList<ScanReport> &reports,
    QList<ReportFinding> findings,
    const QList<ReportSkipped> &skipped,
    const QString &volumeLabel,
    int hashErrors);

/// Generate a complete JSON report from the same consolidated inputs as
/// generateHtmlReport(), so the two stay in lock-step: per-scanner metadata
/// in "reports", merged findings and skipped files (with sha256/size/scanner)
/// at the root.
[[nodiscard]] QString generateJsonReport(
    const QList<ScanReport> &reports,
    QList<ReportFinding> findings,
    const QList<ReportSkipped> &skipped,
    const QString &volumeLabel,
    int hashErrors);

} // namespace AVRunner
