// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "mountmanager.h"
#include "skippedmodel.h"
#include "htmlreportgenerator.h"
#include "findingcellroles.h"
#include "pathutils.h"

#include <KLocalizedString>

#include <QColor>
#include <QFont>
#include <QLocale>

namespace AVRunner {


SkippedModel::SkippedModel(QObject *parent)
    : QAbstractTableModel(parent)
{
}

int SkippedModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : m_rows.size();
}

int SkippedModel::columnCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : ColumnCount;
}

QString SkippedModel::normalisePath(const QString &path) const
{
    // Case-insensitive on avrunner mounts (NTFS).
    if (path.startsWith(MountManager::runtimePrefix()))
        return path.toLower();
    return path;
}

QVariant SkippedModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() >= m_rows.size())
        return {};

    const Row &r = m_rows.at(index.row());

    if (role == TypeRole)
        return static_cast<int>(ScanFinding::Type::Skipped);

    if (role == Qt::DisplayRole) {
        switch (index.column()) {
        case ColFile:
            // Per-path label — see ConsolidatedModel: aggregated multi-
            // volume view must not force one model-wide volume label.
            return prettifyPath(r.filePath);
        case ColReason: {
            QStringList list(r.reasons.begin(), r.reasons.end());
            list.sort();
            return list.join(QLatin1String(", "));
        }
        case ColScanner:
            // Display the *count*; the full list of scanner names is
            // available via the tooltip below.  This matches what the
            // ConsolidatedModel does for its ColScanners column and
            // keeps the (narrow) column from being truncated when
            // several scanners flag the same file.
            return r.scanners.size();
        case ColSize:
            if (r.fileSize < 0)
                // "\u2026" only while a hash (and thus the size) is in flight.
                return r.hashPending ? QVariant(QStringLiteral("\u2026"))
                                     : QVariant();
            return formatFileSize(r.fileSize);
        case ColHash:
            if (!r.sha256.isEmpty()) {
                if (r.sha256 == QLatin1String("n/a"))
                    return QStringLiteral("n/a");
                return QString(r.sha256.left(16) + QStringLiteral("\u2026"));
            }
            // Not-scanned files are not hashed eagerly: offer an on-demand
            // "compute" affordance (unless a click already started one, or
            // hashing is disabled this session).
            if (r.hashPending)
                return QStringLiteral("\u2026");
            if (m_hashingEnabled)
                return FindingCellRoles::hashComputeLabel();
            return QStringLiteral("\u2014");
        default: break;
        }
    }

    if (role == Qt::ToolTipRole) {
        switch (index.column()) {
        case ColFile:
            return i18n("%1\n\nDouble-click: show in file manager — Right-click for more",
                        r.filePath);
        case ColReason: {
            QStringList list(r.reasons.begin(), r.reasons.end());
            list.sort();
            return list.join(QLatin1Char('\n'));
        }
        case ColScanner: {
            // Full list of scanners that flagged this file, one per
            // line — same treatment as the consolidated-findings model.
            QStringList list(r.scanners.begin(), r.scanners.end());
            list.sort();
            return list.join(QLatin1Char('\n'));
        }
        case ColHash:
            if (r.sha256.isEmpty() && !r.hashPending && m_hashingEnabled)
                return FindingCellRoles::hashComputeToolTip();
            return FindingCellRoles::hashToolTip(r.sha256);
        case ColSize:
            return FindingCellRoles::sizeToolTip(r.fileSize);
        default: break;
        }
    }

    if (role == Qt::UserRole) {
        if (index.column() == ColHash)
            return r.sha256;
        if (index.column() == ColSize)
            return r.fileSize;
        return {};
    }

    if (role == Qt::ForegroundRole) {
        if (index.column() == ColHash) {
            const QVariant link = FindingCellRoles::hashForeground(r.sha256);
            if (link.isValid())
                return link;
            // The "compute" affordance is clickable too → same link colour.
            if (r.sha256.isEmpty() && !r.hashPending && m_hashingEnabled)
                return FindingCellRoles::hashLinkColor();
        }
        // Whole row by type, consistent with the per-scanner view; every
        // row here is a skipped / not-scanned file.  The scanner count is
        // just a number now — no special colour.
        return FindingCellRoles::typeForeground(/*isSkipped=*/true);
    }

    if (role == Qt::FontRole && index.column() == ColHash)
        return FindingCellRoles::hashFont();

    if (role == Qt::TextAlignmentRole
        && (index.column() == ColSize || index.column() == ColScanner))
        return FindingCellRoles::numericAlignment();

    return {};
}

QVariant SkippedModel::headerData(int section, Qt::Orientation orientation,
                                   int role) const
{
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
        return {};

    switch (section) {
    case ColFile:    return i18n("File");
    case ColReason:  return i18n("Reason");
    case ColScanner: return i18n("Scanners");
    case ColSize:    return i18n("Size");
    case ColHash:    return QStringLiteral("SHA-256");
    default:         return {};
    }
}

void SkippedModel::addSkipped(const QString &scannerName,
                               const ScanFinding &finding)
{
    const QString normalised = normalisePath(finding.file);
    auto it = m_indexByPath.find(normalised);

    if (it == m_indexByPath.end()) {
        const int row = m_rows.size();
        beginInsertRows({}, row, row);
        Row r;
        r.filePath = finding.file;
        r.reasons.insert(finding.skipReason);
        r.scanners.insert(scannerName);
        m_rows.append(r);
        m_indexByPath.insert(normalised, row);
        endInsertRows();
    } else {
        const int row = it.value();
        Row &r = m_rows[row];
        r.reasons.insert(finding.skipReason);
        r.scanners.insert(scannerName);
        const QModelIndex topLeft = index(row, ColReason);
        const QModelIndex bottomRight = index(row, ColScanner);
        Q_EMIT dataChanged(topLeft, bottomRight, {Qt::DisplayRole});
    }
}

void SkippedModel::updateSha256(const QString &filePath, const QString &hex)
{
    const QString normalised = normalisePath(filePath);
    auto it = m_indexByPath.find(normalised);
    if (it == m_indexByPath.end()) return;
    const int row = it.value();
    m_rows[row].sha256 = hex;
    m_rows[row].hashPending = false;
    const QModelIndex idx = index(row, ColHash);
    Q_EMIT dataChanged(idx, idx, {Qt::DisplayRole, Qt::ToolTipRole, Qt::UserRole,
                                   Qt::ForegroundRole});
}

void SkippedModel::setHashPending(const QString &filePath)
{
    const QString normalised = normalisePath(filePath);
    auto it = m_indexByPath.find(normalised);
    if (it == m_indexByPath.end()) return;
    const int row = it.value();
    if (m_rows[row].hashPending)
        return;
    m_rows[row].hashPending = true;
    Q_EMIT dataChanged(index(row, ColSize), index(row, ColHash),
                       {Qt::DisplayRole, Qt::ToolTipRole, Qt::ForegroundRole});
}

void SkippedModel::setHashingEnabled(bool enabled)
{
    if (m_hashingEnabled == enabled)
        return;
    m_hashingEnabled = enabled;
    if (!m_rows.isEmpty())
        Q_EMIT dataChanged(index(0, ColHash), index(m_rows.size() - 1, ColHash),
                           {Qt::DisplayRole, Qt::ToolTipRole, Qt::ForegroundRole});
}

void SkippedModel::updateFileSize(const QString &filePath, qint64 bytes)
{
    const QString normalised = normalisePath(filePath);
    auto it = m_indexByPath.find(normalised);
    if (it == m_indexByPath.end()) return;
    const int row = it.value();
    m_rows[row].fileSize = bytes;
    const QModelIndex idx = index(row, ColSize);
    Q_EMIT dataChanged(idx, idx, {Qt::DisplayRole, Qt::ToolTipRole, Qt::UserRole});
}

void SkippedModel::clear()
{
    if (m_rows.isEmpty()) return;
    beginResetModel();
    m_rows.clear();
    m_indexByPath.clear();
    endResetModel();
}

QString SkippedModel::filePathAt(int row) const
{
    if (row < 0 || row >= m_rows.size()) return {};
    return m_rows.at(row).filePath;
}

QHash<QString, int> SkippedModel::reasonSummary() const
{
    QHash<QString, int> summary;
    for (const Row &r : m_rows) {
        for (const QString &reason : r.reasons)
            ++summary[reason];
    }
    return summary;
}

QList<ReportSkipped> SkippedModel::collectForReport() const
{
    QList<ReportSkipped> result;
    result.reserve(m_rows.size());
    for (const Row &r : m_rows) {
        ReportSkipped rs;
        rs.filePath = r.filePath;
        rs.reasons  = r.reasons;
        rs.scanners = r.scanners;
        rs.sha256   = r.sha256;
        rs.fileSize = r.fileSize;
        result.append(rs);
    }
    return result;
}

} // namespace AVRunner
