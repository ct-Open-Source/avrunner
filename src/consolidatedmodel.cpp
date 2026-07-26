// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "mountmanager.h"
#include "consolidatedmodel.h"
#include "findingcellroles.h"
#include "pathutils.h"

#include <QColor>
#include <QFont>
#include <QLocale>
#include <KLocalizedString>

namespace AVRunner {

/// Normalise file paths for deduplication.  Path decoding (file:// URI,
/// URL encoding) is handled upstream by ResultAggregator::decodePath().
/// This function only applies case-insensitive normalisation for NTFS mounts.
static QString normalisePath(const QString &path)
{
    QString p = path;

    // NTFS/exFAT/VFAT are case-insensitive.  Scanners may report the
    // same file with different capitalisation.  Normalise paths on
    // avrunner mounts to lowercase for consistent deduplication.
    if (p.startsWith(MountManager::runtimePrefix())) {
        int slashCount = 0;
        int fsStart = -1;
        for (int i = 0; i < p.size(); ++i) {
            if (p.at(i) == QLatin1Char('/') && ++slashCount == 5) {
                fsStart = i;
                break;
            }
        }
        if (fsStart > 0)
            p = p.left(fsStart) + p.mid(fsStart).toLower();
    }
    return p;
}

/// Human-readable file size: "1.2 MiB", "340 KiB", "42 B".
ConsolidatedModel::ConsolidatedModel(QObject *parent)
    : QAbstractTableModel(parent)
{}

int ConsolidatedModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : m_rows.size();
}

int ConsolidatedModel::columnCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : ColumnCount;
}

QVariant ConsolidatedModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() >= m_rows.size())
        return {};

    const Row &r = m_rows.at(index.row());

    if (role == TypeRole)
        return static_cast<int>(ScanFinding::Type::Infected);

    if (role == Qt::DisplayRole) {
        switch (index.column()) {
        case ColFile:
            // Per-path label: the consolidated view aggregates findings
            // from multiple volumes, so each row must take its label from
            // its own synthetic dir (avrunner-<label>-<dev>), not a single
            // model-wide label (which mislabelled target 2 as target 1).
            return prettifyPath(r.filePath);
        case ColSignatures:
            return QStringList(r.signatures.cbegin(), r.signatures.cend())
                       .join(QStringLiteral(", "));
        case ColScanners:
            return r.scanners.size();
        case ColSize:
            if (r.fileSize < 0)
                return r.sha256.isEmpty() ? QVariant(QStringLiteral("\xe2\x80\xa6"))
                                          : QVariant();
            return formatFileSize(r.fileSize);
        case ColHash:
            if (r.sha256.isEmpty())
                return i18n("calculating\xe2\x80\xa6");
            if (r.sha256 == QLatin1String("n/a"))
                return i18n("n/a");
            return QVariant(QStringLiteral("%1\u2026").arg(r.sha256.left(16)));
        default: break;
        }
    }

    if (role == Qt::ToolTipRole) {
        switch (index.column()) {
        case ColFile:
            return i18n("%1\n\nDouble-click: show in file manager — Right-click for more",
                        r.filePath);
        case ColSignatures:
            // Full signature list, one per line
            return QStringList(r.signatures.cbegin(), r.signatures.cend())
                       .join(QStringLiteral("\n"));
        case ColScanners:
            // List the scanner names
            return QStringList(r.scanners.cbegin(), r.scanners.cend())
                       .join(QStringLiteral("\n"));
        case ColSize:
            return FindingCellRoles::sizeToolTip(r.fileSize);
        case ColHash:
            return FindingCellRoles::hashToolTip(r.sha256);
        default: break;
        }
    }

    if (role == Qt::UserRole) {
        if (index.column() == ColHash)
            return r.sha256;
        if (index.column() == ColSize)
            return r.fileSize;  // raw qint64 for numeric sorting
        return {};
    }

    if (role == Qt::ForegroundRole) {
        if (index.column() == ColHash) {
            const QVariant link = FindingCellRoles::hashForeground(r.sha256);
            if (link.isValid())
                return link;
        }
        // Whole row by type, consistent with the per-scanner view; every
        // consolidated row is an infection.  The scanner count is just a
        // number now — no special colour.
        return FindingCellRoles::typeForeground(/*isSkipped=*/false);
    }

    if (role == Qt::FontRole && index.column() == ColHash)
        return FindingCellRoles::hashFont();

    if (role == Qt::TextAlignmentRole
        && (index.column() == ColSize || index.column() == ColScanners))
        return FindingCellRoles::numericAlignment();

    return {};
}

QVariant ConsolidatedModel::headerData(int section, Qt::Orientation orientation,
                                        int role) const
{
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
        return {};

    switch (section) {
    case ColFile:       return i18n("File");
    case ColSignatures: return i18n("Signatures");
    case ColScanners:   return i18n("Scanners");
    case ColSize:       return i18n("Size");
    case ColHash:       return i18n("SHA-256");
    default:            return {};
    }
}

void ConsolidatedModel::addFinding(const QString &scannerName,
                                    int runNumber,
                                    const ScanFinding &finding)
{
    const QString normalised = normalisePath(finding.file);
    auto it = m_indexByPath.find(normalised);
    if (it == m_indexByPath.end()) {
        // New file — append row.  Store the original path (not lowercased)
        // for display purposes.
        const int row = m_rows.size();
        beginInsertRows({}, row, row);
        Row r;
        // Path is already decoded by ResultAggregator::decodePath().
        r.filePath = finding.file;
        r.signatures.insert(finding.signature);
        r.scanners.insert(scannerName);
        r.runNumbers.insert(runNumber);
        r.sha256 = finding.sha256;
        m_rows.append(r);
        m_indexByPath.insert(normalised, row);
        endInsertRows();
    } else {
        // Existing file — update in place
        const int row = it.value();
        Row &r = m_rows[row];
        r.signatures.insert(finding.signature);
        r.scanners.insert(scannerName);
        r.runNumbers.insert(runNumber);
        if (r.sha256.isEmpty() && !finding.sha256.isEmpty())
            r.sha256 = finding.sha256;
        const QModelIndex left  = index(row, ColSignatures);
        const QModelIndex right = index(row, ColHash);
        Q_EMIT dataChanged(left, right,
                           {Qt::DisplayRole, Qt::ToolTipRole, Qt::ForegroundRole});
    }
}

void ConsolidatedModel::updateSha256(const QString &filePath, const QString &hex)
{
    auto it = m_indexByPath.find(normalisePath(filePath));
    if (it == m_indexByPath.end()) return;
    const int row = it.value();
    m_rows[row].sha256 = hex;
    const QModelIndex idx = index(row, ColHash);
    Q_EMIT dataChanged(idx, idx,
                       {Qt::DisplayRole, Qt::ToolTipRole, Qt::UserRole, Qt::ForegroundRole});
}

void ConsolidatedModel::clear()
{
    beginResetModel();
    m_rows.clear();
    m_indexByPath.clear();
    endResetModel();
}

QString ConsolidatedModel::filePathAt(int row) const
{
    if (row < 0 || row >= m_rows.size()) return {};
    return m_rows.at(row).filePath;
}

QString ConsolidatedModel::sha256At(int row) const
{
    if (row < 0 || row >= m_rows.size()) return {};
    return m_rows.at(row).sha256;
}

qint64 ConsolidatedModel::fileSizeAt(int row) const
{
    if (row < 0 || row >= m_rows.size()) return -1;
    return m_rows.at(row).fileSize;
}

QSet<int> ConsolidatedModel::runNumbersAt(int row) const
{
    if (row < 0 || row >= m_rows.size()) return {};
    return m_rows.at(row).runNumbers;
}

QSet<QString> ConsolidatedModel::scannerNamesAt(int row) const
{
    if (row < 0 || row >= m_rows.size()) return {};
    return m_rows.at(row).scanners;
}

void ConsolidatedModel::updateFileSize(const QString &filePath, qint64 bytes)
{
    auto it = m_indexByPath.find(normalisePath(filePath));
    if (it == m_indexByPath.end()) return;
    const int row = it.value();
    m_rows[row].fileSize = bytes;
    const QModelIndex idx = index(row, ColSize);
    Q_EMIT dataChanged(idx, idx, {Qt::DisplayRole, Qt::ToolTipRole});
}

void ConsolidatedModel::updateFilePath(const QString &oldPath,
                                       const QString &newPath)
{
    const QString normOld = normalisePath(oldPath);
    auto it = m_indexByPath.find(normOld);
    if (it == m_indexByPath.end()) return;
    const int row = it.value();

    m_rows[row].filePath = newPath;
    m_indexByPath.remove(normOld);
    m_indexByPath.insert(normalisePath(newPath), row);

    const QModelIndex idx = index(row, ColFile);
    Q_EMIT dataChanged(idx, idx, {Qt::DisplayRole, Qt::ToolTipRole});
}

} // namespace AVRunner
