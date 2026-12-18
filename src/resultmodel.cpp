// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "resultmodel.h"
#include "findingcellroles.h"
#include "pathutils.h"

#include <QColor>
#include <QFont>
#include <QLocale>
#include <QUrl>

// i18n (or its NO_KI18N test shim) comes from findingcellroles.h above.

namespace AVRunner {

/// Human-readable file size: "1.2 MiB", "340 KiB", "42 B".
ResultModel::ResultModel(QObject *parent)
    : QAbstractTableModel(parent)
{}

int ResultModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : m_findings.size();
}

int ResultModel::columnCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : ColumnCount;
}

QVariant ResultModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() >= m_findings.size())
        return {};

    const ScanFinding &f = m_findings.at(index.row());

    if (role == TypeRole)
        return static_cast<int>(f.type);

    // Helper: convert file:// URI to local path, pass through otherwise.
    auto localPath = [](const QString &s) -> QString {
        return s.startsWith(QLatin1String("file://"))
            ? QUrl(s).toLocalFile() : s;
    };

    if (role == Qt::DisplayRole) {
        switch (index.column()) {
        // Per-path label: a scanner tab scans ALL targets, so this view is a
        // multi-volume aggregate too — take each row's label from its own
        // synthetic dir instead of one session-wide label (which showed
        // target 2's findings under target 1's name).
        case ColFile:      return prettifyPath(localPath(f.file));
        case ColSignature:
            return f.type == ScanFinding::Type::Skipped
                ? f.skipReason : f.signature;
        case ColStatus:    return f.status;
        case ColSize:
            if (f.fileSize < 0)
                // Show the "\u2026" placeholder only while a hash (and thus the
                // size) is actually in flight; otherwise leave the cell blank.
                return hashPending(index.row()) ? QVariant(QStringLiteral("\u2026"))
                                                : QVariant();
            return formatFileSize(f.fileSize);
        case ColHash:
            if (!f.sha256.isEmpty()) {
                if (f.sha256 == QLatin1String("n/a"))
                    return i18n("n/a");
                return QVariant(QStringLiteral("%1\u2026").arg(f.sha256.left(16)));
            }
            // Empty hash: either a job is in flight (calculating) or none was
            // scheduled.  Not-scanned files are no longer hashed eagerly, so
            // offer an on-demand "compute" affordance instead of a spinner
            // that would never resolve.
            if (hashPending(index.row()))
                return i18n("calculating\u2026");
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
                        localPath(f.file));
        case ColSize:
            return FindingCellRoles::sizeToolTip(f.fileSize);
        case ColHash:
            // Pending / populated / "n/a" use the shared tooltip; an un-hashed
            // cell that is actionable gets the "compute" hint instead.
            if (f.sha256.isEmpty() && !hashPending(index.row()) && m_hashingEnabled)
                return FindingCellRoles::hashComputeToolTip();
            return FindingCellRoles::hashToolTip(f.sha256);
        case ColSignature: {
            // Full signature (Infected) or skip reason (Skipped) so the
            // user can read it on hover when the column truncates the
            // text — matching the tooltip the consolidated view offers.
            const QString text = f.type == ScanFinding::Type::Skipped
                ? f.skipReason : f.signature;
            if (!text.isEmpty())
                return text;
            break;
        }
        default: break;
        }
    }

    // UserRole: full hash (ColHash) to build the VT URL; raw byte size
    // (ColSize) so ResultFilterProxy can sort the column numerically.
    if (role == Qt::UserRole) {
        if (index.column() == ColHash)
            return f.sha256;
        if (index.column() == ColSize)
            return static_cast<qlonglong>(f.fileSize);
    }

    if (role == Qt::ForegroundRole) {
        if (index.column() == ColHash) {
            const QVariant link = FindingCellRoles::hashForeground(f.sha256);
            if (link.isValid())
                return link;
            // The "compute" affordance is clickable too → same link colour.
            if (f.sha256.isEmpty() && !hashPending(index.row()) && m_hashingEnabled)
                return FindingCellRoles::hashLinkColor();
        }
        // Whole row by type: infected → red, skipped → orange.
        return FindingCellRoles::typeForeground(
            f.type == ScanFinding::Type::Skipped);
    }

    if (role == Qt::FontRole && index.column() == ColHash)
        return FindingCellRoles::hashFont();

    if (role == Qt::TextAlignmentRole && index.column() == ColSize)
        return FindingCellRoles::numericAlignment();

    return {};
}

QVariant ResultModel::headerData(int section, Qt::Orientation orientation,
                                 int role) const
{
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
        return {};

    switch (section) {
    case ColFile:      return i18n("File");
    case ColSignature: return i18n("Signature / Reason");
    case ColStatus:    return i18n("Status");
    case ColSize:      return i18n("Size");
    case ColHash:      return i18n("SHA-256");
    default:           return {};
    }
}

void ResultModel::appendFinding(const ScanFinding &finding)
{
    const int row = m_findings.size();
    beginInsertRows({}, row, row);
    m_findings.append(finding);
    endInsertRows();
}

void ResultModel::setFindings(const QList<ScanFinding> &findings)
{
    beginResetModel();
    m_findings = findings;
    m_pendingHash.clear();
    endResetModel();
}

void ResultModel::clear()
{
    beginResetModel();
    m_findings.clear();
    m_pendingHash.clear();
    endResetModel();
}

void ResultModel::setHashPending(int row)
{
    if (row < 0 || row >= m_findings.size())
        return;
    if (m_pendingHash.contains(row))
        return;                       // already pending — nothing to repaint
    m_pendingHash.insert(row);
    // Repaint Size..Hash (the pending state drives both columns' placeholder).
    Q_EMIT dataChanged(index(row, ColSize), index(row, ColHash),
                       {Qt::DisplayRole, Qt::ToolTipRole, Qt::ForegroundRole});
}

void ResultModel::setHashingEnabled(bool enabled)
{
    if (m_hashingEnabled == enabled)
        return;
    m_hashingEnabled = enabled;
    if (!m_findings.isEmpty())
        Q_EMIT dataChanged(index(0, ColHash),
                           index(m_findings.size() - 1, ColHash),
                           {Qt::DisplayRole, Qt::ToolTipRole, Qt::ForegroundRole});
}

ScanFinding ResultModel::findingAt(int row) const
{
    if (row < 0 || row >= m_findings.size())
        return {};
    return m_findings.at(row);
}

void ResultModel::updateSha256(int row, const QString &hex)
{
    if (row < 0 || row >= m_findings.size())
        return;
    m_findings[row].sha256 = hex;
    m_pendingHash.remove(row);
    const QModelIndex idx = index(row, ColHash);
    Q_EMIT dataChanged(idx, idx, {Qt::DisplayRole, Qt::ToolTipRole,
                                   Qt::UserRole, Qt::ForegroundRole});
}

void ResultModel::updateFileSize(int row, qint64 bytes)
{
    if (row < 0 || row >= m_findings.size())
        return;
    m_findings[row].fileSize = bytes;
    const QModelIndex idx = index(row, ColSize);
    Q_EMIT dataChanged(idx, idx, {Qt::DisplayRole, Qt::ToolTipRole});
}

// ── ResultFilterProxy ─────────────────────────────────────────────────────────

bool ResultFilterProxy::filterAcceptsRow(int sourceRow,
                                         const QModelIndex &sourceParent) const
{
    if (m_typeFilter != TypeFilter::All) {
        const QModelIndex idx =
            sourceModel()->index(sourceRow, 0, sourceParent);
        const auto type = static_cast<ScanFinding::Type>(
            idx.data(ResultModel::TypeRole).toInt());
        const bool wantInfected = (m_typeFilter == TypeFilter::Infected);
        if ((type == ScanFinding::Type::Infected) != wantInfected)
            return false;
    }
    // Apply the inherited text filter (filterKeyColumn / regular expression)
    // on top, so category and free-text filters compose.  When negation is on
    // and a text pattern is actually set, invert the text result.
    const bool textMatch =
        QSortFilterProxyModel::filterAcceptsRow(sourceRow, sourceParent);
    if (m_negateText && !filterRegularExpression().pattern().isEmpty())
        return !textMatch;
    return textMatch;
}

bool ResultFilterProxy::lessThan(const QModelIndex &left,
                                 const QModelIndex &right) const
{
    // Sort the Size column by the raw byte count (UserRole), not the
    // formatted "1.5 KB" string — otherwise it sorts lexicographically.
    if (left.column() == ResultModel::ColSize) {
        return left.data(Qt::UserRole).toLongLong()
             < right.data(Qt::UserRole).toLongLong();
    }
    return QSortFilterProxyModel::lessThan(left, right);
}

} // namespace AVRunner
