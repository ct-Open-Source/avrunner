// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "scanresult.h"

#include <QAbstractTableModel>
#include <QList>
#include <QSortFilterProxyModel>

namespace AVRunner {

/**
 * @brief Table model exposing a list of ScanFindings.
 *
 * Columns:
 *   0  File path
 *   1  Signature name
 *   2  Status
 *   3  SHA-256 (first 16 hex chars + "…"; filled asynchronously)
 *
 * The SHA-256 column cell is styled as a clickable link via Qt::ForegroundRole
 * + Qt::UserRole data carrying the full hash.  The view connects
 * doubleClicked to open VirusTotal.
 *
 * Rows are appended incrementally via appendFinding(); SHA-256 is updated
 * later via updateSha256() once the background job completes.
 */
class ResultModel : public QAbstractTableModel
{
    Q_OBJECT

public:
    enum Column {
        ColFile      = 0,
        ColSignature = 1,
        ColStatus    = 2,
        ColSize      = 3,
        ColHash      = 4,
        ColumnCount
    };

    /// Custom roles.  TypeRole exposes the ScanFinding::Type (as int) on
    /// every column so a proxy can filter rows by category (infected vs
    /// skipped) independently of the visible text.
    enum Roles {
        TypeRole = Qt::UserRole + 1
    };

    explicit ResultModel(QObject *parent = nullptr);

    [[nodiscard]] int rowCount(const QModelIndex &parent = {}) const override;
    [[nodiscard]] int columnCount(const QModelIndex &parent = {}) const override;
    [[nodiscard]] QVariant data(const QModelIndex &index,
                                int role = Qt::DisplayRole) const override;
    [[nodiscard]] QVariant headerData(int section, Qt::Orientation orientation,
                                      int role = Qt::DisplayRole) const override;

    void appendFinding(const ScanFinding &finding);
    void setFindings(const QList<ScanFinding> &findings);
    void clear();

    [[nodiscard]] ScanFinding findingAt(int row) const;

    /// Called from ResultWidget when the background SHA-256 job finishes.
    void updateSha256(int row, const QString &hex);

    /// Called from ResultWidget when the file size has been determined.
    void updateFileSize(int row, qint64 bytes);

    /// Set the volume label used for prettifying NTFS paths.
    void setVolumeLabel(const QString &label) { m_volumeLabel = label; }

private:
    QList<ScanFinding> m_findings;
    QString m_volumeLabel;
};

/**
 * @brief Proxy combining the built-in text filter with a category filter.
 *
 * The category filter selects All / Infected / Skipped rows via
 * ResultModel::TypeRole; the text filter (filterKeyColumn -1, set by the
 * widget) still applies on top, so the two compose.
 */
class ResultFilterProxy : public QSortFilterProxyModel
{
    Q_OBJECT

public:
    enum class TypeFilter { All, Infected, Skipped };

    explicit ResultFilterProxy(QObject *parent = nullptr)
        : QSortFilterProxyModel(parent) {}

    void setTypeFilter(TypeFilter f) {
        if (m_typeFilter == f) return;
        m_typeFilter = f;
        invalidate();       // public, non-deprecated; portable to Qt 6.4+
    }
    [[nodiscard]] TypeFilter typeFilter() const { return m_typeFilter; }

    /// When enabled, the free-text filter is inverted: rows that match the
    /// text are hidden and the rest are shown.  No-op while the text is empty.
    void setTextFilterNegated(bool on) {
        if (m_negateText == on) return;
        m_negateText = on;
        invalidate();       // public, non-deprecated; portable to Qt 6.4+
    }
    [[nodiscard]] bool textFilterNegated() const { return m_negateText; }

protected:
    [[nodiscard]] bool filterAcceptsRow(
        int sourceRow, const QModelIndex &sourceParent) const override;
    [[nodiscard]] bool lessThan(const QModelIndex &left,
                                const QModelIndex &right) const override;

private:
    TypeFilter m_typeFilter { TypeFilter::All };
    bool       m_negateText { false };
};

} // namespace AVRunner
