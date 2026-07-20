// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "scanresult.h"

#include <QAbstractTableModel>
#include <QHash>
#include <QList>
#include <QSet>
#include <QString>

namespace AVRunner {

struct ReportSkipped;

/**
 * @brief Table model for the skipped files view.
 *
 * Aggregates skipped files from all scanners. Each unique file path
 * appears exactly once. If multiple scanners skipped the same file,
 * all reasons are collected.
 *
 * Columns:
 *   0  File path
 *   1  Skip reason (comma-separated if multiple)
 *   2  Scanner(s) that skipped it
 *   3  File size
 *   4  SHA-256
 */
class SkippedModel : public QAbstractTableModel
{
    Q_OBJECT

public:
    enum Column {
        ColFile    = 0,
        ColReason  = 1,
        ColScanner = 2,
        ColSize    = 3,
        ColHash    = 4,
        ColumnCount
    };

    /// Custom roles.  TypeRole exposes the finding category (always
    /// Skipped for this model) as int, matching ResultModel/ConsolidatedModel,
    /// so a single proxy can filter/colour a concatenation by category.
    enum Roles {
        TypeRole = Qt::UserRole + 1
    };

    explicit SkippedModel(QObject *parent = nullptr);

    // ── QAbstractTableModel interface ─────────────────────────────────────
    [[nodiscard]] int rowCount(const QModelIndex &parent = {}) const override;
    [[nodiscard]] int columnCount(const QModelIndex &parent = {}) const override;
    [[nodiscard]] QVariant data(const QModelIndex &index,
                                int role = Qt::DisplayRole) const override;
    [[nodiscard]] QVariant headerData(int section, Qt::Orientation orientation,
                                      int role = Qt::DisplayRole) const override;

    // ── mutation ──────────────────────────────────────────────────────────
    void addSkipped(const QString &scannerName, const ScanFinding &finding);
    void updateSha256(const QString &filePath, const QString &hex);
    void updateFileSize(const QString &filePath, qint64 bytes);
    void clear();

    [[nodiscard]] int skippedCount() const { return m_rows.size(); }
    [[nodiscard]] QString filePathAt(int row) const;
    void setVolumeLabel(const QString &label) { m_volumeLabel = label; }

    /// Summary of skip reasons: reason → count.
    [[nodiscard]] QHash<QString, int> reasonSummary() const;

    /// Collect data for HTML report generation.
    [[nodiscard]] QList<ReportSkipped> collectForReport() const;

private:
    struct Row {
        QString       filePath;
        QSet<QString> reasons;
        QSet<QString> scanners;
        QString       sha256;
        qint64        fileSize { -1 };
    };

    [[nodiscard]] QString normalisePath(const QString &path) const;

    QList<Row>            m_rows;
    QHash<QString, int>   m_indexByPath;
    QString               m_volumeLabel;
};

} // namespace AVRunner
