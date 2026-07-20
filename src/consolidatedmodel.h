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

/**
 * @brief Table model for the consolidated findings view.
 *
 * Aggregates findings from all scanners and runs. Each unique file path
 * appears exactly once. Signatures from multiple scanners are collected
 * and the scanner count is tracked.
 *
 * Columns:
 *   0  File path
 *   1  Signatures  (comma-separated, elided to column width, full text as tooltip)
 *   2  Scanner count
 *   3  SHA-256     (first 16 chars + "…"; full hash as UserRole; VirusTotal on double-click)
 *
 * Thread-safety: all methods must be called from the GUI thread.
 */
class ConsolidatedModel : public QAbstractTableModel
{
    Q_OBJECT

public:
    enum Column {
        ColFile       = 0,
        ColSignatures = 1,
        ColScanners   = 2,
        ColSize       = 3,
        ColHash       = 4,
        ColumnCount
    };

    /// Custom roles.  TypeRole exposes the finding category (always
    /// Infected for this model) as int, matching ResultModel/SkippedModel,
    /// so a single proxy can filter/colour a concatenation of all three
    /// by category.  Value must stay in sync across those models.
    enum Roles {
        TypeRole = Qt::UserRole + 1
    };

    explicit ConsolidatedModel(QObject *parent = nullptr);

    // ── QAbstractTableModel interface ─────────────────────────────────────
    [[nodiscard]] int rowCount(const QModelIndex &parent = {}) const override;
    [[nodiscard]] int columnCount(const QModelIndex &parent = {}) const override;
    [[nodiscard]] QVariant data(const QModelIndex &index,
                                int role = Qt::DisplayRole) const override;
    [[nodiscard]] QVariant headerData(int section, Qt::Orientation orientation,
                                      int role = Qt::DisplayRole) const override;

    // ── mutation ──────────────────────────────────────────────────────────

    /**
     * @brief Add or update a finding from a specific scanner.
     * If the file path is new, a row is appended.
     * If the file path already exists, the signature set and scanner count
     * are updated in-place.
     * @param scannerName  Display name of the reporting scanner.
     * @param runNumber    1-based scan run number.
     * @param finding      The finding to incorporate.
     */
    void addFinding(const QString &scannerName, int runNumber,
                    const ScanFinding &finding);

    /**
     * @brief Update the SHA-256 hash for the row with the given file path.
     * Called from the background hash job in ConsolidatedWidget.
     */
    void updateSha256(const QString &filePath, const QString &hex);

    /**
     * @brief Update the file size for the row with the given file path.
     */
    void updateFileSize(const QString &filePath, qint64 bytes);

    /// Update the file path of a finding (e.g. after renaming).
    /// Updates the display and the internal index.
    void updateFilePath(const QString &oldPath, const QString &newPath);

    /// Remove all rows.
    void clear();

    /// Total number of unique findings currently in the model.
    [[nodiscard]] int findingCount() const { return m_rows.size(); }

    /// Return the file path for the given row (for hash scheduling).
    [[nodiscard]] QString filePathAt(int row) const;

    /// Return the full SHA-256 for the given row (may be empty).
    [[nodiscard]] QString sha256At(int row) const;

    /// Return the file size for the given row (-1 if unknown).
    [[nodiscard]] qint64 fileSizeAt(int row) const;

    /// Run numbers (1-based) that reported the finding at this row.
    [[nodiscard]] QSet<int> runNumbersAt(int row) const;

    /// Scanner display names that reported the finding at this row.
    [[nodiscard]] QSet<QString> scannerNamesAt(int row) const;

    /// Set the volume label used for prettifying NTFS paths.
    void setVolumeLabel(const QString &label) { m_volumeLabel = label; }

    /// Get the volume label.
    [[nodiscard]] const QString &volumeLabel() const { return m_volumeLabel; }

private:
    struct Row {
        QString       filePath;
        QSet<QString> signatures;   ///< All unique signature names seen
        QSet<QString> scanners;     ///< Scanner display names that reported this file
        QSet<int>     runNumbers;   ///< Run numbers (1-based) that reported this file
        QString       sha256;       ///< Filled asynchronously
        qint64        fileSize { -1 }; ///< File size in bytes
    };

    QList<Row>            m_rows;
    QHash<QString, int>   m_indexByPath;  ///< filePath → index in m_rows
    QString               m_volumeLabel;
};

} // namespace AVRunner
