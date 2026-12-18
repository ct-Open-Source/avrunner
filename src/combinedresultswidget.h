// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "consolidatedmodel.h"
#include "skippedmodel.h"
#include "scanresult.h"

#include <QSortFilterProxyModel>
#include <QWidget>

#include <atomic>
#include <memory>

QT_FORWARD_DECLARE_CLASS(QLabel)
QT_FORWARD_DECLARE_CLASS(QTableView)
QT_FORWARD_DECLARE_CLASS(QLineEdit)
QT_FORWARD_DECLARE_CLASS(QToolButton)
QT_FORWARD_DECLARE_CLASS(QButtonGroup)
QT_FORWARD_DECLARE_CLASS(QStackedWidget)
QT_FORWARD_DECLARE_CLASS(QThreadPool)
QT_FORWARD_DECLARE_CLASS(QConcatenateTablesProxyModel)

namespace AVRunner {

/**
 * @brief Proxy over the concatenation of the findings + skipped models.
 *
 * Adds three things on top of QConcatenateTablesProxyModel:
 *   - a category filter (All / Infected / Skipped) via the shared TypeRole,
 *     composing with the inherited free-text filter;
 *   - numeric sorting of the Size column (reads the byte count at UserRole);
 *   - per-row colour (red = infected, orange = skipped) matching the
 *     per-scanner view, while preserving the source models' hash-link and
 *     multi-scanner colour cues;
 *   - neutral column headers (the two source models label column 1
 *     "Signatures" vs "Reason" — here it is "Signature / Reason").
 */
class CombinedFilterProxy : public QSortFilterProxyModel
{
    Q_OBJECT

public:
    enum class TypeFilter { All, Infected, Skipped };

    explicit CombinedFilterProxy(QObject *parent = nullptr)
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

    [[nodiscard]] QVariant data(const QModelIndex &index,
                                int role = Qt::DisplayRole) const override;
    [[nodiscard]] QVariant headerData(int section, Qt::Orientation orientation,
                                      int role = Qt::DisplayRole) const override;

protected:
    [[nodiscard]] bool filterAcceptsRow(
        int sourceRow, const QModelIndex &sourceParent) const override;
    [[nodiscard]] bool lessThan(const QModelIndex &left,
                                const QModelIndex &right) const override;

private:
    TypeFilter m_typeFilter { TypeFilter::All };
    bool       m_negateText { false };
};

/**
 * @brief "Gesamtergebnis" tab — unified view across all scanners.
 *
 * Shows one colour-coded table that concatenates the consolidated
 * infected-findings model (borrowed from ConsolidatedWidget) with this
 * widget's own skipped-files model, plus a category filter
 * (All / Infected / Not scanned) and a free-text filter — the same design
 * as the per-scanner result tabs.
 *
 * It owns the SkippedModel and performs the skipped-files SHA-256
 * hashing, exposing a small feed API (addSkipped / clear /
 * setVolumeLabel / skippedCount / skippedModel).  The infected half is
 * owned and hashed by ConsolidatedWidget; this widget only displays it.
 */
class CombinedResultsWidget : public QWidget
{
    Q_OBJECT

public:
    /// @param findingsModel  Borrowed consolidated infected-findings model
    ///        (owned by ConsolidatedWidget).  May be null (e.g. in tests),
    ///        in which case only skipped files are shown.
    explicit CombinedResultsWidget(ConsolidatedModel *findingsModel,
                                   QWidget *parent = nullptr);
    ~CombinedResultsWidget() override;

    // ── skipped-files feed ────────────────────────────────────────────────
    void addSkipped(const QString &scannerName, const ScanFinding &finding);
    void setVolumeLabel(const QString &label);
    void clear();

    /// Drop queued hash jobs and wait for in-flight ones to finish, releasing
    /// open handles on the scanned volume (call before unmounting).
    void cancelHashing();

    [[nodiscard]] int skippedCount() const;
    [[nodiscard]] SkippedModel *skippedModel() const { return m_skippedModel; }

Q_SIGNALS:
    void skippedCountChanged(int count);
    void hashProgress(int done, int total);

private:
    void setupUi();
    void scheduleHashJob(int row, const QString &filePath);
    /// Fill a skipped row's Size column from a cheap stat (no hash), so the
    /// size shows even though not-scanned files are not hashed eagerly.
    void scheduleSizeJob(const QString &filePath);
    void stretchFileColumn();
    void updateView();           ///< refresh stacked page + filter buttons
    void updateFilterButtons();
    void updateMatchCount();     ///< refresh the visible/total counter

protected:
    void resizeEvent(QResizeEvent *event) override;
    void showEvent(QShowEvent *event) override;

private:
    ConsolidatedModel            *m_findingsModel { nullptr };  ///< borrowed
    SkippedModel                 *m_skippedModel  { nullptr };  ///< owned
    QConcatenateTablesProxyModel *m_concat        { nullptr };
    CombinedFilterProxy          *m_proxyModel    { nullptr };
    QThreadPool                  *m_hashPool      { nullptr };

    // Cancellation flag shared with in-flight hash jobs; see ResultWidget.
    std::shared_ptr<std::atomic<bool>> m_cancelHash
        { std::make_shared<std::atomic<bool>>(false) };
    int                           m_hashTotal { 0 };
    int                           m_hashDone  { 0 };

    QStackedWidget *m_stack       { nullptr };  ///< 0 = empty label, 1 = table
    QButtonGroup   *m_filterGroup { nullptr };
    QToolButton    *m_btnAll      { nullptr };
    QToolButton    *m_btnInfected { nullptr };
    QToolButton    *m_btnSkipped  { nullptr };
    QToolButton    *m_btnNegate   { nullptr };
    QLineEdit      *m_filterEdit  { nullptr };
    QLabel         *m_countLabel  { nullptr };
    QTableView     *m_tableView   { nullptr };
};

} // namespace AVRunner
