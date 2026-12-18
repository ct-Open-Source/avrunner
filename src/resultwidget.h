// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "resultaggregator.h"
#include "resultmodel.h"
#include "scanresult.h"

#include <QWidget>

#include <atomic>
#include <memory>

QT_FORWARD_DECLARE_CLASS(QLabel)
QT_FORWARD_DECLARE_CLASS(QTableView)
QT_FORWARD_DECLARE_CLASS(QLineEdit)
QT_FORWARD_DECLARE_CLASS(QToolButton)
QT_FORWARD_DECLARE_CLASS(QButtonGroup)
QT_FORWARD_DECLARE_CLASS(QThreadPool)

namespace AVRunner {

/**
 * @brief Displays the aggregated results of a scanner run.
 *
 * Layout (flat — no sub-tabs):
 *
 *   ┌─ toolbar ──────────────────────────────────────────────────────────────┐
 *   │  [All (5)] [Infected (3)] [Not scanned (2)]   [Filter…]      State: …  │
 *   ├─ findings table ───────────────────────────────────────────────────────┤
 *   │  File │ Signature / Reason │ Status │ SHA-256                          │
 *   └────────────────────────────────────────────────────────────────────────┘
 *
 * The category buttons are checkable and mutually exclusive; their counts
 * double as a filter (driving ResultFilterProxy).  Infected findings are
 * shown in red, Skipped (not-scanned) in orange.
 */
class ResultWidget : public QWidget
{
    Q_OBJECT

public:
    explicit ResultWidget(QWidget *parent = nullptr);
    ~ResultWidget() override;

    void connectAggregator(ResultAggregator *aggregator);
    void displayResult(const ScanResult &result);
    void clearResult();

    /// Drop queued hash jobs and wait for in-flight ones to finish, releasing
    /// any open handles on the scanned volume.  Call before unmounting so the
    /// background hash threads do not keep the mount busy.
    void cancelHashing();

    /// Set the volume label for prettifying NTFS paths.
    void setVolumeLabel(const QString &label);

public Q_SLOTS:
    void onFindingAdded(const AVRunner::ScanFinding &finding);
    void onSummaryUpdated(const AVRunner::ScanSummary &summary);
    void onScanFinished(const AVRunner::ScanResult &result);
    void onScanBegun(const QString &scannerName, const QString &targetPath);

private Q_SLOTS:
    void onFilterChanged(const QString &text);
    void onTableDoubleClicked(const QModelIndex &index);

private:
    void setupUi();
    void updateHeader();
    void updateFilterButtons();
    void updateMatchCount();
    void scheduleHashJob(int row, const QString &filePath);
    /// Fill a row's Size column from a cheap stat (no hash) — used for findings
    /// that are not eagerly hashed, so their size still shows.
    void scheduleSizeJob(int row, const QString &filePath);
    void stretchFileColumn();

protected:
    void resizeEvent(QResizeEvent *event) override;
    void showEvent(QShowEvent *event) override;

    // ── data ──────────────────────────────────────────────────────────────
    ScanResult              m_result;
    ResultModel            *m_model      { nullptr };
    ResultFilterProxy      *m_proxyModel { nullptr };
    QThreadPool            *m_hashPool   { nullptr };

    // Cancellation flag for in-flight hash jobs.  Shared with the jobs so it
    // outlives them even if this widget is destroyed mid-hash; replaced with a
    // fresh flag after each cancelHashing() so the next scan hashes normally.
    std::shared_ptr<std::atomic<bool>> m_cancelHash
        { std::make_shared<std::atomic<bool>>(false) };

    // ── toolbar: category filter · text filter · status badge ──────────────
    QButtonGroup *m_filterGroup  { nullptr };
    QToolButton  *m_btnAll       { nullptr };
    QToolButton  *m_btnInfected  { nullptr };
    QToolButton  *m_btnSkipped   { nullptr };
    QToolButton  *m_btnNegate    { nullptr };
    QLineEdit    *m_filterEdit    { nullptr };
    QLabel       *m_countLabel    { nullptr };
    QLabel       *m_stateLabel    { nullptr };

    // ── table ──────────────────────────────────────────────────────────────
    QTableView  *m_tableView     { nullptr };
};

} // namespace AVRunner
