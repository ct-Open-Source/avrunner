// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "consolidatedmodel.h"
#include "htmlreportgenerator.h"
#include "scanresult.h"

#include <QWidget>

#include <atomic>
#include <memory>

QT_FORWARD_DECLARE_CLASS(QLabel)
QT_FORWARD_DECLARE_CLASS(QSortFilterProxyModel)
QT_FORWARD_DECLARE_CLASS(QStackedWidget)
QT_FORWARD_DECLARE_CLASS(QTableView)
QT_FORWARD_DECLARE_CLASS(QLineEdit)
QT_FORWARD_DECLARE_CLASS(QThreadPool)
QT_FORWARD_DECLARE_CLASS(QTimer)

class QLabel;
class QLineEdit;
class QPushButton;
class QSortFilterProxyModel;
class QStackedWidget;
class QTableView;
class QThreadPool;

namespace AVRunner {

/**
 * @brief Consolidated findings tab — aggregates results from all scanners.
 *
 * Layout:
 *   ┌─ header: total findings count ─────────────────────────────────────────┐
 *   ├─ toolbar: filter ────────────────────────────────────────────────────┤
 *   ├─ table (or empty-state label) ─────────────────────────────────────────┤
 *   │  Datei │ Signaturen │ Scanner │ SHA-256                                │
 *   └────────────────────────────────────────────────────────────────────────┘
 *
 * Call addFinding() for every finding emitted by any scanner's aggregator.
 * The widget deduplicates by file path and updates the tab title via
 * findingCountChanged().
 */
class ConsolidatedWidget : public QWidget
{
    Q_OBJECT

public:
    explicit ConsolidatedWidget(QWidget *parent = nullptr);
    ~ConsolidatedWidget() override;

    /// Feed one finding from a named scanner into the consolidated view.
    /// Safe to call during a live scan (GUI thread only).
    void addFinding(const QString &scannerName, int runNumber,
                    const ScanFinding &finding);

    /// Store a completed scan report.  Called after each scanner finishes.
    void addReport(const ScanReport &report, int runNumber);

    /// Remove all findings and reports.
    void clear();

    /// Drop queued hash jobs and wait for in-flight ones to finish, releasing
    /// open handles on the scanned volume (call before unmounting).
    void cancelHashing();

    /// True if there are findings that have not been exported to HTML.
    [[nodiscard]] bool hasUnexportedFindings() const;

    /// Number of unique findings currently in the model.
    [[nodiscard]] int findingCount() const;

    /// Access the underlying model (for CleanDialog).
    [[nodiscard]] const ConsolidatedModel *model() const { return m_model; }
    [[nodiscard]] ConsolidatedModel *model() { return m_model; }

    /// True if at least one scan report has been received.
    [[nodiscard]] bool hasReports() const { return !m_reports.isEmpty(); }
    [[nodiscard]] bool isHtmlExported() const { return m_htmlExported; }

    /// Trigger the HTML export (same as the Export button).
    void exportHtml(const QList<ReportSkipped> &skipped);

    /// Programmatic HTML export.  Returns true on success.
    /// @p silent suppresses the user-facing error dialog (used in
    /// the shutdown path where blocking on a modal dialog would
    /// freeze the application).  Errors are logged via qCWarning
    /// regardless.
    /// @p hashSkipped — compute SHA-256 for every not-scanned file first
    /// (uncapped, like headless), used by scan-&-shutdown so the saved report is
    /// complete.  Shows the same cancellable progress dialog as the interactive
    /// export.
    bool exportHtmlTo(const QString &path,
                      const QList<ReportSkipped> &skipped,
                      bool silent = false,
                      bool hashSkipped = false);
    [[nodiscard]] QString volumeLabel() const;

    /// Set the volume label for prettifying NTFS paths.
    void setVolumeLabel(const QString &label);

    /// Size cap (MiB) for the on-export hashing of not-scanned files: when the
    /// "skip large files" option is chosen in the export dialog, skipped files
    /// larger than this are left un-hashed ("not computed (too large)") instead
    /// of reading tens of GB (pagefile.sys, *.wim, …) at report time.  Fed from
    /// [General] SkippedHashSizeCapMiB by MainWindow; default 256 MiB.  Only the
    /// report batch honours it — an explicit per-row click always hashes.
    void setSkippedHashCapMiB(int mib) { if (mib > 0) m_skippedHashCapMiB = mib; }

    /// Request clearing all findings (same as pressing the Clear button).
    /// Shows a confirmation dialog if there are unexported findings.
    void requestClear();

    /// Show orchestration status in the header line (e.g. "Scanner 2 of 4").
    void setOrchestratorStatus(const QString &status);

    /// Clear the orchestration status line.
    void clearOrchestratorStatus();

    /// Initialize the orchestrator checklist and show it.
    /// @param clickableFlags  If non-empty, marks which steps are clickable
    ///                         (must be same size as stepNames).  If empty,
    ///                         all steps are non-clickable.
    void showChecklist(const QStringList &stepNames, const QString &title,
                       const QList<bool> &clickableFlags = {});

    /// Show a summary line and action button(s) below the checklist.
    void showChecklistSummary(const QString &summaryHtml,
                              const QString &primaryButtonText,
                              const QString &secondaryButtonText = {});

    /// Show a warning message below the checklist (stall, low memory, etc).
    /// @p removableOnResolve marks it as clearable by removeChecklistWarnings
    /// (used for stall warnings, which are withdrawn once the stall resolves);
    /// sticky warnings such as low-resource notices leave it false so they are
    /// not swept away when an unrelated stall clears.
    void addChecklistWarning(const QString &scannerName, const QString &message,
                             bool removableOnResolve = false);

    /// Remove warnings for a specific scanner (e.g. when stall resolves).
    void removeChecklistWarnings(const QString &scannerName);

    /// Update a checklist step's state and optional detail text.
    /// @param index  step index (0 = file count, 1..n = scanners, n+1 = results)
    void updateChecklistStep(int index, bool running, bool done,
                             const QString &detail = {});

    /// Mark a checklist step as failed.  An optional @p detail text
    /// replaces the step's current detail (which by default carries
    /// the last in-flight progress line — usually misleading after
    /// failure).  Pass an empty string to keep whatever detail was
    /// last shown.
    void failChecklistStep(int index, const QString &detail = {});

Q_SIGNALS:
    /// Emitted whenever the unique finding count changes.
    /// MainWindow uses this to update the tab label.
    void findingCountChanged(int count);

    /// Emitted when the user clicks the Clear button.
    /// MainWindow should clear all scanner tabs in response.
    void clearAllRequested();

    /// Emitted after a successful HTML export.
    void htmlExported();

    /// Emitted as hash jobs complete.  done==total means all finished.
    void hashProgress(int done, int total);

    /// Emitted after the report export batch has (re)computed SHA-256 hashes for
    /// not-scanned files, so the live results view can back-fill them.  Carries
    /// the snapshot with its now-filled hashes/sizes; consumers apply the real
    /// ones by file path (empty / "too large" entries are left untouched, so
    /// their on-demand "compute" affordance stays).
    void skippedHashesUpdated(const QList<ReportSkipped> &skipped);

    /// Emitted when the user clicks the primary action button on the
    /// checklist summary (e.g. "Start scanning" or "Show results").
    void checklistActionRequested();

    /// Emitted when the user asks to view the results (secondary checklist
    /// button).  MainWindow switches to the "Overall results" tab; the
    /// Overview keeps its checklist and summary.
    void showResultsRequested();

    /// Emitted when the user clicks a checklist step name.
    /// @p stepIndex is the index in the checklist (pipeline job order).
    void checklistStepClicked(int stepIndex);

private Q_SLOTS:
    void onExportHtml();
    void onClearRequested();

private:
    void setupUi();
    bool exportHtmlFile(const QString &path,
                        const QList<ReportSkipped> &skipped,
                        bool silent);
    void exportJson(const QString &path,
                    const QList<ReportSkipped> &skipped);
    /// Collect the consolidated findings from the model into ReportFinding
    /// structs (shared by the HTML and JSON exporters).
    [[nodiscard]] QList<ReportFinding> collectModelFindings() const;
    void scheduleHashJob(int row, const QString &filePath);

    /// User's answer to the "hash not-scanned files for the report?" dialog.
    enum class SkippedHashChoice { Cancelled, Skip, Capped, All };

    /// Ask whether/how to hash the not-scanned files that still lack a SHA-256
    /// before writing the report.  Shown only when such rows exist.
    /// @p missingCount is the number of not-yet-hashed skipped rows,
    /// @p missingBytes their combined on-disk size (for the "all files" hint).
    [[nodiscard]] SkippedHashChoice askSkippedHashChoice(int missingCount,
                                                         qint64 missingBytes);

    /// Hash the not-yet-hashed entries of m_currentSkipped in place, with a
    /// modal progress dialog the user can cancel.  @p applyCap skips files
    /// larger than m_skippedHashCapMiB (marked "too large").  Cancelling stops
    /// early and leaves the remaining entries un-hashed ("not computed"); the
    /// report is still written with whatever completed.
    void computeSkippedHashes(bool applyCap);
    void renderChecklist();

    /// Drive a small pulsing animation on the active checklist step.
    /// Starts when at least one step is Running, stops when no Running
    /// step remains.  The animation appends a rotating dot suffix to
    /// the active step's detail in the rendered HTML so users see
    /// visible activity even while the underlying job is silent
    /// (e.g. during FileCountJob's 'find' phase).
    void updateChecklistAnimation();

private:      
    ConsolidatedModel      *m_model      { nullptr };
    QThreadPool            *m_hashPool   { nullptr };
    // Cancellation flag shared with in-flight hash jobs; see ResultWidget.
    std::shared_ptr<std::atomic<bool>> m_cancelHash
        { std::make_shared<std::atomic<bool>>(false) };
    QList<ReportSkipped>    m_currentSkipped;  ///< Snapshot for current export
    int                     m_skippedHashCapMiB { 256 }; ///< Report batch size cap
    int                     m_hashErrors { 0 };  ///< Files where SHA-256 could not be computed
    int                     m_hashTotal  { 0 };  ///< Total hash jobs scheduled
    int                     m_hashDone   { 0 };  ///< Hash jobs completed

    QStackedWidget *m_stack       { nullptr };  // page 0: welcome, 1: checklist
    QLabel        *m_checklistLabel { nullptr };
    QLabel        *m_checklistSummary { nullptr };
    QPushButton   *m_checklistPrimaryBtn { nullptr };
    QPushButton   *m_checklistSecondaryBtn { nullptr };
    QList<ScanReport> m_reports;
    bool m_htmlExported { false };  ///< Set after successful HTML export
    QString m_orchestratorStatus;   ///< Orchestration status text (empty = none)

    // Checklist state
    struct ChecklistStep {
        QString name;
        enum State { Pending, Running, Done, Failed } state { Pending };
        QString detail;
        bool clickable { false };  ///< Show as link (scanner steps only)
    };
    QList<ChecklistStep> m_checklist;
    QString m_checklistTitle;
    QStringList m_checklistWarnings;
    /// Subset of m_checklistWarnings that removeChecklistWarnings() may clear
    /// (stall warnings).  Sticky warnings (low-resource) are not listed here.
    QStringList m_removableWarnings;

    /// 600 ms tick that pulses the active checklist step.  Driven by
    /// updateChecklistAnimation(); idle whenever no step is Running.
    QTimer *m_checklistAnimTimer { nullptr };
    int     m_checklistAnimPhase { 0 };  ///< 0..3 — number of trailing dots
};

} // namespace AVRunner
