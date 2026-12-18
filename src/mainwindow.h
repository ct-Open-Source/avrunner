// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once
#include "lifecycle_debug.h"

#include "config/avconfig.h"
#include "mountmanager.h"
#include "placesintegration.h"
#include "processcontroller.h"
#include "scannertab.h"
#include "scanorchestrator.h"
#include "targetlistwidget.h"

#include <KXmlGuiWindow>

#include <QSet>
#include <QHash>
#include <QString>

QT_FORWARD_DECLARE_CLASS(QTabWidget)
QT_FORWARD_DECLARE_CLASS(QLabel)
QT_FORWARD_DECLARE_CLASS(QSplitter)

namespace AVRunner {

class WorkflowStepper;

class ConsolidatedWidget;
class CombinedResultsWidget;

/**
 * @brief Application main window.
 *
 * Responsibilities:
 *  - Load scanner profiles from AVConfig and create one ScannerTab per profile.
 *  - Provide a "NTFS Partitions" action that triggers MountManager.
 *  - Display status bar messages from active tabs.
 *  - Expose KDE-standard actions (quit, shortcuts, about, status bar toggle).
 *
 * Menu/toolbar layout is defined in avrunnerui.rc (KXmlGui).
 */
class MainWindow : public KXmlGuiWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

protected:
    void closeEvent(QCloseEvent *event) override;

private Q_SLOTS:
    void onWindowsPartitions();
    void onScanPartitionsFinished(const QList<AVRunner::WindowsPartition> &partitions);
    void onMountFinished(const AVRunner::WindowsPartition &p,
                         bool success, const QString &message);
    void onUnmountFinished(const AVRunner::WindowsPartition &p,
                           bool success, const QString &message);
    void onUnmountBusy(const AVRunner::WindowsPartition &p,
                       const QString &mountPoint,
                       const QString &fuserOutput,
                       const QList<qint64> &pids);
    void onConfigureShortcuts();
    void onAboutApp();
    void onToggleStatusBar();
    void onConsolidatedCountChanged(int count);
    /// Refresh the "Overall results" tab title with the combined count
    /// (consolidated findings + skipped files).
    void updateCombinedTabLabel();
    void onScanOptions();
    void onManageScanners();
    void onQuitKeepMounted();
    void onQuitKeepWritable();
    void onUpdateAll();
    void onScanAll();
    void onScanAllAndShutdown();
    void onShutdownAfterScan();
    void onStopAll();
    void onSaveReport();
    void onResetAll();
    void onTabContextMenu(const QPoint &pos);
    void onClean();
    void onExportLogs();
    void startScanForTab(AVRunner::ScannerTab *tab);
    void startUpdateForTab(AVRunner::ScannerTab *tab);

    /// Warn (GUI only) before scanning targets that aren't ordinary
    /// removable-media locations — the running live system or the
    /// DESINFECT_D data volume.  Returns true to proceed (no protected
    /// target, or the user confirmed), false to abort the scan.
    [[nodiscard]] bool confirmTargetsNotProtected(const QStringList &targets);
    /// Reject KIO/network scan targets (scheme:// URLs, kio-fuse/gvfs mount
    /// paths) at scan start — they cannot be scanned directly.  Shows a
    /// guidance dialog and returns false if any target is unsupported.
    [[nodiscard]] bool confirmTargetsScannable(const QStringList &targets);

    /// Wire pipeline checklist, progress, and summary signals.
    /// Called by onScanAll() and startScanForTab() after starting the pipeline.
    void wirePipelineChecklist();
    void wireScanFinishedSummary();

    /// Format a scanner tab's signature date for checklist display.
    static QString signatureDateDetail(AVRunner::ScannerTab *tab);

    /// Apply a tab's update-poll outcome (Updated / AlreadyCurrent /
    /// Failed / Unconfirmed) to the consolidated checklist row at
    /// stepIdx.  Translates outcome + signature-date into a checklist
    /// detail string and either marks the step done or fails it.
    void applyUpdateOutcomeToChecklist(
        int stepIdx,
        AVRunner::ScannerTab *tab,
        AVRunner::ScannerTab::UpdatePollingOutcome outcome);

    /// Single authoritative finish handler for an update run, driven by
    /// ScanOrchestrator::updateRunFinished.  Renders any rows the per-tab
    /// poll path doesn't cover (offline / aborted), shows the summary, and
    /// tears the orchestrator down.  No hand-maintained poll counter.
    void onUpdateRunFinished(
        const QList<AVRunner::ScannerUpdateResult> &results);

    /// Render a checklist row for the "not attempted" outcomes
    /// (SkippedOffline / Aborted / Skipped); online outcomes are rendered
    /// by applyUpdateOutcomeToChecklist via the tab's poll signal.
    void renderUpdateResultRow(int stepIdx,
                               const AVRunner::ScannerUpdateResult &result);

    /// One-line status summary for a finished update run.
    [[nodiscard]] QString updateRunSummary(
        const QList<AVRunner::ScannerUpdateResult> &results) const;

private:
    void setupActions();
    void buildTabs();
    void updateStepperAnchors();

protected:
    void resizeEvent(QResizeEvent *event) override;

    /// Check for unexported findings and offer export.
    /// Returns true if the user wants to proceed with quitting.
    bool confirmExportBeforeQuit();

    /// Update the tab icon for a scanner tab based on its current state.
    void updateTabIcon(int tabIndex);

    /// Update the consolidated tab icon based on overall scan state.
    void updateConsolidatedTabIcon();

    /// Lock or unlock the target list depending on export state.
    void updateTargetLock();

    /// Enable/disable global toolbar actions based on running state.
    void updateGlobalActionState();

    /// Save the current scanner tab order to config.
    void persistScannerOrder();

    /// Swap two scanner tabs and persist the new order.
    void swapScannerTabs(int tabIndex1, int tabIndex2);

    AVConfig          m_config;
    MountManager      m_mountManager;
    PlacesIntegration m_placesIntegration;

    // Deferred-close state: set while waiting for async unmounts at quit
    bool m_closePending    { false };
    bool m_keepMounted     { false };  ///< skip unmounting on this close
    bool m_remountRwOnQuit { false };  ///< remount drives rw + keep, on this close
    bool m_shutdownPending { false };  ///< shutdown after scan completes
    /// A scanner-config change (order/enablement) arrived while a scan was
    /// running; buildTabs() is deferred to the allFinished handler because
    /// rebuilding tabs mid-scan would delete ScannerTabs out from under the
    /// still-live shared pipeline (FuseProxyJob + its socket notifier).
    bool m_pendingScannerRebuild { false };
    /// True while the Mount-Drives flow (async partition scan + selection
    /// dialog) is in progress.  Guards onWindowsPartitions() against repeated
    /// clicks starting concurrent scans, and disables the Mount action via
    /// updateGlobalActionState() for the duration.
    bool m_mountFlowBusy   { false };
    int  m_unmountsPending { 0 };
    bool m_staleLeftoverWarned { false };  ///< show the leftover-mount hint once per session

    /// Priority levels for global status bar messages.
    /// Higher priority messages are not overwritten by lower ones.
    enum class StatusContext {
        Idle       = 0,   ///< default / no activity
        Mount      = 1,   ///< mount/unmount operations
        Hash       = 2,   ///< SHA-256 computation progress
        Orchestrator = 3, ///< scan-all / update-all progress
        Shutdown   = 4,   ///< shutdown countdown (highest)
    };
    StatusContext m_statusContext { StatusContext::Idle };

    /// Set the global status bar text with priority.
    /// Lower-priority messages are ignored when a higher-priority
    /// context is active.  Setting Idle clears the context lock.
    void setGlobalStatus(const QString &msg, StatusContext ctx);
    void clearGlobalStatus(StatusContext ctx);

    /// Tracks what the current checklist is for, so the primary
    /// action button routes correctly.
    enum class ChecklistContext { None, Updates, Scans };
    ChecklistContext m_checklistContext { ChecklistContext::None };
    QList<int> m_pipelineToChecklist;  ///< Maps pipeline job index → checklist step index (-1 = hidden)

    /// Live countdown of the post-update signature poll, shown in the
    /// overview checklist.  One shared 1s timer updates every active waiting
    /// row from its deadline (stepIdx → wall-clock ms when the poll times
    /// out).  Started on updatePollingStarted, stopped when the map empties.
    QTimer            *m_updateCountdownTimer { nullptr };
    QHash<int, qint64> m_updateCountdownDeadlines;
    void tickUpdateCountdown();

    QTabWidget           *m_tabs              { nullptr };
    QLabel               *m_statusLabel       { nullptr };
    TargetListWidget     *m_targetPanel       { nullptr };
    ConsolidatedWidget   *m_consolidated      { nullptr };
    CombinedResultsWidget *m_skipped          { nullptr };
    QSplitter            *m_splitter          { nullptr };
    WorkflowStepper      *m_stepper           { nullptr };
    ScanOrchestrator     *m_orchestrator      { nullptr };
    int                   m_consolidatedTabIdx{ -1 };
    int                   m_runningScanners   { 0 };  ///< Number of scanners currently running

    // ── Prolonged stall escalation ──────────────────────────────────────
    // The escalation clock lives in each ScanSession (escalationDue /
    // escalationCleared signals).  Here we only track which running
    // scanners are currently escalation-due; the dialog is offered once
    // *every* running scanner is due — i.e. the last-active scanner has
    // been idle for the escalation wall-time.
    QSet<QString>         m_escalatedScanners;
    bool                  m_stallDialogShown  { false };
    void maybeShowStallEscalation();
    void onStallEscalation();
};

} // namespace AVRunner
