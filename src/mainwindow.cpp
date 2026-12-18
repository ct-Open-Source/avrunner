// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "mainwindow.h"
#include "pathutils.h"
#include "uimetrics.h"
#include "cleandialog.h"
#include "scanjob.h"
#include "scansession.h"
#include "desinfectdmount.h"

#include <unistd.h>  // getuid(), getgid()

#include "consolidatedwidget.h"
#include "htmlreportgenerator.h"
#include "scanreportformatter.h"
#include "combinedresultswidget.h"
#include "resourcemonitor.h"
#include "resourcewarningformatter.h"
#include "resultaggregator.h"
#include "scanoptionsdialog.h"
#include "managescannersdialog.h"
#include "scannertab.h"
#include "targetlistwidget.h"
#include "workflowstepper.h"

#include <KActionCollection>
#include <KConfigGroup>
#include <KSharedConfig>
#include <KHelpMenu>
#include <KLocalizedString>
#include <KMessageBox>
#include <KGuiItem>
#include <KStandardGuiItem>
#include <KShortcutsDialog>
#include <KStandardAction>

#include <QLoggingCategory>

#include <QApplication>
#include <QGroupBox>
#include "bitlockerdialog.h"
#include "partitionselectdialog.h"
#include <QCloseEvent>
#include <QCoreApplication>
#include <QEventLoop>
#include <QDateTime>
#include <QDir>
#include <QStorageInfo>
#include <QFile>
#include <QLabel>
#include <QMenu>
#include <QProcess>
#include <QResizeEvent>
#include <QScopeGuard>
#include <QSet>
#include <QStatusBar>
#include <QTabBar>
#include <QTabWidget>
#include <QSplitter>
#include <QTimer>

#include <KToolBar>
#include <QVBoxLayout>

#include <algorithm>

namespace AVRunner {

MainWindow::MainWindow(QWidget *parent)
    : KXmlGuiWindow(parent)
{
    LIFECYCLE_CTOR("MainWindow");
    // No explicit window title: KXmlGuiWindow already shows the application
    // display name ("AVRunner") on its own, so setting it here duplicated it —
    // and the git ref belongs in About, not the title bar.
    setWindowTitle(QString());
    setMinimumSize(UiMetrics::chars(this, 100), UiMetrics::lines(this, 33));

    // Central widget: target panel on top, scanner tabs below,
    // separated by a draggable splitter.
    auto *central = new QWidget(this);
    auto *layout  = new QVBoxLayout(central);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    // ── Workflow stepper (visual phase indicator) ─────────────────────
    // Sits flush against the toolbar with no margins.
    m_stepper = new WorkflowStepper(central);
    layout->addWidget(m_stepper);

    // Content below the stepper gets horizontal margins.
    auto *contentLayout = new QVBoxLayout;
    contentLayout->setContentsMargins(4, 2, 4, 0);
    contentLayout->setSpacing(0);
    layout->addLayout(contentLayout, 1);

    // ── Shared scan target panel ──────────────────────────────────────
    auto *targetGroup = new QGroupBox(i18n("Scan Targets"), central);
    auto *targetGroupLayout = new QVBoxLayout(targetGroup);
    targetGroupLayout->setContentsMargins(4, 4, 4, 4);
    m_targetPanel = new TargetListWidget(targetGroup);
    targetGroupLayout->addWidget(m_targetPanel);

    m_tabs = new QTabWidget(central);
    m_tabs->tabBar()->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_tabs->tabBar(), &QWidget::customContextMenuRequested,
            this, &MainWindow::onTabContextMenu);

    // Re-read the signature age whenever a scanner tab becomes current, so a
    // tab that has been sitting in the background (and may have had its
    // signatures refreshed out-of-band, e.g. by a daemon or cron) shows an
    // up-to-date figure instead of a stale one from app startup.
    connect(m_tabs, &QTabWidget::currentChanged, this, [this](int index){
        if (auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(index)))
            tab->refreshSignatureAge();
    });

    // ── Splitter ──────────────────────────────────────────────────────
    m_splitter = new QSplitter(Qt::Vertical, central);
    m_splitter->setChildrenCollapsible(false);
    m_splitter->addWidget(targetGroup);
    m_splitter->addWidget(m_tabs);
    // Initial size: compact target panel (~2 rows), tabs take the rest.
    m_splitter->setSizes({UiMetrics::lines(this, 5), UiMetrics::lines(this, 33)});
    m_splitter->setStretchFactor(0, 0);  // target panel: don't stretch
    m_splitter->setStretchFactor(1, 1);  // tabs: take all extra space

    // Restore saved splitter position
    {
        KSharedConfigPtr cfg = KSharedConfig::openConfig();
        KConfigGroup grp = cfg->group(QStringLiteral("MainWindow"));
        const QByteArray state =
            QByteArray::fromBase64(
                grp.readEntry(QStringLiteral("SplitterState"), QString())
                   .toLatin1());
        if (!state.isEmpty())
            m_splitter->restoreState(state);
    }

    contentLayout->addWidget(m_splitter, 1);
    setCentralWidget(central);

    // Status bar.
    m_statusLabel = new QLabel(this);
    statusBar()->addWidget(m_statusLabel, 1);

    // Mount manager connections.
    m_mountManager.setNtfsDriver(m_config.ntfsDriver());
    connect(&m_mountManager, &MountManager::scanFinished,
            this, &MainWindow::onScanPartitionsFinished);
    connect(&m_mountManager, &MountManager::mountFinished,
            this, &MainWindow::onMountFinished);
    connect(&m_mountManager, &MountManager::unmountFinished,
            this, &MainWindow::onUnmountFinished);
    connect(&m_mountManager, &MountManager::unmountBusy,
            this, &MainWindow::onUnmountBusy);
    connect(&m_mountManager, &MountManager::statusMessage,
            this, [this](const QString &msg){
                setGlobalStatus(msg, StatusContext::Mount); });

    // Dolphin/KIO Places sidebar integration: add an entry per
    // successfully-mounted partition, remove it on unmount.
    connect(&m_mountManager, &MountManager::mountFinished,
            &m_placesIntegration, &PlacesIntegration::onMountFinished);
    connect(&m_mountManager, &MountManager::unmountFinished,
            &m_placesIntegration, &PlacesIntegration::onUnmountFinished);

    setupActions();
    buildTabs();

    // The user can mount NTFS partitions via the toolbar button.
    // No automatic partition scan at startup — let the user see the
    // welcome page first.
}

void MainWindow::updateStepperAnchors()
{
    if (!m_stepper) return;

    auto *tb = toolBar(QStringLiteral("mainToolBar"));
    if (!tb) return;

    // Map toolbar button positions to stepper anchor points.
    // Phase 1 → mount_windows (start of section 1)
    // Phase 2 → signature_updates (start of section 2)
    // Phase 3 → save_report (start of section 3)
    auto anchorFor = [&](const QString &actionName) -> int {
        auto *action = actionCollection()->action(actionName);
        if (!action) return -1;
        QWidget *w = tb->widgetForAction(action);
        if (!w || w->isHidden()) return -1;
        // Map button center to stepper local coordinates via global.
        const QPoint global = w->mapToGlobal(QPoint(w->width() / 2, 0));
        return m_stepper->mapFromGlobal(global).x();
    };

    const int x1 = anchorFor(QStringLiteral("mount_windows"));
    const int x2 = anchorFor(QStringLiteral("signature_updates"));
    const int x3 = anchorFor(QStringLiteral("save_report"));

    m_stepper->setAnchorPositions(x1, x2, x3);
}

void MainWindow::resizeEvent(QResizeEvent *event)
{
    KXmlGuiWindow::resizeEvent(event);
    updateStepperAnchors();
}

void MainWindow::setupActions()
{
    // ── Standard KDE actions ──────────────────────────────────────────────
    // Standard quit goes through close() so closeEvent handles unmounting.
    KStandardAction::quit(this, &QWidget::close, actionCollection());

    // ── File: Quit, keep NTFS partitions mounted ─────────────────────────
    auto *quitKeepAction = new QAction(
        QIcon::fromTheme(QStringLiteral("application-exit")),
        i18n("Quit, Keep Drives Mounted"), this);
    quitKeepAction->setStatusTip(
        i18n("Quit without unmounting drives"));
    connect(quitKeepAction, &QAction::triggered,
            this, &MainWindow::onQuitKeepMounted);
    actionCollection()->addAction(
        QStringLiteral("quit_keep_mounted"), quitKeepAction);

    // ── File: Quit, leave drives mounted *writable* ──────────────────────
    auto *quitWritableAction = new QAction(
        QIcon::fromTheme(QStringLiteral("application-exit")),
        i18n("Quit, Leave Drives Mounted Writable"), this);
    quitWritableAction->setStatusTip(
        i18n("Quit and remount the scanned drives read-write, leaving them "
             "mounted"));
    connect(quitWritableAction, &QAction::triggered,
            this, &MainWindow::onQuitKeepWritable);
    actionCollection()->addAction(
        QStringLiteral("quit_keep_writable"), quitWritableAction);

    KStandardAction::keyBindings(this, &MainWindow::onConfigureShortcuts,
                                 actionCollection());
    KStandardAction::aboutApp(this, &MainWindow::onAboutApp, actionCollection());

    // ── Help: Report Bug (placeholder – URL to be configured later) ──

    // ── Tools: Mount drives (mount + unmount in one dialog) ──────────
    auto *mountAction = new QAction(
        QIcon::fromTheme(QStringLiteral("drive-harddisk")),
        i18n("Mount\nDrives"), this);
    mountAction->setStatusTip(
        i18n("Mount or unmount Windows drives"));
    connect(mountAction, &QAction::triggered,
            this, &MainWindow::onWindowsPartitions);
    actionCollection()->addAction(QStringLiteral("mount_windows"), mountAction);
    actionCollection()->setDefaultShortcut(mountAction, Qt::CTRL | Qt::Key_M);

    // ── Signature Updates ──────────────────────────────────────────────────
    auto *sigUpdateAction = new QAction(
        QIcon::fromTheme(QStringLiteral("system-software-update")),
        i18n("Update\nsignatures"), this);
    sigUpdateAction->setStatusTip(i18n("Download the latest virus signatures for all scanners"));
    connect(sigUpdateAction, &QAction::triggered,
            this, &MainWindow::onUpdateAll);
    actionCollection()->addAction(QStringLiteral("signature_updates"), sigUpdateAction);
    actionCollection()->setDefaultShortcut(sigUpdateAction, Qt::CTRL | Qt::SHIFT | Qt::Key_U);

    // ── Scan ──────────────────────────────────────────────────────────────
    auto *scanAction = new QAction(
        QIcon::fromTheme(QStringLiteral("media-playback-start")),
        i18n("Scan\nAll"), this);
    scanAction->setStatusTip(i18n("Start a scan with all configured scanners"));
    connect(scanAction, &QAction::triggered,
            this, &MainWindow::onScanAll);
    actionCollection()->addAction(QStringLiteral("scan"), scanAction);
    actionCollection()->setDefaultShortcut(scanAction, Qt::CTRL | Qt::SHIFT | Qt::Key_S);

    // ── Scan All & Shutdown ──────────────────────────────────────────────
    auto *scanShutdownAction = new QAction(
        QIcon::fromTheme(QStringLiteral("system-shutdown")),
        i18n("Scan All and Shut Down"), this);
    scanShutdownAction->setStatusTip(
        i18n("Scan with all scanners, save report, then shut down"));
    connect(scanShutdownAction, &QAction::triggered,
            this, &MainWindow::onScanAllAndShutdown);
    actionCollection()->addAction(QStringLiteral("scan_shutdown"),
                                  scanShutdownAction);

    // ── Stop All ──────────────────────────────────────────────────────────
    auto *stopAction = new QAction(
        QIcon::fromTheme(QStringLiteral("media-playback-stop")),
        i18n("Stop"), this);
    stopAction->setStatusTip(i18n("Stop all running scanners and signature updates"));
    stopAction->setEnabled(false);
    connect(stopAction, &QAction::triggered,
            this, &MainWindow::onStopAll);
    actionCollection()->addAction(QStringLiteral("stop_all"), stopAction);
    actionCollection()->setDefaultShortcut(stopAction, Qt::CTRL | Qt::SHIFT | Qt::Key_X);

    // ── Save Report ───────────────────────────────────────────────────────
    auto *saveReportAction = new QAction(
        QIcon::fromTheme(QStringLiteral("document-save")),
        i18n("Report"), this);
    saveReportAction->setStatusTip(i18n("Export consolidated findings as HTML report"));
    saveReportAction->setEnabled(false);
    connect(saveReportAction, &QAction::triggered,
            this, &MainWindow::onSaveReport);
    actionCollection()->addAction(QStringLiteral("save_report"), saveReportAction);
    actionCollection()->setDefaultShortcut(saveReportAction, Qt::CTRL | Qt::SHIFT | Qt::Key_R);

    // ── Clean ──────────────────────────────────────────────────────────────
    auto *cleanAction = new QAction(
        QIcon::fromTheme(QStringLiteral("edit-clear-all")),
        i18nc("action: rename threats to disable them", "Clean"), this);
    cleanAction->setStatusTip(i18n("Rename detected threats to disable them"));
    cleanAction->setEnabled(false);
    connect(cleanAction, &QAction::triggered,
            this, &MainWindow::onClean);
    actionCollection()->addAction(QStringLiteral("clean"), cleanAction);

    // ── Export Logs ─────────────────────────────────────────────────────────
    auto *exportLogsAction = new QAction(
        QIcon::fromTheme(QStringLiteral("tools-report-bug")),
        i18n("Export Logs…"), this);
    exportLogsAction->setStatusTip(
        i18n("Export logs and system information as a ZIP archive"));
    connect(exportLogsAction, &QAction::triggered,
            this, &MainWindow::onExportLogs);
    actionCollection()->addAction(QStringLiteral("export_logs"),
                                  exportLogsAction);

    // ── Reset ─────────────────────────────────────────────────────────────
    auto *resetAction = new QAction(
        QIcon::fromTheme(QStringLiteral("view-refresh")),
        i18n("Reset"), this);
    resetAction->setStatusTip(i18n("Clear all findings and reset to initial state"));
    resetAction->setEnabled(false);
    connect(resetAction, &QAction::triggered,
            this, &MainWindow::onResetAll);
    actionCollection()->addAction(QStringLiteral("reset_all"), resetAction);

    // ── View: Toggle status bar ───────────────────────────────────────────
    auto *statusBarAction = KStandardAction::showStatusbar(
        this, &MainWindow::onToggleStatusBar, actionCollection());
    statusBarAction->setChecked(true);

    // ── Tools: Scan Options ───────────────────────────────────────────────
    auto *scanOptionsAction = new QAction(
        QIcon::fromTheme(QStringLiteral("configure")),
        i18n("Scan\nOptions"), this);
    scanOptionsAction->setStatusTip(
        i18n("Configure global scan options"));
    connect(scanOptionsAction, &QAction::triggered,
            this, &MainWindow::onScanOptions);
    actionCollection()->addAction(QStringLiteral("scan_options"), scanOptionsAction);

    // ── Manage Scanners ──────────────────────────────────────────────────
    auto *manageScanners = new QAction(
        QIcon::fromTheme(QStringLiteral("preferences-plugin")),
        i18n("Manage Scanners…"), this);
    manageScanners->setStatusTip(
        i18n("Enable, disable and reorder scanners"));
    connect(manageScanners, &QAction::triggered,
            this, &MainWindow::onManageScanners);
    actionCollection()->addAction(QStringLiteral("manage_scanners"), manageScanners);

    // ── Load layout from avrunnerui.rc ────────────────────────────────────
    // Deliberately omit the ToolBar flag (Default = ToolBar | Keys |
    // StatusBar | Save | Create).  ToolBar would add the "Configure
    // Toolbars" standard action and the toolbar-editing plumbing, whose
    // dialog surfaces empty phantom toolbars merged from ui_standards.rc.
    // AVRunner has a single, fixed toolbar and no need for user toolbar
    // customisation, so we drop the whole editing surface.  The visible
    // mainToolBar is still built from the .rc by the Create flag.
    setupGUI(Keys | StatusBar | Save | Create,
             QStringLiteral("avrunnerui.rc"));

    // Remove unwanted KDE standard Help menu actions.
    for (const char *name : {"help_contents",           // Handbuch
                              "help_whats_this",         // Was ist das?
                              "help_report_bug",         // Fehler melden
                              "help_donate"})            // Spenden
    {
        if (QAction *a = actionCollection()->action(QLatin1String(name))) {
            a->setVisible(false);
        }
    }

    // Compact toolbar: icons with short labels below.
    if (auto *tb = toolBar(QStringLiteral("mainToolBar")))
        tb->setToolButtonStyle(Qt::ToolButtonTextUnderIcon);

    // Align stepper circles with toolbar buttons (deferred until
    // geometry is finalized).
    QTimer::singleShot(0, this, &MainWindow::updateStepperAnchors);
}

// ── private slots ─────────────────────────────────────────────────────────────

void MainWindow::onConfigureShortcuts()
{
    // Build a dialog that shows the main window collection AND every
    // per-scanner-tab collection, so the user can remap all actions
    // in one place.
    // KF5: KShortcutsDialog(ActionTypes, LetterShortcuts, parent)
    // KF6: KShortcutsDialog(LetterShortcuts, SaveSettings, parent)
    // We use the two-argument form that works identically in both.
    KShortcutsDialog dialog(this);
    dialog.addCollection(actionCollection(),
                         QLatin1String(APP_DISPLAY_NAME));

    for (int i = 0; i < m_tabs->count(); ++i) {
        auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i));
        if (tab)
            dialog.addCollection(tab->actionCollection(), tab->displayName());
    }

    dialog.exec();
}

void MainWindow::onAboutApp()
{
    KHelpMenu helpMenu(this);
    helpMenu.aboutApplication();
}

void MainWindow::onToggleStatusBar()
{
    statusBar()->setVisible(!statusBar()->isVisible());
}

void MainWindow::onScanOptions()
{
    ScanOptionsDialog dlg(m_config, this);
    dlg.exec();
}

void MainWindow::onManageScanners()
{
    ManageScannersDialog dlg(m_config, this);
    bool deferred = false;
    connect(&dlg, &ManageScannersDialog::scannersChanged,
            this, [this, &deferred]() {
                if (m_orchestrator && m_orchestrator->isRunning()) {
                    // A scan is running: rebuilding the tabs now would delete
                    // the ScannerTabs (and their ScanSessions) out from under
                    // the still-live shared pipeline (FuseProxyJob + its socket
                    // notifier), whose progress signals would then fire into
                    // freed objects and crash.  The new order/enablement is
                    // already saved to config; defer the visible rebuild to the
                    // allFinished handler, once the pipeline is torn down.
                    m_pendingScannerRebuild = true;
                    deferred = true;
                    return;
                }
                buildTabs();
                updateStepperAnchors();
            });
    dlg.exec();

    if (deferred) {
        KMessageBox::information(this,
            i18n("A scan is currently running. The new scanner configuration "
                 "has been saved and will take effect once the scan finishes."),
            i18n("Scan in Progress"));
    }
}

void MainWindow::buildTabs()
{
    // Remove and explicitly delete old tabs — but preserve m_consolidated
    // and m_skipped so their findings survive a config reload.  Both are
    // singleton widgets that we re-attach to the QTabWidget below; the
    // m_skipped->clear() branch further down only makes sense if the
    // widget itself outlives the rebuild.
    // QTabWidget::removeTab() does NOT delete the widget; we do it manually.
    while (m_tabs->count() > 0) {
        QWidget *w = m_tabs->widget(0);
        m_tabs->removeTab(0);
        if (w == m_consolidated || w == m_skipped)
            continue;
        delete w;
    }
    m_runningScanners = 0;

    const QList<ScannerProfile> profiles = m_config.scannerProfiles();

    if (profiles.isEmpty()) {
        setGlobalStatus(
            i18n("No scanner profiles configured. "
                 "Edit %1 to add scanners.",
                 QLatin1String(APP_ID "rc")),
            StatusContext::Idle);
        return;
    }

    // ── Consolidated results tab (always first, index 0) ──────────────────
    if (!m_consolidated) {
        m_consolidated = new ConsolidatedWidget(m_tabs);
        connect(m_consolidated, &ConsolidatedWidget::findingCountChanged,
                this, &MainWindow::onConsolidatedCountChanged);
        // Back-fill report-computed SHA-256 hashes into the skipped results view.
        connect(m_consolidated, &ConsolidatedWidget::skippedHashesUpdated,
                this, [this](const QList<ReportSkipped> &skipped) {
            if (!m_skipped)
                return;
            SkippedModel *model = m_skipped->skippedModel();
            for (const ReportSkipped &s : skipped) {
                // Only settled results; leave un-hashed / size-capped rows as
                // the clickable "compute" affordance.
                if (s.sha256.isEmpty()
                    || s.sha256 == reportHashTooLargeMarker())
                    continue;
                model->updateSha256(s.filePath, s.sha256);
                if (s.fileSize >= 0)
                    model->updateFileSize(s.filePath, s.fileSize);
            }
        });
        // Unlock targets after successful HTML export.
        connect(m_consolidated, &ConsolidatedWidget::htmlExported,
                this, [this]() { updateTargetLock(); });
        // Clearing consolidated results also clears all scanner tabs.
        connect(m_consolidated, &ConsolidatedWidget::clearAllRequested,
                this, [this]() {
            // Don't clear results out from under a running scan: the pipeline
            // would keep repopulating the just-cleared models.  Refuse instead.
            if (m_orchestrator && m_orchestrator->isRunning()) {
                KMessageBox::information(this,
                    i18n("A scan or update is already running.\n\n"
                         "Please wait for it to finish, or stop it first."),
                    i18n("Scan Already Running"));
                return;
            }
            for (int i = 0; i < m_tabs->count(); ++i) {
                if (auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i)))
                    tab->clearResults();
            }
            if (m_skipped)
                m_skipped->clear();
            updateConsolidatedTabIcon();
            updateTargetLock();
            updateGlobalActionState();
        });
        connect(m_consolidated, &ConsolidatedWidget::hashProgress,
                this, [this](int done, int total) {
            if (done < total) {
                setGlobalStatus(
                    i18n("Computing SHA-256 hashes: %1 / %2", done, total),
                    StatusContext::Hash);
            } else {
                clearGlobalStatus(StatusContext::Hash);
            }
        });
        connect(m_consolidated, &ConsolidatedWidget::checklistActionRequested,
                this, [this]() {
            if (m_checklistContext == ChecklistContext::Updates) {
                onScanAll();
            } else {
                m_checklistContext = ChecklistContext::None;
                // Results live in their own tab; the Overview keeps its
                // checklist + summary.
                if (m_skipped)
                    m_tabs->setCurrentWidget(m_skipped);
                // Refresh the tab labels now that the checklist is done.
                onConsolidatedCountChanged(m_consolidated->findingCount());
            }
        });
        connect(m_consolidated, &ConsolidatedWidget::showResultsRequested,
                this, [this]() {
            if (m_skipped)
                m_tabs->setCurrentWidget(m_skipped);
        });

        // Click on a checklist step → switch to the scanner's tab.
        connect(m_consolidated, &ConsolidatedWidget::checklistStepClicked,
                this, [this](int stepIndex) {
            if (m_checklistContext == ChecklistContext::Scans) {
                // Scan mode: map checklist step back to pipeline index.
                if (!m_orchestrator || !m_orchestrator->pipeline()) return;
                const auto jobs = m_orchestrator->pipeline()->allJobs();

                // Find the pipeline index for this checklist step.
                int pipelineIdx = -1;
                for (int i = 0; i < m_pipelineToChecklist.size(); ++i) {
                    if (m_pipelineToChecklist[i] == stepIndex) {
                        pipelineIdx = i;
                        break;
                    }
                }
                if (pipelineIdx < 0 || pipelineIdx >= jobs.size()) return;

                auto *scanJob = qobject_cast<ScanJob *>(jobs[pipelineIdx]);
                if (!scanJob) return;

                for (int t = 0; t < m_tabs->count(); ++t) {
                    auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(t));
                    if (tab && &tab->session() == scanJob->session()) {
                        m_tabs->setCurrentIndex(t);
                        tab->showActivityView();
                        return;
                    }
                }
            } else if (m_checklistContext == ChecklistContext::Updates) {
                // Update mode: step index maps directly to session index.
                if (!m_orchestrator) return;
                const auto &sessions = m_orchestrator->sessions();
                if (stepIndex < 0 || stepIndex >= sessions.size()) return;

                for (int t = 0; t < m_tabs->count(); ++t) {
                    auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(t));
                    if (tab && &tab->session() == sessions[stepIndex]) {
                        m_tabs->setCurrentIndex(t);
                        return;
                    }
                }
            }
        });
    } else {
        m_consolidated->clear();
    }

    // Refresh the report's skipped-hash size cap from config on every rebuild,
    // so an edit to [General] SkippedHashSizeCapMiB takes effect after reload.
    m_consolidated->setSkippedHashCapMiB(m_config.skippedHashSizeCapMiB());

    m_consolidatedTabIdx = m_tabs->addTab(
        m_consolidated,
        QIcon::fromTheme(QStringLiteral("view-statistics")),
        i18n("Overview"));

    // ── Overall results tab ──────────────────────────────────────────────
    if (!m_skipped) {
        m_skipped = new CombinedResultsWidget(m_consolidated->model(), m_tabs);
        connect(m_skipped, &CombinedResultsWidget::skippedCountChanged,
                this, [this](int) { updateCombinedTabLabel(); });
        connect(m_skipped, &CombinedResultsWidget::hashProgress,
                this, [this](int done, int total) {
            setGlobalStatus(
                i18n("Computing SHA-256 hashes (skipped): %1 / %2", done, total),
                StatusContext::Hash);
            if (done >= total)
                clearGlobalStatus(StatusContext::Hash);
        });
    } else {
        m_skipped->clear();
    }

    m_tabs->addTab(
        m_skipped,
        QIcon::fromTheme(QStringLiteral("view-statistics")),
        i18n("Overall results"));

    // Insert a non-clickable spacer tab to visually separate the
    // consolidated results tab from the scanner tabs.
    auto *spacer = new QWidget(m_tabs);
    const int spacerIdx = m_tabs->addTab(spacer, QString());
    m_tabs->setTabEnabled(spacerIdx, false);
    m_tabs->tabBar()->setTabButton(spacerIdx, QTabBar::LeftSide, nullptr);
    m_tabs->tabBar()->setTabButton(spacerIdx, QTabBar::RightSide, nullptr);
    m_tabs->tabBar()->setTabData(spacerIdx, QStringLiteral("spacer"));
    m_tabs->tabBar()->setTabToolTip(spacerIdx, QString());

    // ── Scanner tabs (after consolidated + spacer) ────────────────────────

    // Sort profiles.  Primary key: ScannerOrder from config (user's
    // explicit drag-and-drop arrangement in ManageScannersDialog).
    // For scanners not in that list (typical on a fresh install where
    // the user hasn't touched the order yet), use enabled-first as a
    // tiebreaker — disabled scanners (currently just ClamAV by
    // default) go to the end, so the unattractive shipped-as-fallback
    // scanner doesn't squat at the front of the tab bar.  stable_sort
    // means scanners that are already in the user's explicit order
    // stay in that order.
    QList<ScannerProfile> sorted = profiles;
    const QStringList order = m_config.scannerOrder();
    std::stable_sort(sorted.begin(), sorted.end(),
        [&order, this](const ScannerProfile &a, const ScannerProfile &b) {
            int ia = order.indexOf(a.id);
            int ib = order.indexOf(b.id);
            if (ia < 0) ia = order.size();
            if (ib < 0) ib = order.size();
            if (ia != ib)
                return ia < ib;
            // Same explicit-order position (both unlisted → both at
            // the "size()" sentinel): apply enabled-first tiebreaker.
            const bool aEnabled = m_config.scannerEnabled(a.id);
            const bool bEnabled = m_config.scannerEnabled(b.id);
            if (aEnabled != bEnabled)
                return aEnabled;  // enabled first
            // Within the same enabled-state, honour the per-profile
            // SortOrder hint (lower first; default 0).  This lets optional
            // and fallback scanners (THOR, ClamAV) sit at the end in a
            // defined order without disturbing the primary scanners.
            if (a.sortOrder != b.sortOrder)
                return a.sortOrder < b.sortOrder;
            return false;  // keep original (alphabetical) order otherwise
        });

    for (const ScannerProfile &profile : sorted) {
        const bool enabled = m_config.scannerEnabled(profile.id);
        auto *tab = new ScannerTab(profile, m_config, m_tabs);
        // Tab status messages stay within the tab — they are not
        // forwarded to the global status bar.
        // Forward every finding live to the consolidated view
        connect(tab->aggregator(), &ResultAggregator::findingAdded,
                this, [this, profile, tab](const ScanFinding &f) {
                    // Authoritative run number = this scanner's stable position
                    // in the orchestrator's session list (+1), so live findings
                    // and the finished report always agree — even across aborts
                    // or parallel runs.  (Previously inferred from
                    // m_reports.size(), which desynced when a run was aborted
                    // and mis-attributed findings to the wrong scanner.)
                    const int runNumber = m_orchestrator
                        ? m_orchestrator->sessions().indexOf(&tab->session()) + 1
                        : 0;
                    if (f.type == ScanFinding::Type::Infected) {
                        if (m_consolidated)
                            m_consolidated->addFinding(profile.displayName, runNumber, f);
                    } else if (f.type == ScanFinding::Type::Skipped) {
                        if (m_skipped)
                            m_skipped->addSkipped(profile.displayName, f);
                    }
                });
        // The completed scan report is forwarded to the consolidated view in
        // wireScanFinishedSummary(), on ScanOrchestrator::sessionFinished —
        // not here.  The pipeline's ScanJob injects the pre-filter names and
        // prescan stats into the report *after* the session emits
        // scanReportReady, so capturing it at this point would drop them.

        // Forward stall and resource warnings to the checklist.  The
        // stall *warning* is purely informational here; the escalation
        // clock is driven separately by escalationDue/escalationCleared.
        connect(&tab->session(), &ScanSession::stallDetected,
                this, [this, profile, tab](const QString &msg) {
                    if (m_consolidated)
                        m_consolidated->addChecklistWarning(
                            profile.displayName, msg + tab->progressSuffix(),
                            /*removableOnResolve=*/true);
                });
        connect(&tab->session(), &ScanSession::stallResolved,
                this, [this, profile]() {
                    if (m_consolidated)
                        m_consolidated->removeChecklistWarnings(profile.displayName);
                });
        connect(&tab->session(), &ScanSession::escalationDue,
                this, [this, profile]() {
                    m_escalatedScanners.insert(profile.id);
                    maybeShowStallEscalation();
                });
        connect(&tab->session(), &ScanSession::escalationCleared,
                this, [this, profile]() {
                    m_escalatedScanners.remove(profile.id);
                    // A resolved episode must not block a future,
                    // independent one: allow the dialog to show again.
                    m_stallDialogShown = false;
                });
        connect(&tab->session(), &ScanSession::resourceWarning,
                this, [this, profile, tab](ResourceMonitor::Resource res, qint64 available, qint64) {
                    if (!m_consolidated) return;
                    // Headline ("Low temporary storage: 87% used, …",
                    // "Low memory: …", "Low disk space: …") plus an
                    // optional actionable hint on a second line.  The
                    // central formatter keeps the wording in sync with
                    // the per-tab activity log and banner so the user
                    // sees a coherent story across surfaces.
                    //
                    // Built in two steps (not via a ternary) to
                    // sidestep QT_USE_QSTRINGBUILDER — the two
                    // branches would otherwise have different
                    // QStringBuilder<…> instantiations and refuse
                    // to unify.
                    const QString head =
                        ResourceWarningFormatter::headline(res, available);
                    const QString tip =
                        ResourceWarningFormatter::tipText(res);
                    // Progress suffix right after the headline (matches the
                    // per-tab presentation), then the hint on its own line.
                    // The scanner name lets the user tell which scan was
                    // running when the resource got tight.
                    QString msg = head + tab->progressSuffix();
                    if (!tip.isEmpty())
                        msg += QLatin1Char('\n') + tip;
                    m_consolidated->addChecklistWarning(profile.displayName, msg);
                });

        // Per-scanner scan/update buttons → single-scanner pipeline.
        connect(tab, &ScannerTab::scanRequested,
                this, &MainWindow::startScanForTab);
        connect(tab, &ScannerTab::updateRequested,
                this, &MainWindow::startUpdateForTab);

        const int idx = m_tabs->addTab(tab,
            enabled ? QIcon::fromTheme(QStringLiteral("security-low"))
                    : QIcon::fromTheme(QStringLiteral("media-playback-pause")),
            profile.displayName);

        // Store scanner ID in tab data for context menu.
        m_tabs->tabBar()->setTabData(idx, profile.id);

        if (!enabled) {
            m_tabs->tabBar()->setTabToolTip(idx,
                i18n("%1 (disabled – not included in Scan All)", profile.displayName));
        }

        // ── Tab icon: track scanner state changes ─────────────────────
        connect(&tab->controller(), &ProcessController::stateChanged,
                this, [this, tab](ProcessController::State state) {
            if (state == ProcessController::State::Running) {
                ++m_runningScanners;
                // Pass volume label to consolidated view at scan start
                // so prettifyPath works for live-arriving findings.
                if (m_consolidated && !tab->volumeLabel().isEmpty())
                    m_consolidated->setVolumeLabel(tab->volumeLabel());
                if (m_skipped && !tab->volumeLabel().isEmpty())
                    m_skipped->setVolumeLabel(tab->volumeLabel());
            } else if (state == ProcessController::State::Idle) {
                m_runningScanners = qMax(0, m_runningScanners - 1);
            }
            updateTabIcon(m_tabs->indexOf(tab));
            updateConsolidatedTabIcon();
            updateGlobalActionState();
        });
        // Update icon after scan report is built (to reflect findings).
        connect(tab, &ScannerTab::scanReportReady,
                this, [this, tab]() {
            updateTabIcon(m_tabs->indexOf(tab));
            updateConsolidatedTabIcon();
            updateTargetLock();
            updateGlobalActionState();
        });
        // Reset icon when user clears the tab.
        connect(tab, &ScannerTab::resultsCleared,
                this, [this, tab]() {
            updateTabIcon(m_tabs->indexOf(tab));
            updateConsolidatedTabIcon();
            updateGlobalActionState();
            updateTargetLock();
        });
        // Update icon when health check completes.
        connect(tab, &ScannerTab::healthCheckFinished,
                this, [this, tab]() {
            updateTabIcon(m_tabs->indexOf(tab));
        });
    }

    // Push current targets to all tabs and keep them in sync.
    auto pushTargets = [this]() {
        const QStringList t = m_targetPanel ? m_targetPanel->targets()
                                            : QStringList{};
        TargetListWidget::VolumeInfo vi;
        QList<VolumeInfo> vis;
        if (m_targetPanel) {
            vi  = m_targetPanel->volumeInfo();
            vis = m_targetPanel->volumeInfos();
        }
        for (int i = 0; i < m_tabs->count(); ++i) {
            if (auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i))) {
                tab->setTargets(t);
                tab->setVolumeInfo(vi.label, vi.uuid, vi.device);
                tab->setVolumeInfos(vis);
            }
        }
    };
    pushTargets();
    if (m_targetPanel) {
        // Disconnect previous connection (rebuild may be called multiple times)
        disconnect(m_targetPanel, &TargetListWidget::targetsChanged, nullptr, nullptr);
        connect(m_targetPanel, &TargetListWidget::targetsChanged,
                this, pushTargets);
        connect(m_targetPanel, &TargetListWidget::targetsChanged,
                this, &MainWindow::updateGlobalActionState);
    }

    // Show consolidated tab by default.
    m_tabs->setCurrentIndex(m_consolidatedTabIdx);
    updateGlobalActionState();
}

// ── existing slots ────────────────────────────────────────────────────────────

void MainWindow::onWindowsPartitions()
{
    // scanPartitions() is asynchronous (worker thread) and the follow-up
    // onScanPartitionsFinished() opens modal dialogs and drives the mount flow.
    // Without this guard, repeated clicks during the async scan start several
    // concurrent scans whose finished-handlers stack nested dialogs and re-enter
    // the mount logic — a reported crash path.  Mark the flow busy, which both
    // ignores re-entrant calls here and disables the Mount action (visual cue
    // that work is in progress); cleared again in onScanPartitionsFinished().
    if (m_mountFlowBusy)
        return;
    m_mountFlowBusy = true;
    updateGlobalActionState();
    m_mountManager.scanPartitions();
}

void MainWindow::onScanPartitionsFinished(const QList<WindowsPartition> &partitions)
{
    // The mount flow ends when this handler returns (on any of its many early
    // exits): clear the busy guard and re-enable the Mount action.  qScopeGuard
    // makes that happen regardless of which return path is taken.
    const auto endMountFlow = qScopeGuard([this] {
        m_mountFlowBusy = false;
        updateGlobalActionState();
    });

    if (partitions.isEmpty()) {
        setGlobalStatus(i18n("No Windows drives found."), StatusContext::Mount);
        KMessageBox::information(this,
            i18n("No NTFS, exFAT, FAT or BitLocker partitions were detected "
                 "on this system.\n\n"
                 "If you expected to find Windows partitions, check that the "
                 "disk is connected and recognized by the system."),
            i18n("No Partitions Found"));
        return;
    }

    // Warn once per session about drives still mounted from a previous session
    // that startup cleanup could not release (they are in use).  They are not
    // offered for mounting (re-mounting would double-mount the device); the user
    // must close whatever is using them and restart avrunner to release them.
    if (!m_staleLeftoverWarned) {
        QStringList stale;
        for (const WindowsPartition &p : partitions)
            if (p.staleLeftover)
                stale << p.displayName();
        if (!stale.isEmpty()) {
            m_staleLeftoverWarned = true;
            KMessageBox::information(this,
                i18n("These drives are still mounted from a previous AVRunner "
                     "session:\n\n%1\n\n"
                     "AVRunner cannot mount them again. Close any programs using "
                     "them (for example an open file-manager window), then "
                     "restart AVRunner to release them.",
                     stale.join(QLatin1Char('\n'))),
                i18n("Drives From a Previous Session"));
        }
    }

    // When the scan was triggered by Unmount action and there is nothing to
    // mount (all partitions already mounted), open on the Unmount tab directly.
    // PartitionSelectDialog handles this automatically when toMount is empty.

    // Probe BitLocker volumes for their clear-key state *before* building the
    // dialog, so each one shows the right lock icon and status line.  Reading
    // the raw device needs root via pkexec; this runs on the GUI thread, like
    // the existing key-protector probe.  (partitions is const — work on a copy.)
    QList<WindowsPartition> parts = partitions;

    // probeBitLockerMeta() blocks the GUI thread (pkexec + waitForFinished), so
    // when there is BitLocker work to do, show a wait cursor for that stretch.
    // Because the probe blocks without spinning the event loop, flush one paint
    // pass so the cursor actually appears — excluding user input keeps that
    // flush from delivering queued clicks (re-entrancy is already guarded, but
    // this avoids processing them at all).  Restored before the dialog opens.
    bool anyBitLocker = false;
    for (const WindowsPartition &p : partitions)
        if (p.isBitLocker) { anyBitLocker = true; break; }
    if (anyBitLocker) {
        QApplication::setOverrideCursor(Qt::WaitCursor);
        QApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
    }
    for (WindowsPartition &p : parts) {
        if (!p.isBitLocker) continue;
        const auto meta = MountManager::probeBitLockerMeta(p);
        p.bitlockerClearKey = meta.clearKey;
        p.bitlockerConverting = meta.converting;
        if (p.keyProtectorIds.isEmpty())
            p.keyProtectorIds = meta.keyProtectorIds;
    }
    if (anyBitLocker)
        QApplication::restoreOverrideCursor();

    // ── Step 1: let the user choose which partitions to mount/unmount ─────
    PartitionSelectDialog selectDlg(parts,
                                    m_config.showAllPartitionsEnabled(),
                                    this);

    if (selectDlg.exec() != QDialog::Accepted)
        return;

    // ── Step 2: unmount selected partitions ─────────────────────────────────
    const QList<WindowsPartition> toUnmount = selectDlg.selectedForUnmount();
    for (const WindowsPartition &p : toUnmount)
        m_mountManager.unmountPartition(p);

    // ── Step 3: for each partition to mount, ask for BitLocker key if needed,
    //           then mount read-only ─────────────────────────────────────────
    for (WindowsPartition p : selectDlg.selectedForMount()) {
        if (p.isBitLocker && !p.bitlockerClearKey) {
            // Fetch key protector IDs in the GUI thread so pkexec can reach
            // the Polkit agent.  Only fetch if not already populated (e.g.
            // from a previous attempt or the scan-time merge).
            if (p.keyProtectorIds.isEmpty())
                p.keyProtectorIds = MountManager::fetchKeyProtectorIds(p);

            BitLockerDialog keyDlg(p, this,
                m_mountManager.cachedRecoveryKey(p.uuid));
            keyDlg.exec();

            switch (keyDlg.dialogResult()) {
            case BitLockerDialog::Result::Unlock:
                m_mountManager.mountPartition(p, keyDlg.recoveryKey());
                break;
            case BitLockerDialog::Result::Skip:
                setGlobalStatus(
                    i18n("Skipped %1.", p.displayName()), StatusContext::Mount);
                break;
            case BitLockerDialog::Result::Cancel:
                // Cancelling one drive's key prompt skips only that drive; the
                // remaining selected partitions are still mounted.  (Use "Skip"
                // and "Cancel" interchangeably here — both drop just this one.)
                setGlobalStatus(
                    i18n("Skipped %1.", p.displayName()), StatusContext::Mount);
                break;
            }
        } else {
            m_mountManager.mountPartition(p);
        }
    }
}

void MainWindow::onMountFinished(const WindowsPartition &p,
                                 bool success, const QString &message)
{
    const QString label = p.label.isEmpty() ? p.devicePath : p.label;
    if (success) {
        setGlobalStatus(message, StatusContext::Mount);
        // Add the mount point to the shared target panel
        if (m_targetPanel)
            m_targetPanel->addMountedPartition(p);
    } else {
        // Two cases need a recovery-key prompt here rather than a bare error:
        //  - a keyless (clear-key) mount whose clear-key datum did not actually
        //    decrypt the volume (only dislocker's real attempt reveals this); or
        //  - a key-protected volume that was re-routed to the BitLocker path
        //    after a misclassified plain mount and so never saw the key dialog
        //    (bitlockerNeedsKey).
        // For a volume reached this way, cancelling the prompt skips only THIS
        // drive — the surrounding batch loop has already moved on.
        if (p.isBitLocker && (p.bitlockerClearKey || p.bitlockerNeedsKey)) {
            WindowsPartition kp = p;
            kp.bitlockerClearKey = false;   // take the keyed path; blocks re-entry
            kp.bitlockerNeedsKey = false;
            if (kp.keyProtectorIds.isEmpty())
                kp.keyProtectorIds = MountManager::fetchKeyProtectorIds(kp);

            BitLockerDialog keyDlg(kp, this,
                m_mountManager.cachedRecoveryKey(kp.uuid));
            keyDlg.exec();

            switch (keyDlg.dialogResult()) {
            case BitLockerDialog::Result::Unlock:
                m_mountManager.mountPartition(kp, keyDlg.recoveryKey());
                return;
            case BitLockerDialog::Result::Skip:
                setGlobalStatus(
                    i18n("Skipped %1.", kp.displayName()), StatusContext::Mount);
                return;
            case BitLockerDialog::Result::Cancel:
                setGlobalStatus(i18n("Mount operation cancelled."),
                                StatusContext::Mount);
                return;
            }
            return;
        }

        if (p.isBitLocker && p.bitlockerConverting) {
            KMessageBox::error(this,
                i18n("BitLocker encryption is not yet complete. The drive "
                     "cannot be mounted in this state."),
                i18n("Mount Error"));
            setGlobalStatus(
                i18n("Mount failed: Windows has not finished encrypting %1 yet", label),
                StatusContext::Mount);
            return;
        }

        KMessageBox::error(this,
            i18n("Could not mount %1:\n%2", label, message),
            i18n("Mount Error"));
        setGlobalStatus(i18n("Mount failed: %1", label), StatusContext::Mount);
    }
}

void MainWindow::onUnmountFinished(const WindowsPartition &p,
                                   bool success, const QString &message)
{
    const QString label = p.displayName();
    if (success) {
        setGlobalStatus(i18n("%1 unmounted. %2", label, message), StatusContext::Mount);
        if (m_targetPanel)
            m_targetPanel->invalidateMountedPartition(p.mountPoint);
    } else {
        // Even during a deferred close we show the error; the window is
        // re-enabled briefly so the dialog is interactive.
        setEnabled(true);
        KMessageBox::error(this,
            i18n("Could not unmount %1:\n%2", label, message),
            i18n("Unmount Error"));
        setEnabled(!m_closePending);
    }

    // Deferred-close: check whether all pending unmounts have finished.
    if (m_closePending) {
        m_unmountsPending = qMax(0, m_unmountsPending - 1);
        if (m_unmountsPending == 0) {
            // All done — close() will call closeEvent() again.
            // Keep m_closePending true so closeEvent() skips the export
            // dialog on re-entry (we already confirmed in the first pass).
            close();
        }
    }
}

MainWindow::~MainWindow()
{
    LIFECYCLE_DTOR("MainWindow");
}

void MainWindow::onUnmountBusy(const WindowsPartition &p,
                               const QString &mountPoint,
                               const QString &fuserOutput,
                               const QList<qint64> &pids)
{
    setEnabled(true);

    // Build a structured per-process list from the PIDs fuser gave us.
    // For each, read /proc/<pid>/comm to get the process name.  This
    // works for every process holding the mount — KDE app, terminal,
    // background daemon, the lot.
    auto commForPid = [](qint64 pid) -> QString {
        QFile f(QStringLiteral("/proc/%1/comm").arg(pid));
        if (!f.open(QIODevice::ReadOnly | QIODevice::Text))
            return QStringLiteral("?");
        return QString::fromLocal8Bit(f.readAll()).trimmed();
    };

    QStringList lines;
    for (qint64 pid : pids) {
        // Pass the PID as a string so KI18n doesn't run its locale-aware
        // integer formatter on it — under a German locale "2185" would
        // otherwise come out as "2.185" (with thousands separator), which
        // is wrong for a process identifier.
        lines << i18nc("Process holding a mount busy: name and PID",
                       "%1 (PID %2)",
                       commForPid(pid),
                       QString::number(pid));
    }

    // If we managed to enumerate processes, show the structured list.
    // Otherwise fall back to the raw fuser -vm table — it's at least
    // informative even if it's not pretty.
    const QString processList = !lines.isEmpty()
        ? lines.join(QStringLiteral("\n"))
        : fuserOutput;

    const auto btn = KMessageBox::warningTwoActions(this,
        i18n("Cannot unmount %1 because it is still in use.\n\n"
             "Please close all programs and terminal windows that are "
             "accessing this partition, then try again.\n\n"
             "Processes using %2:\n%3",
             p.displayName(), mountPoint, processList),
        i18n("Partition Is Busy"),
        KGuiItem(i18n("Retry"), QStringLiteral("view-refresh")),
        KGuiItem(i18n("Go Back"), QStringLiteral("dialog-cancel")));

    setEnabled(!m_closePending);

    if (btn == KMessageBox::PrimaryAction) {
        m_mountManager.unmountPartition(p);
    } else {
        // User chose Go Back (or pressed Esc / closed the dialog) — abort
        // the busy-mount handling.  If we're in the middle of a deferred
        // close, abort the entire close sequence too: 'Go Back' means
        // "I'd rather not quit right now, take me back to avrunner".
        // Without this reset the next time the user tries to close,
        // closeEvent() would see m_closePending=true, skip the
        // export/scanner-confirm steps, re-emit unmountPartition for
        // every still-mounted partition, hit unmountBusy again, and
        // loop indefinitely.
        if (m_closePending) {
            m_closePending    = false;
            m_unmountsPending = 0;
            setEnabled(true);
            clearGlobalStatus(StatusContext::Mount);
        }
    }
}

void MainWindow::onConsolidatedCountChanged(int count)
{
    Q_UNUSED(count)
    if (m_consolidatedTabIdx < 0) return;
    // The Overview tab no longer shows findings, so it carries no count —
    // its title stays "Overview".  Refresh the Overall results tab's
    // warning icon and the global action state instead.
    if (m_checklistContext != ChecklistContext::None) return;
    updateCombinedTabLabel();
    updateGlobalActionState();
}

void MainWindow::updateCombinedTabLabel()
{
    if (!m_skipped) return;
    const int idx = m_tabs->indexOf(m_skipped);
    if (idx < 0) return;
    // No count in the title — the in-tab category buttons already show the
    // infected/not-scanned counts.  A warning icon is the only at-a-glance
    // cue that the tab holds findings.
    const int total = (m_consolidated ? m_consolidated->findingCount() : 0)
                    + m_skipped->skippedCount();
    m_tabs->setTabText(idx, i18n("Overall results"));
    m_tabs->setTabIcon(idx, QIcon::fromTheme(total > 0
        ? QStringLiteral("dialog-warning")
        : QStringLiteral("view-statistics")));
}

void MainWindow::updateTabIcon(int tabIndex)
{
    auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(tabIndex));
    if (!tab) return;

    QIcon icon;
    const auto state = tab->controller().state();
    const auto mode  = tab->controller().runMode();

    // Tab counts as 'busy' if either the scanner process itself is
    // running, or the pipeline that owns this tab's ScanJob has
    // started but not yet reached the actual scanner process.  The
    // second case covers the pre-scan window (FuseProxyJob, FileCount,
    // pre-scan callbacks) — without this, the tab icon would stay on
    // the previous run's outcome until the scanner binary launches,
    // which on large NTFS volumes can be a multi-minute delay.
    auto *pipeline = m_orchestrator ? m_orchestrator->pipeline() : nullptr;
    bool pipelineBusyForThisTab = false;
    if (pipeline && pipeline->isRunning()
        && state == ProcessController::State::Idle) {
        // Match this tab's session to a ScanJob in the pipeline.  If
        // the ScanJob exists at all (the orchestrator built one), the
        // tab is part of the running pipeline.
        const auto jobs = pipeline->allJobs();
        for (auto *job : jobs) {
            auto *sj = qobject_cast<ScanJob *>(job);
            if (sj && sj->session() == &tab->session()) {
                pipelineBusyForThisTab = true;
                break;
            }
        }
    }

    if (state == ProcessController::State::Running) {
        // Scanner is active.
        icon = (mode == ProcessController::RunMode::Update)
            ? QIcon::fromTheme(QStringLiteral("system-software-update"))
            : QIcon::fromTheme(QStringLiteral("media-playback-start"));
    } else if (state == ProcessController::State::Stopping) {
        icon = QIcon::fromTheme(QStringLiteral("media-playback-stop"));
    } else if (pipelineBusyForThisTab && tab->lastReport().scannerName.isEmpty()) {
        // Pre-scan phase — same icon as a running scan so the user
        // sees activity immediately when they hit 'Scan', not only
        // after the file count has finished.
        //
        // Only applies when this tab hasn't produced a report yet.
        // Otherwise — i.e. in a multi-scanner run where this tab is
        // already done but peers are still running — fall through to
        // the result icon below.  The tab's own state is what counts;
        // pipeline-wide activity is communicated elsewhere (status bar,
        // consolidated tab).
        icon = QIcon::fromTheme(QStringLiteral("media-playback-start"));
    } else {
        // Idle — show result of last scan (if any).
        const auto &report = tab->lastReport();
        if (!report.scannerName.isEmpty()) {
            // A scan has completed at some point.
            if (report.state == ScanResult::State::Aborted)
                icon = QIcon::fromTheme(QStringLiteral("dialog-warning"));
            else if (report.state == ScanResult::State::Crashed)
                icon = QIcon::fromTheme(QStringLiteral("dialog-error"));
            else if (report.threatsFound())
                icon = QIcon::fromTheme(QStringLiteral("dialog-warning"));
            else if (report.hasCoverageWarning())
                icon = QIcon::fromTheme(QStringLiteral("dialog-warning"));
            else
                icon = QIcon::fromTheme(QStringLiteral("dialog-ok-apply"));
        } else {
            // No scan yet or cleared — check health / enabled status.
            const QString scannerId = m_tabs->tabBar()->tabData(tabIndex).toString();
            if (!scannerId.isEmpty() && !m_config.scannerEnabled(scannerId))
                icon = QIcon::fromTheme(QStringLiteral("media-playback-pause"));
            else if (tab->healthStatus() == HealthChecker::Status::NoBinary)
                icon = QIcon::fromTheme(QStringLiteral("dialog-error"));
            else if (tab->healthStatus() == HealthChecker::Status::LicenceFailed
                     || tab->healthStatus() == HealthChecker::Status::EicarFailed)
                icon = QIcon::fromTheme(QStringLiteral("dialog-warning"));
            else
                icon = QIcon::fromTheme(QStringLiteral("security-low"));
        }
    }

    m_tabs->setTabIcon(tabIndex, icon);

    // Set tooltip for health issues.
    if (tab->healthStatus() != HealthChecker::Status::Pending
        && tab->healthStatus() != HealthChecker::Status::Healthy
        && tab->controller().state() == ProcessController::State::Idle
        && tab->lastReport().scannerName.isEmpty()) {
        m_tabs->tabBar()->setTabToolTip(tabIndex, tab->healthMessage());
    }
}

void MainWindow::updateConsolidatedTabIcon()
{
    if (m_consolidatedTabIdx < 0) return;

    QIcon icon;
    if (m_runningScanners > 0) {
        // At least one scanner is still running.
        icon = QIcon::fromTheme(QStringLiteral("media-playback-start"));
    } else if (m_consolidated && m_consolidated->hasReports()) {
        // All scanners finished — show result.
        if (m_consolidated->findingCount() > 0)
            icon = QIcon::fromTheme(QStringLiteral("dialog-warning"));
        else
            icon = QIcon::fromTheme(QStringLiteral("dialog-ok-apply"));
    } else {
        // No scan yet or cleared — neutral icon.
        icon = QIcon::fromTheme(QStringLiteral("view-statistics"));
    }

    m_tabs->setTabIcon(m_consolidatedTabIdx, icon);
}

void MainWindow::updateTargetLock()
{
    if (!m_targetPanel || !m_consolidated) return;

    const bool orchestrating = m_orchestrator && m_orchestrator->isRunning();
    const bool hasSkipped = m_skipped && m_skipped->skippedCount() > 0;

    if (orchestrating) {
        m_targetPanel->setLocked(true,
            i18n("Scan targets are locked while scanners are running."));
    } else if (m_consolidated->hasUnexportedFindings()
        || (hasSkipped && !m_consolidated->isHtmlExported())) {
        m_targetPanel->setLocked(true,
            i18n("Scan targets are locked because scan results have not "
                 "been exported yet. Export or clear the results "
                 "to unlock."));
    } else if (m_consolidated->hasReports()) {
        m_targetPanel->setLocked(true,
            i18n("Scan targets are locked while scan results are present. "
                 "Export or clear the results to unlock."));
    } else {
        m_targetPanel->setLocked(false);
    }
}

void MainWindow::onQuitKeepMounted()
{
    m_keepMounted = true;
    close();
}

void MainWindow::onQuitKeepWritable()
{
    // Only signals intent.  The read-write remount itself happens in
    // closeEvent(), *after* all the quit confirmations have passed — so that
    // cancelling the quit (e.g. at the "scanners still running" prompt) never
    // leaves the drives writable.
    m_remountRwOnQuit = true;
    close();
}

// ── Orchestrated operations ───────────────────────────────────────────────────

void MainWindow::tickUpdateCountdown()
{
    if (!m_consolidated || m_updateCountdownDeadlines.isEmpty()) {
        if (m_updateCountdownTimer)
            m_updateCountdownTimer->stop();
        return;
    }

    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (auto it = m_updateCountdownDeadlines.cbegin();
         it != m_updateCountdownDeadlines.cend(); ++it) {
        // Ceil to whole seconds so the first tick shows the full window
        // (e.g. "2:00") and it never displays 0:00 while still polling.
        const int rem = std::max(0, static_cast<int>((it.value() - now + 999) / 1000));
        const QString mmss = QStringLiteral("%1:%2")
            .arg(rem / 60)
            .arg(rem % 60, 2, 10, QLatin1Char('0'));
        m_consolidated->updateChecklistStep(it.key(), true, false,
            i18nc("checklist detail counting down the post-update signature "
                  "poll; %1 is mm:ss remaining",
                  "Checking for new signatures (%1 remaining)\u2026", mmss));
    }
}

void MainWindow::onUpdateAll()
{
    // Collect enabled scanner-tab sessions.
    QList<ScanSession *> sessions;
    for (int i = 0; i < m_tabs->count(); ++i) {
        if (auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i))) {
            if (m_config.scannerEnabled(tab->session().profile().id))
                sessions.append(&tab->session());
        }
    }
    if (sessions.isEmpty()) return;

    // Refuse to tear down a running orchestrator (same hard guard as the
    // per-tab Update path).  The "Update All" action is also UI-disabled
    // while busy; this is defence in depth against ever deleting a live
    // pipeline (and its FUSE-proxy socket notifier) out from under itself.
    if (m_orchestrator && m_orchestrator->isRunning()) {
        KMessageBox::information(this,
            i18n("A scan or update is already running.\n\n"
                 "Please wait for it to finish, or stop it first."),
            i18n("Update not possible"));
        return;
    }

    // Discard any previous orchestrator.
    delete m_orchestrator;
    m_orchestrator = new ScanOrchestrator(this);
    for (auto *s : sessions)
        m_orchestrator->addSession(s);

    setGlobalStatus(i18n("Updating signatures for all scanners\u2026"), StatusContext::Orchestrator);
    updateGlobalActionState();

    // Offline is no longer a modal abort: the orchestrator reports a
    // SkippedOffline outcome per scanner and finishes the run normally
    // (see onUpdateRunFinished).

    // Switch to consolidated tab so the user sees overall progress.
    if (m_consolidatedTabIdx >= 0)
        m_tabs->setCurrentIndex(m_consolidatedTabIdx);

    // Show update checklist.
    if (m_consolidated) {
        QStringList scannerNames;
        QList<bool> clickable;
        for (auto *s : sessions) {
            scannerNames << s->profile().displayName;
            clickable << true;
        }
        m_consolidated->showChecklist(scannerNames,
            i18n("Signature update"), clickable);
        m_checklistContext = ChecklistContext::Updates;

        // Animate every row from the moment the update starts, not only once
        // each scanner's post-update poll begins.  On slow media the update
        // command itself runs for many seconds (updatePollingStarted fires only
        // after the tool finishes), during which the overview would otherwise
        // sit idle.  The live countdown detail replaces this text later.
        for (int i = 0; i < scannerNames.size(); ++i)
            m_consolidated->updateChecklistStep(i, /*running=*/true,
                /*done=*/false, i18n("Updating signatures\u2026"));
    }

    // ── Per-tab update-poll-finished signal — feeds the checklist. ────
    // Each tab's pollSignatureChange() cycle emits updatePollingFinished
    // with the real outcome once the post-update signature change has
    // settled (or timed out).  We trust this instead of the orchestrator's
    // exit-code-based 'success' flag, which can't see daemon-async
    // updates.
    //
    // We track how many of these are still pending — the orchestrator's
    // allFinished only knows when the update *processes* have ended,
    // which for trigger-only tools (ESET upd) is long before the
    // daemon-side download is done.  Cleanup waits for both.
    // Completion is owned by the orchestrator now (updateRunFinished).  No
    // hand-maintained poll counter here.
    qCInfo(lcUpdate).noquote()
        << "onUpdateAll: wiring up" << sessions.size()
        << "scanner update poll handlers";

    // Live countdown of the post-update poll, shown per waiting row.  One
    // shared 1s timer drives all active rows from their deadlines.
    m_updateCountdownDeadlines.clear();
    if (!m_updateCountdownTimer) {
        m_updateCountdownTimer = new QTimer(this);
        m_updateCountdownTimer->setInterval(1000);
        connect(m_updateCountdownTimer, &QTimer::timeout,
                this, &MainWindow::tickUpdateCountdown);
    }
    m_updateCountdownTimer->stop();

    for (auto *s : sessions) {
        ScannerTab *tab = nullptr;
        for (int t = 0; t < m_tabs->count(); ++t) {
            auto *candidate = qobject_cast<ScannerTab *>(m_tabs->widget(t));
            if (candidate && &candidate->session() == s) {
                tab = candidate;
                break;
            }
        }
        if (!tab) {
            // Defensive: a session with no backing tab can't drive the poll
            // cycle, so settle it as Skipped once the run is active (queued
            // so it lands after startAllUpdates()).  Should never happen —
            // sessions are gathered from tabs above.
            qCWarning(lcUpdate).noquote()
                << "onUpdateAll: no tab found for session"
                << s->profile().displayName << "— marking Skipped";
            QTimer::singleShot(0, this, [this, s]() {
                if (m_orchestrator && m_orchestrator->isUpdatingRun())
                    s->reportUpdateOutcome(UpdateOutcome::Skipped);
            });
            continue;
        }
        const int stepIdx = sessions.indexOf(s);
        qCInfo(lcUpdate).noquote()
            << "onUpdateAll: tab" << tab->session().profile().displayName
            << "-> stepIdx" << stepIdx;

        // Polling started — flip the row into the "waiting" intermediate
        // state.  This signal is emitted from ScannerTab::onProcessFinished
        // *after* the tool has finished but *before* the poll cycle runs
        // its first iteration, so the ordering against
        // updatePollingFinished is guaranteed by Qt's synchronous emit
        // semantics: Started always arrives before Finished.
        connect(tab, &ScannerTab::updatePollingStarted,
                this, [this, tab, stepIdx]() {
                    if (!m_consolidated) return;
                    qCInfo(lcUpdate).noquote()
                        << "onUpdateAll: polling started for"
                        << tab->session().profile().displayName
                        << "(stepIdx" << stepIdx << ")";
                    // Start a live countdown of the poll window.  The timeout
                    // is per-profile (default 15s, e.g. ESET 120s); record the
                    // deadline, paint the initial text now, and let the shared
                    // 1s timer tick it down (see tickUpdateCountdown).
                    const int secs = tab->session().profile()
                                         .updatePollTimeoutSeconds;
                    m_updateCountdownDeadlines.insert(stepIdx,
                        QDateTime::currentMSecsSinceEpoch()
                            + qint64(qMax(0, secs)) * 1000);
                    tickUpdateCountdown();
                    if (!m_updateCountdownTimer->isActive())
                        m_updateCountdownTimer->start();
                });

        connect(tab, &ScannerTab::updatePollingFinished,
                this, [this, tab, stepIdx](ScannerTab::UpdatePollingOutcome outcome) {
                    // Stop counting this row down; the outcome text replaces it.
                    m_updateCountdownDeadlines.remove(stepIdx);
                    if (m_updateCountdownDeadlines.isEmpty()
                        && m_updateCountdownTimer)
                        m_updateCountdownTimer->stop();
                    if (m_consolidated)
                        applyUpdateOutcomeToChecklist(stepIdx, tab, outcome);
                    qCInfo(lcUpdate).noquote()
                        << "onUpdateAll: poll finished for"
                        << tab->session().profile().displayName
                        << "(stepIdx" << stepIdx << ")";
                    // Accounting is owned by the session/orchestrator now:
                    // ScannerTab::finishUpdatePolling reports the settled
                    // outcome to its session, which the orchestrator listens
                    // to.  MainWindow only renders.
                });
    }

    // ── Orchestrator-side updateFinished: just the status bar.  The
    //    checklist row is managed by the tab's own updatePollingStarted
    //    / updatePollingFinished pair above — a single writer per row,
    //    to avoid a race that previously overwrote AlreadyCurrent with
    //    "Waiting…" when WithSecure's fast-exit fired in the same
    //    synchronous emit chain as ScanOrchestrator::updateFinished.
    connect(m_orchestrator, &ScanOrchestrator::updateFinished,
            this, [this](int index, bool success) {
                const auto &sessions = m_orchestrator->sessions();
                if (index < 0 || index >= sessions.size()) return;
                const QString name = sessions[index]->profile().displayName;

                setGlobalStatus(success
                    ? i18n("%1: update triggered, checking for new signatures\u2026", name)
                    : i18n("%1: update finished with error, "
                           "checking for new signatures\u2026", name),
                    StatusContext::Orchestrator);
            });

    connect(m_orchestrator, &ScanOrchestrator::updateRunFinished,
            this, &MainWindow::onUpdateRunFinished);

    m_orchestrator->startAllUpdates();
    updateTargetLock();
}

void MainWindow::onUpdateRunFinished(const QList<ScannerUpdateResult> &results)
{
    qCInfo(lcUpdate).noquote()
        << "onUpdateRunFinished:" << results.size() << "scanners settled";

    // Render the rows the per-tab poll path doesn't cover (offline /
    // aborted / not attempted).  Online outcomes were already rendered by
    // applyUpdateOutcomeToChecklist via the tab's updatePollingFinished.
    if (m_consolidated) {
        for (int i = 0; i < results.size(); ++i)
            renderUpdateResultRow(i, results[i]);
    }

    // The per-scanner "…checking…" messages were posted at StatusContext::
    // Orchestrator, which outranks Idle — so drop that context first, else
    // the priority guard in setGlobalStatus() would reject the summary and
    // the last "checking…" line would stay stuck in the status bar.
    clearGlobalStatus(StatusContext::Orchestrator);
    setGlobalStatus(updateRunSummary(results), StatusContext::Idle);
    updateGlobalActionState();

    if (m_consolidated) {
        m_consolidated->showChecklistSummary(
            i18n("<b>Signature update completed.</b>"),
            i18n("Scan with all scanners"));
    }

    // Keep m_checklistContext == Updates here.  The summary shows a "Scan with
    // all scanners" call-to-action whose handler (checklistActionRequested)
    // starts the scan only while the context is Updates; resetting it to None
    // made that button merely switch views instead of scanning.  The next real
    // action sets the context appropriately — onScanAll() (via this CTA or the
    // toolbar) sets it to Scans, a new update sets it to Updates.

    if (m_orchestrator) {
        m_orchestrator->disconnectSessions();
        m_orchestrator->deleteLater();
        m_orchestrator = nullptr;
    }
}

void MainWindow::renderUpdateResultRow(int stepIdx, const ScannerUpdateResult &result)
{
    if (!m_consolidated) return;

    switch (result.outcome) {
    case UpdateOutcome::SkippedOffline:
        m_consolidated->updateChecklistStep(stepIdx, false, true,
            i18nc("checklist detail when an update was skipped offline",
                  "Skipped — no internet connection"));
        break;
    case UpdateOutcome::Aborted:
        m_consolidated->updateChecklistStep(stepIdx, false, true,
            i18nc("checklist detail when an update was aborted by the user",
                  "Aborted"));
        break;
    case UpdateOutcome::Skipped:
        m_consolidated->updateChecklistStep(stepIdx, false, true,
            i18nc("checklist detail when an update was not attempted",
                  "Not updated"));
        break;
    case UpdateOutcome::Updated:
    case UpdateOutcome::AlreadyCurrent:
    case UpdateOutcome::Failed:
    case UpdateOutcome::Unconfirmed:
        // Already rendered by applyUpdateOutcomeToChecklist (tab path).
        break;
    }
}

QString MainWindow::updateRunSummary(const QList<ScannerUpdateResult> &results) const
{
    if (results.isEmpty())
        return i18n("Signature update completed.");

    int offline = 0, aborted = 0;
    for (const auto &r : results) {
        if (r.outcome == UpdateOutcome::SkippedOffline)
            ++offline;
        else if (r.outcome == UpdateOutcome::Aborted)
            ++aborted;
    }
    if (offline == results.size())
        return i18n("Signature update skipped — no internet connection.");
    if (aborted == results.size())
        return i18n("Signature update aborted.");
    return i18n("Signature update completed.");
}

bool MainWindow::confirmTargetsNotProtected(const QStringList &targets)
{
    // Whitelist of roots where a legitimate scan target lives (path-prefix,
    // by design): udisks user media (desinfect: /run/media/<user>/), the
    // classic /media, manual /mnt mounts, and avrunner's own volume mounts.
    // A target outside these is flagged — unknown/system locations warn by
    // default (fail-safe) instead of relying on a never-complete blacklist.
    // QStorageInfo below is used only to phrase the warning precisely, never
    // to decide whether to warn.
    static const QStringList allowedRoots = {
        QStringLiteral("/run/media/"),
        QStringLiteral("/media/"),
        QStringLiteral("/mnt/"),
        QStringLiteral("/run/avrunner/"),
        QStringLiteral("/tmp/avrunner-"),
    };
    // Pseudo-filesystems and the live medium: part of the running system,
    // never a sensible target, and scanning them can wedge the machine.
    static const QStringList liveRoots = {
        QStringLiteral("/proc"), QStringLiteral("/sys"),
        QStringLiteral("/dev"),  QStringLiteral("/run/live"),
        QStringLiteral("/cdrom"),
    };
    // Filesystems udisks mounts uid-mapped (no native owners) — readable
    // without elevated rights.  Everything else (ext4/btrfs/xfs…) keeps native
    // owners, so a foreign mount of one may need elevation.
    static const QStringList uidMappedFs = {
        QStringLiteral("vfat"), QStringLiteral("exfat"),
        QStringLiteral("ntfs"), QStringLiteral("ntfs3"),
        QStringLiteral("fuseblk"), QStringLiteral("msdos"),
    };

    QString desinfectDMp;
    const DesinfectDStatus dd = locateDesinfectD(/*mountIfNeeded=*/false);
    if (!dd.mountPoint.isEmpty())
        desinfectDMp = QDir(dd.mountPoint).canonicalPath();

    // The block device backing '/'.  Anything on the same device belongs to
    // the running system too — notably /home and /boot, which Desinfec't lays
    // out as separate btrfs subvolumes (own mount points, but the same
    // device as /), so a plain rootPath()=="/" check would miss them.
    const QByteArray rootDevice = QStorageInfo(QStringLiteral("/")).device();

    const auto isUnder = [](const QString &path, const QString &base) {
        if (base.isEmpty()) return false;
        if (path == base)   return true;
        const QString b = base.endsWith(QLatin1Char('/'))
                              ? base : base + QLatin1Char('/');
        return path.startsWith(b);
    };

    QStringList lines;   // "<path> — <reason>" per flagged target
    bool anyLive = false, anyDesinfectD = false,
         anyElevated = false, anyWritable = false;

    for (const QString &t : targets) {
        const QString canon = QDir(t).canonicalPath();
        const QString path  = canon.isEmpty() ? t : canon;

        const QStorageInfo si(path);
        const QString root     = si.rootPath();
        const QString fsType   = QString::fromUtf8(si.fileSystemType());
        const bool    writable = si.isValid() && !si.isReadOnly();

        const bool isLive = root == QLatin1String("/")
            || (!rootDevice.isEmpty() && si.device() == rootDevice)
            || std::any_of(liveRoots.cbegin(), liveRoots.cend(),
                   [&](const QString &r) { return isUnder(path, r); });

        const bool isDesinfectD = !desinfectDMp.isEmpty()
            && (isUnder(path, desinfectDMp) || isUnder(desinfectDMp, path));

        const bool allowed = std::any_of(allowedRoots.cbegin(),
            allowedRoots.cend(),
            [&](const QString &r) { return path.startsWith(r); });

        // Flag if it's the live system, DESINFECT_D (even inside a whitelisted
        // media root), or simply outside the whitelist.
        if (!isLive && !isDesinfectD && allowed)
            continue;

        QString reason;
        if (isLive) {
            anyLive = true;
            reason = i18n("live system");
        } else if (isDesinfectD) {
            anyDesinfectD = true;
            reason = i18n("data-exchange volume (DESINFECT_D)");
        } else {
            // Foreign mount outside the whitelist (avrunner's own would be
            // allowed).  Elevation matters only for native-owner filesystems,
            // the delete risk only for writable ones.
            reason = i18n("external volume");
            if (si.isValid() && !uidMappedFs.contains(fsType))
                anyElevated = true;
            if (writable)
                anyWritable = true;
        }
        lines << i18n("%1 — %2", t, reason);
    }

    if (lines.isEmpty())
        return true;

    // Body: intro, the flagged paths, then only the bullets that apply to at
    // least one flagged target.
    QString body = i18n("Be careful with these scan targets:")
                 + QStringLiteral("\n\n")
                 + lines.join(QLatin1Char('\n'))
                 + QStringLiteral("\n\n");

    const QString bullet = QStringLiteral("\u2022 ");
    if (anyLive)
        body += bullet + i18n("They belong to the running Desinfec't system. "
                              "Scanning them is pointless and can, in the worst "
                              "case, crash the computer.")
              + QLatin1Char('\n');
    if (anyDesinfectD)
        body += bullet + i18n("Data-exchange volume (DESINFECT_D): scanning it "
                              "is harmless in itself, but cleaning could affect "
                              "malware secured there or other files.")
              + QLatin1Char('\n');
    if (anyElevated)
        body += bullet + i18n("AVRunner did not mount these volumes itself; "
                              "full access may need elevated privileges in the "
                              "scan options.")
              + QLatin1Char('\n');
    if (anyWritable)
        body += bullet + i18n("On writable volumes, scanners may delete files "
                              "they consider malicious without asking.")
              + QLatin1Char('\n');

    body += QStringLiteral("\n") + i18n("Scan these targets anyway?");

    const QString title = anyLive ? i18n("Dangerous Scan Target")
                                   : i18n("Unusual Scan Target");

    const auto btn = KMessageBox::warningTwoActions(this, body, title,
        KGuiItem(i18n("Scan Anyway")),
        KStandardGuiItem::cancel());
    return btn == KMessageBox::PrimaryAction;
}

bool MainWindow::confirmTargetsScannable(const QStringList &targets)
{
    QStringList unsupported;
    for (const QString &t : targets)
        if (TargetListWidget::isNetworkLocation(t))
            unsupported << t;

    if (unsupported.isEmpty())
        return true;

    KMessageBox::informationList(this,
        i18n("The following scan targets are network/KIO locations that "
             "cannot be scanned directly. A URL such as smb:// and a "
             "KIO/gvfs mount under /run/user/… are user-private and lazily "
             "populated, so the scan engines cannot read them.\n\n"
             "To scan a network share, mount it into the Linux filesystem "
             "first (for example with mount.cifs) and select the mount point "
             "as a scan target."),
        unsupported,
        i18n("Scan Target Not Supported"));
    return false;
}

void MainWindow::onScanAll()
{
    // Check that targets are set.
    const QStringList targets = m_targetPanel ? m_targetPanel->targets()
                                              : QStringList{};
    if (targets.isEmpty()) {
        KMessageBox::information(this,
            i18n("Before starting a scanner, you need to select which files "
                 "it should examine.\n\n"
                 "\"Mount Drives\" adds FAT and NTFS partitions directly as "
                 "scan targets. In \"Scan Targets\" you can narrow the "
                 "selection to subdirectories or add additional directories "
                 "accessible from the base system."),
            i18n("No Scan Targets"));
        return;
    }
    if (!confirmTargetsNotProtected(targets))
        return;
    if (!confirmTargetsScannable(targets))
        return;
    QList<ScanSession *> sessions;
    for (int i = 0; i < m_tabs->count(); ++i) {
        if (auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i))) {
            if (m_config.scannerEnabled(tab->session().profile().id))
                sessions.append(&tab->session());
        }
    }
    if (sessions.isEmpty()) return;

    // Refuse to tear down a running orchestrator (same hard guard as the
    // per-tab Scan path).  The "Scan All" action is also UI-disabled while
    // busy; this is defence in depth against ever deleting a live pipeline
    // (and its FUSE-proxy socket notifier) out from under itself.
    if (m_orchestrator && m_orchestrator->isRunning()) {
        KMessageBox::information(this,
            i18n("A scan or update is already running.\n\n"
                 "Please wait for it to finish, or stop it first."),
            i18n("Scan Already Running"));
        return;
    }

    // Discard any previous orchestrator.
    delete m_orchestrator;
    m_orchestrator = new ScanOrchestrator(this);
    for (auto *s : sessions)
        m_orchestrator->addSession(s);

    setGlobalStatus(i18n("Scanning with all scanners\u2026"), StatusContext::Orchestrator);
    updateGlobalActionState();

    // Always use the current targets from the target panel — sessions
    // may still hold stale proxy-mount paths from a previous scan.
    if (m_targetPanel) {
        const QStringList targets = m_targetPanel->targets();
        m_orchestrator->setTargets(targets);
        const auto vi = m_targetPanel->volumeInfo();
        m_orchestrator->setVolumeInfo(vi.label, vi.uuid, vi.device);
        const auto vinfos = m_targetPanel->volumeInfos();
        m_orchestrator->setVolumeInfos(vinfos);
        // Register device→human-label so per-path prettifyPath() shows each
        // volume's real label instead of the sanitised synthetic-dir form.
        AVRunner::clearVolumeLabelRegistry();
        for (const auto &v : vinfos)
            AVRunner::registerVolumeLabel(v.device, v.label);
        const bool ntfs = std::any_of(targets.cbegin(), targets.cend(),
            [this](const QString &t) { return m_mountManager.isNtfsPath(t); });
        m_orchestrator->setHasNtfsTargets(ntfs);
    }

    // Switch to consolidated tab so the user sees the overall progress.
    if (m_consolidatedTabIdx >= 0)
        m_tabs->setCurrentIndex(m_consolidatedTabIdx);

    // Start the pipeline first, so pipeline() is available.
    const auto mode = m_config.parallelScanEnabled()
        ? ScanOrchestrator::Parallel : ScanOrchestrator::Sequential;
    m_orchestrator->startAllScans(mode, m_config.currentScanOptions());

    // Reset prolonged-stall state for the new run.
    m_escalatedScanners.clear();
    m_stallDialogShown = false;

    wirePipelineChecklist();
    wireScanFinishedSummary();

    // Refresh all tab icons so the pre-scan-busy state is visible
    // immediately — without this the tabs would keep the previous
    // run's outcome icon until the actual scanner process starts,
    // which is after FuseProxyJob and FileCountJob have completed.
    // While we're at it, reset each tab's pre-scan-log deduplication
    // memory so the first message of the new pipeline isn't
    // suppressed by a leftover identical message from the prior run.
    for (int i = 0; i < m_tabs->count(); ++i) {
        if (auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i)))
            tab->resetPreScanLogDedup();
        updateTabIcon(i);
    }

    updateGlobalActionState();
    updateTargetLock();
}

void MainWindow::onScanAllAndShutdown()
{
    m_shutdownPending = true;
    onScanAll();

    if (!m_orchestrator) {
        // onScanAll failed (no targets, no scanners).
        m_shutdownPending = false;
        return;
    }

    // Override the allFinished handler to trigger shutdown.
    connect(m_orchestrator, &ScanOrchestrator::allFinished,
            this, &MainWindow::onShutdownAfterScan,
            Qt::UniqueConnection);
}

void MainWindow::onShutdownAfterScan()
{
    m_shutdownPending = false;

    // ── Check for scanner errors ─────────────────────────────────────────
    bool hasError = false;
    for (const auto *s : m_orchestrator->sessions()) {
        const ScanReport &rpt = s->lastReport();
        if (rpt.state == ScanResult::State::Crashed
            || rpt.state == ScanResult::State::Aborted) {
            hasError = true;
            break;
        }
    }
    if (hasError) {
        const QString msg =
            i18n("Shutdown cancelled — a scanner crashed or was aborted.");
        qInfo().noquote() << msg;
        setGlobalStatus(msg, StatusContext::Shutdown);
        return;
    }

    // ── Mount DESINFECT_D if not mounted ─────────────────────────────────
    qInfo().noquote() << "Shutdown: looking for DESINFECT_D partition...";
    const DesinfectDStatus dStatus = locateDesinfectD(/*mountIfNeeded=*/true);
    const QString desinfectMountPoint = dStatus.mountPoint;
    if (!desinfectMountPoint.isEmpty()) {
        qInfo().noquote() << "Shutdown: DESINFECT_D at" << desinfectMountPoint;
    }

    if (desinfectMountPoint.isEmpty()) {
        const QString msg = dStatus.partitionExists
            ? i18n("Shutdown cancelled — DESINFECT_D could not be mounted.")
            : i18n("Shutdown cancelled — DESINFECT_D partition not found.");
        qWarning().noquote() << msg;
        setGlobalStatus(msg, StatusContext::Shutdown);
        return;
    }

    // ── Check available memory before report export ────────────────────
    {
        const qint64 freeRam = ResourceMonitor::freeRamBytes();
        if (freeRam >= 0) {
            qInfo().noquote() << QStringLiteral(
                "Shutdown: %1 MiB RAM available")
                .arg(freeRam / (1024 * 1024));
            if (freeRam < 100 * 1024 * 1024) { // < 100 MiB
                const QString msg = i18n(
                    "Shutdown cancelled — insufficient memory (%1 MiB free).",
                    freeRam / (1024 * 1024));
                qWarning().noquote() << msg;
                setGlobalStatus(msg, StatusContext::Shutdown);
                return;
            }
        }
    }

    // ── Save HTML report ─────────────────────────────────────────────────
    // The filename is just timestamp-based — same pattern as the log
    // files copied below (`YYYY-MM-DD-HHMM-avrunner.log` etc.).  We
    // deliberately do *not* embed the volume label: DESINFECT_D is
    // typically FAT32/exFAT, where vfat rejects filenames containing
    // < > : " / \ | ? * with EINVAL — and NTFS volume labels can legally
    // contain any of those (real-world example: 'PRO25H2SAC C: 25.01.2026').
    // The volume identification is already in the HTML report's own
    // header section, so the filename doesn't need to carry it again.
    const QString timestamp = QDateTime::currentDateTime()
        .toString(QStringLiteral("yyyy-MM-dd-HHmm"));

    // Group this run's output in a per-run subdirectory named with the save
    // timestamp (avrunner_<yyyy-MM-dd-HHmm>), so each scan-&-shutdown lands in
    // its own folder on DESINFECT_D instead of scattering timestamp-prefixed
    // files across the root.  Report and logs go together.  Fall back to the
    // root (with the old timestamp-prefixed names) if the directory cannot be
    // created — a saved report must never be lost to a mkdir failure.
    QString outDir = desinfectMountPoint;
    bool inSubdir = false;
    {
        const QString runDir = desinfectMountPoint
            + QStringLiteral("/avrunner_") + timestamp;
        if (QDir().mkpath(runDir)) {
            outDir = runDir;
            inSubdir = true;
            qInfo().noquote() << "Shutdown: saving this run to" << runDir;
        } else {
            qWarning().noquote() << "Shutdown: could not create" << runDir
                                 << "— saving to DESINFECT_D root instead";
        }
    }
    // Inside the dated folder the names need no timestamp (the folder carries
    // it); at the root they keep the timestamp prefix so runs don't clash.
    // NB: not a ternary — with QT_USE_QSTRINGBUILDER the two branches are
    // differently-nested QStringBuilder<…> types that cannot unify under ?:.
    QString reportPath;
    if (inSubdir)
        reportPath = outDir + QStringLiteral("/avrunner-report.html");
    else
        reportPath = outDir + QStringLiteral("/avrunner-report-") + timestamp
                   + QStringLiteral(".html");

    if (m_consolidated) {
        const auto skippedRows = m_skipped
            ? m_skipped->skippedModel()->collectForReport()
            : QList<ReportSkipped>();
        // Hash every not-scanned file first (like headless) so the unattended
        // shutdown report is complete.  This can take a while on a real volume,
        // but scan-&-shutdown is a deliberate "leave it running" action; the
        // batch shows a cancellable progress dialog.
        const bool ok = m_consolidated->exportHtmlTo(reportPath, skippedRows,
                                                     /*silent=*/true,
                                                     /*hashSkipped=*/true);
        if (ok) {
            qInfo().noquote() << "Shutdown: report saved to" << reportPath;
            setGlobalStatus(
                i18n("Report saved to %1", reportPath),
                StatusContext::Shutdown);
        } else {
            // Cause is already logged by exportHtmlFile with the QFile
            // errorString.  The shutdown must continue regardless —
            // a saved report is a nice-to-have, not a precondition.
            qWarning().noquote()
                << "Shutdown: report export failed at" << reportPath
                << "— continuing without a saved report";
            setGlobalStatus(
                i18n("Could not save report to %1 — continuing shutdown.",
                     desinfectMountPoint),
                StatusContext::Shutdown);
        }
    }

    // ── Copy log files to DESINFECT_D ─────────────────────────────────
    // Collect the same set as avrunner-debug-report (keep the globs in sync):
    // the main log, the per-scanner avrunner-<id>.log(.1) files, the
    // file-list-diff logs (only present when LogFileList is active), the
    // dislocker log and the THOR Lite HTML report (<host>_thor_<time>.html,
    // written into /var/log/avrunner via --rebase-dir) — from both the normal
    // dir and the /tmp fallback.
    {
        const QStringList logGlobs = {
            QStringLiteral("avrunner*.log*"),
            QStringLiteral("avrunner-file-diff*.txt"),
            QStringLiteral("dislocker.log"),
            QStringLiteral("*_thor_*.html"),
        };
        QStringList candidates;
        const QStringList logDirs = {
            QStringLiteral("/var/log/avrunner"),
            QStringLiteral("/tmp"),
        };
        for (const QString &d : logDirs) {
            QDir dir(d);
            if (!dir.exists())
                continue;
            const QFileInfoList entries =
                dir.entryInfoList(logGlobs, QDir::Files);
            for (const QFileInfo &fi : entries)
                candidates << fi.absoluteFilePath();
        }
        for (const QString &src : candidates) {
            const QString baseName = QFileInfo(src).fileName();
            const QString dest = inSubdir
                ? QStringLiteral("%1/%2").arg(outDir, baseName)
                : QStringLiteral("%1/%2-%3").arg(outDir, timestamp, baseName);
            if (QFile::copy(src, dest))
                qInfo().noquote() << "Shutdown: saved" << dest;
            else
                qWarning().noquote() << "Shutdown: failed to copy" << baseName;
        }
    }

    // ── Countdown and shutdown ───────────────────────────────────────────
    qInfo().noquote() << "Shutdown: starting 30-second countdown";
    auto *countdownTimer = new QTimer(this);
    auto *remaining = new int(30);

    // Manage the Stop button for the countdown.  During scan, the Stop
    // action is wired to MainWindow::onStopAll (registered at action
    // creation time).  At this point the scan is already finished so
    // onStopAll would be a no-op — but it also runs setGlobalStatus
    // with StatusContext::Orchestrator, which together with our own
    // cancel-lambda below caused confusion in the past.  Temporarily
    // disconnect the default handler while the countdown is in effect;
    // restore it when the user cancels (or never, if poweroff fires —
    // the process is gone anyway).
    auto *stopAction = actionCollection()->action(QStringLiteral("stop_all"));
    if (stopAction) {
        disconnect(stopAction, &QAction::triggered,
                   this, &MainWindow::onStopAll);
        stopAction->setEnabled(true);
    }

    setGlobalStatus(
        i18n("Shutting down in %1 seconds\u2026 Click Stop to cancel.", *remaining),
        StatusContext::Shutdown);

    connect(countdownTimer, &QTimer::timeout, this,
            [this, countdownTimer, remaining, reportPath]() {
        --(*remaining);
        if (*remaining <= 0) {
            countdownTimer->stop();
            qInfo().noquote() << "Shutdown: executing systemctl poweroff";
            setGlobalStatus(i18n("Shutting down\u2026"), StatusContext::Shutdown);
            QProcess::startDetached(QStringLiteral("systemctl"),
                {QStringLiteral("poweroff")});
            // Don't delete remaining: it's still captured by the
            // cancel-lambda below.  The process is about to exit
            // anyway, the leak is harmless.
        } else {
            setGlobalStatus(
                i18n("Report saved. Shutting down in %1 seconds\u2026 "
                     "Click Stop to cancel.", *remaining),
                StatusContext::Shutdown);
        }
    });

    // Allow cancellation via Stop button.  This is the *only* slot
    // connected to stop_all while the countdown runs — the default
    // onStopAll handler was disconnected above.
    if (stopAction) {
        connect(stopAction, &QAction::triggered, this,
                [this, countdownTimer, remaining, stopAction]() {
            qInfo().noquote() << "Shutdown: Stop button pressed — cancelling countdown";
            countdownTimer->stop();
            countdownTimer->deleteLater();
            delete remaining;
            // Use StatusContext::Shutdown (not Idle) so the cancel
            // message actually displaces the countdown text — the
            // priority guard in setGlobalStatus only accepts equal-or-
            // higher contexts.
            setGlobalStatus(i18n("Shutdown cancelled."),
                            StatusContext::Shutdown);
            // Now drop back to Idle for future status updates.
            m_statusContext = StatusContext::Idle;
            // Restore the default Stop-button handler.
            disconnect(stopAction, &QAction::triggered, this, nullptr);
            connect(stopAction, &QAction::triggered,
                    this, &MainWindow::onStopAll);
            updateGlobalActionState();  // re-disable Stop (busy=false)
        });
    }

    countdownTimer->start(1000);
}

// ── Pipeline checklist wiring (shared by onScanAll + startScanForTab) ────────

QString MainWindow::signatureDateDetail(ScannerTab *tab)
{
    if (!tab) return i18n("Signatures updated");

    const QDateTime sigDate = tab->signatureDate();
    if (!sigDate.isValid())
        return i18n("Signature date unknown");

    const qint64 ageDays = sigDate.daysTo(QDateTime::currentDateTime());
    if (ageDays == 0)
        return i18n("Signatures from today");
    if (ageDays == 1)
        return i18n("Signatures from yesterday");
    return i18n("Signatures %1 days old", ageDays);
}

void MainWindow::applyUpdateOutcomeToChecklist(
        int stepIdx, ScannerTab *tab, ScannerTab::UpdatePollingOutcome outcome)
{
    if (!m_consolidated) return;
    if (tab) tab->refreshSignatureAge();   // grab the freshest value

    const QString dateDetail = signatureDateDetail(tab);
    const char *outcomeStr = "";
    switch (outcome) {
    case ScannerTab::UpdatePollingOutcome::Updated:        outcomeStr = "Updated"; break;
    case ScannerTab::UpdatePollingOutcome::AlreadyCurrent: outcomeStr = "AlreadyCurrent"; break;
    case ScannerTab::UpdatePollingOutcome::Failed:         outcomeStr = "Failed"; break;
    case ScannerTab::UpdatePollingOutcome::Unconfirmed:    outcomeStr = "Unconfirmed"; break;
    }
    qCInfo(lcUpdate).noquote()
        << "applyUpdateOutcomeToChecklist: stepIdx=" << stepIdx
        << "tab=" << (tab ? tab->session().profile().displayName : QStringLiteral("<null>"))
        << "outcome=" << outcomeStr
        << "dateDetail=" << dateDetail;

    switch (outcome) {
    case ScannerTab::UpdatePollingOutcome::Updated:
        m_consolidated->updateChecklistStep(stepIdx, false, true,
            i18nc("checklist detail when an update brought fresh signatures",
                  "%1 — new signatures installed", dateDetail));
        break;
    case ScannerTab::UpdatePollingOutcome::AlreadyCurrent:
        m_consolidated->updateChecklistStep(stepIdx, false, true,
            i18nc("checklist detail when an update found no new signatures",
                  "%1 — already current", dateDetail));
        break;
    case ScannerTab::UpdatePollingOutcome::Failed:
        m_consolidated->failChecklistStep(stepIdx,
            i18nc("checklist detail when a signature update fails",
                  "Signature update failed — %1", dateDetail));
        break;
    case ScannerTab::UpdatePollingOutcome::Unconfirmed:
        // Treat as success-with-caveat: the update process exited 0, but
        // we couldn't confirm that the signature database changed.
        // Mark the step done so the run can complete, but flag the
        // ambiguity in the detail text.
        m_consolidated->updateChecklistStep(stepIdx, false, true,
            i18nc("checklist detail when update result couldn't be verified",
                  "%1 — no new signatures found after %2 s",
                  dateDetail,
                  tab ? tab->session().profile().updatePollTimeoutSeconds : 15));
        break;
    }
}

void MainWindow::wirePipelineChecklist()
{
    if (!m_consolidated || !m_orchestrator || !m_orchestrator->pipeline())
        return;

    auto *pipeline = m_orchestrator->pipeline();
    QStringList steps;
    QList<bool> clickable;
    const auto jobs = pipeline->allJobs();

    // Build a mapping from pipeline job index → checklist step index.
    // Jobs with empty names are hidden from the checklist.
    m_pipelineToChecklist.clear();
    m_pipelineToChecklist.reserve(jobs.size());
    int stepIdx = 0;
    for (auto *job : jobs) {
        const QString n = job->name();
        if (n.isEmpty()) {
            m_pipelineToChecklist.append(-1);  // hidden
        } else {
            steps << n;
            clickable << (qobject_cast<ScanJob *>(job) != nullptr);
            m_pipelineToChecklist.append(stepIdx);
            ++stepIdx;
        }
    }
    m_consolidated->showChecklist(steps, i18n("Scan Progress"), clickable);
    m_checklistContext = ChecklistContext::Scans;

    // Mark the first job as running.
    if (!jobs.isEmpty())
        m_consolidated->updateChecklistStep(0, true, false);

    // Job progress → checklist detail (Übersicht) + per-tab status
    // label (Statuszeile).  Counter ticks land here every 250 ms or so,
    // which is why this signal MUST NOT touch the activity log — it
    // would scroll-spam the user.  Activity-log lines come from
    // jobActivityNote below, fired only at phase boundaries.
    connect(pipeline, &PipelineRunner::jobProgress,
            this, [this](int index, const QString &detail) {
                if (!m_consolidated) return;
                if (index < 0 || index >= m_pipelineToChecklist.size()) return;
                const int step = m_pipelineToChecklist[index];
                if (step < 0) return;  // hidden job
                m_consolidated->updateChecklistStep(step, true, false, detail);

                // Drive the per-tab status label too, so the running
                // counter is visible right under the scanner tabs
                // during the pre-scan phase.  ScanJob progress lands
                // here via the same path, but tab->onSessionStatus()
                // already handles status during scanning, so we skip
                // ScanJob explicitly to avoid fighting with that path.
                auto *pipeline = m_orchestrator ? m_orchestrator->pipeline() : nullptr;
                if (!pipeline) return;
                const auto jobs = pipeline->allJobs();
                if (index >= jobs.size()) return;
                if (qobject_cast<ScanJob *>(jobs[index]) != nullptr)
                    return;
                const QString stepName = jobs[index]->name();
                const QString combined = stepName.isEmpty()
                    ? detail
                    : i18nc("status-label: <step-name>: <detail>",
                            "%1: %2", stepName, detail);
                for (int i = 0; i < m_tabs->count(); ++i) {
                    if (auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i)))
                        tab->setPreScanStatus(combined);
                }
            });

    // Activity-log notes from pipeline jobs — emitted only at phase
    // boundaries (job start, sub-phase transitions, final outcome).
    // Each note becomes one line in the activity log of every scanner
    // tab whose scanner is part of the *current* pipeline run, so that
    // disabled or paused tabs don't accumulate noise about scans they
    // aren't participating in.  Skipped for ScanJobs themselves since
    // session-level statusMessage already covers what tabs need during
    // the scanning phase.
    connect(pipeline, &PipelineRunner::jobActivityNote,
            this, [this](int index, const QString &note) {
                auto *pipeline = m_orchestrator ? m_orchestrator->pipeline() : nullptr;
                if (!pipeline) return;
                const auto jobs = pipeline->allJobs();
                if (index < 0 || index >= jobs.size()) return;
                if (qobject_cast<ScanJob *>(jobs[index]) != nullptr) return;
                const QString stepName = jobs[index]->name();
                if (stepName.isEmpty()) return;

                // Collect the set of scanner IDs that have a ScanJob in
                // this pipeline run.  Done per-note (not cached) because
                // the pipeline is rebuilt for every scan run and this
                // handler outlives any single run — and the cost is
                // negligible: a handful of jobs, one set insert each.
                QSet<QString> activeScannerIds;
                for (auto *job : jobs) {
                    if (auto *sj = qobject_cast<ScanJob *>(job))
                        activeScannerIds.insert(sj->session()->profile().id);
                }
                if (activeScannerIds.isEmpty()) return;  // nothing to route to

                for (int i = 0; i < m_tabs->count(); ++i) {
                    auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i));
                    if (!tab) continue;
                    if (!activeScannerIds.contains(tab->scannerId())) continue;
                    tab->appendPreScanLog(stepName, note);
                }
            });

    // Job finished → checklist step completion.
    connect(pipeline, &PipelineRunner::jobFinished,
            this, [this](int index, bool success) {
                if (!m_consolidated) return;
                if (index < 0 || index >= m_pipelineToChecklist.size()) return;
                const int step = m_pipelineToChecklist[index];
                if (step < 0) return;  // hidden job

                auto *pipeline = m_orchestrator ? m_orchestrator->pipeline() : nullptr;
                if (!pipeline) return;

                const auto jobs = pipeline->allJobs();
                if (index >= jobs.size()) return;

                auto *scanJob = qobject_cast<ScanJob *>(jobs[index]);

                if (!scanJob) {
                    // Non-ScanJob (pre-scan, post-scan).  Either way the
                    // job's detail() is normally the best thing we can
                    // show — on failure it's typically already an error
                    // explanation (e.g. FuseProxyJob's "proxy crashed").
                    const auto *job = jobs[index];
                    if (!success)
                        m_consolidated->failChecklistStep(step, job->detail());
                    else
                        m_consolidated->updateChecklistStep(step, false, true,
                                                            job->detail());
                } else {
                    // ScanJob — the right discriminator is the report's
                    // verdict(), not the pipeline's success flag.  The
                    // pipeline reports success=true for every non-crash
                    // exit (including user abort and unexpected scanner
                    // exit codes), so we cannot trust it to mean "scan
                    // produced a meaningful result".
                    const auto &report = scanJob->session()->lastReport();
                    const ScanReport::Verdict v = report.verdict();
                    const bool reallyOk =
                        success
                        && report.state == ScanResult::State::Finished
                        && v != ScanReport::Verdict::Failed;

                    if (!reallyOk) {
                        // Crash, user abort, or finished-with-failure
                        // (unexpected exit code / no files scanned).
                        // Central outcomeText keeps the wording in sync
                        // with the activity log and HTML report.
                        // Suppress the exit-code suffix in the compact
                        // checklist cell — it appears in the per-tab
                        // activity log anyway.
                        const QString outcome =
                            ScanReportFormatter::outcomeText(report,
                                                             /*includeExitCode=*/false);
                        m_consolidated->failChecklistStep(step, outcome);
                    } else {
                        // True success — clean or threats found, possibly
                        // with a coverage warning.
                        QString detail;
                        if (report.avrunnerInfected > 0)
                            detail = i18np("%1 finding", "%1 findings",
                                           report.avrunnerInfected);
                        else if (report.threatsFound())
                            // Scanner reported infection via its summary
                            // count or exit code, with no per-file detail.
                            detail = i18nc("scan result: threats found, no per-file count",
                                           "Threats found");
                        else
                            detail = i18nc("scan result: no threats", "Clean");

                        // Always show coverage when less than 100%.
                        const int pct = report.coveragePercent();
                        if (report.hasCoverageWarning()) {
                            // Below threshold: warning icon, coverage leads.
                            detail = i18n("\u26a0 %1% scanned", pct);
                            if (report.avrunnerInfected > 0)
                                detail += i18np(", %1 finding", ", %1 findings",
                                                report.avrunnerInfected);
                            else if (report.threatsFound())
                                detail += i18nc("appended to coverage line",
                                                ", threats found");
                        } else if (pct < 100 && pct > 0) {
                            // Below 100% but above threshold: append coverage.
                            detail += i18n(" (%1% scanned)", pct);
                        }
                        m_consolidated->updateChecklistStep(step, false, true, detail);
                    }
                }

                // Mark the next pipeline step as Running so the
                // checklist (and its pulse animation) keeps showing
                // visible activity through the silent moments between
                // jobs.  Pre-scan jobs always run sequentially, so we
                // honour the parallel-mode flag only when looking at
                // the next ScanJob.
                //
                // Skip this entirely when the run was stopped: the next job
                // will never start, so advertising it as Running would leave
                // that scanner's row stuck on the play icon + pulse animation
                // after the pipeline ends.  A stopped run leaves not-yet-run
                // scanners in their neutral Pending state instead.
                if (index + 1 < jobs.size()
                    && m_orchestrator && m_orchestrator->pipeline()
                    && !m_orchestrator->wasStopped()) {
                    auto *nextJob = jobs[index + 1];
                    const bool nextIsScan = (qobject_cast<ScanJob *>(nextJob) != nullptr);
                    const bool skipParallelHint =
                        nextIsScan && m_config.parallelScanEnabled();
                    if (!skipParallelHint
                        && nextJob->state() == OrchestratorJob::State::Pending) {
                        const int nextStep = (index + 1 < m_pipelineToChecklist.size())
                            ? m_pipelineToChecklist[index + 1] : -1;
                        if (nextStep >= 0) {
                            // Mark as running with no detail text — the
                            // pulse animation alone signals activity.
                            // Pre-scan jobs (FuseProxyJob, FileCountJob)
                            // emit their own progressChanged details as
                            // they progress; ScanJobs likewise via the
                            // session-level signals.  A generic
                            // 'Starting…' would just be noise once the
                            // animation is in place.
                            m_consolidated->updateChecklistStep(
                                nextStep, true, false, QString());
                        }
                    }
                }
            });

    // Forward scan progress for percentage display.
    connect(m_orchestrator, &ScanOrchestrator::progress,
            this, [this](int index, qint64 scanned, qint64 total) {
                if (!m_consolidated || !m_orchestrator || !m_orchestrator->pipeline()) return;
                auto *pipeline = m_orchestrator->pipeline();
                const auto jobs = pipeline->allJobs();
                for (int i = 0; i < jobs.size(); ++i) {
                    auto *scanJob = qobject_cast<ScanJob *>(jobs[i]);
                    if (scanJob && m_orchestrator->sessions().indexOf(scanJob->session()) == index) {
                        const int step = (i < m_pipelineToChecklist.size())
                            ? m_pipelineToChecklist[i] : -1;
                        if (step >= 0 && total > 0) {
                            const int pct = static_cast<int>(100 * scanned / total);
                            m_consolidated->updateChecklistStep(step, true, false,
                                QStringLiteral("%1%").arg(pct));
                        }
                        break;
                    }
                }
            });

    // Tab-icon refresh on pipeline-end.  At pipeline-start the icon
    // refresh is handled by the caller immediately after wiring (see
    // the two startAllScans callers).  At pipeline-end every tab's
    // ScanJob has already moved its ProcessController out of Running,
    // so the icons need a second pass to pick up that the pipeline
    // also stopped (otherwise tabs whose ScanJob ran but is now
    // pending — e.g. in sequential mode — would stay on the busy
    // icon).
    connect(pipeline, &PipelineRunner::finished,
            this, [this]() {
                for (int i = 0; i < m_tabs->count(); ++i)
                    updateTabIcon(i);
            });
}

void MainWindow::wireScanFinishedSummary()
{
    connect(m_orchestrator, &ScanOrchestrator::sessionFinished,
            this, [this](int index, const ScanReport &report) {
                // Capture the fully-populated report here — by now the
                // pipeline's ScanJob has injected the pre-filter names and the
                // prescan stats (source files, hardlink-dedup count) that are
                // added *after* the session's earlier scanReportReady.
                if (m_consolidated) {
                    if (!report.volumeLabel.isEmpty())
                        m_consolidated->setVolumeLabel(report.volumeLabel);
                    m_consolidated->addReport(report, index + 1);
                }
                const int done  = m_orchestrator->completedCount();
                const int total = m_orchestrator->totalCount();
                setGlobalStatus(
                    i18n("Scanner %1 of %2 finished.", done, total),
                    StatusContext::Orchestrator);
            });

    connect(m_orchestrator, &ScanOrchestrator::allFinished,
            this, [this]() {
                const bool stopped = m_orchestrator && m_orchestrator->wasStopped();
                const QString failedJob = m_orchestrator
                    ? m_orchestrator->failedJobName() : QString();

                if (stopped && !failedJob.isEmpty()) {
                    // Pipeline aborted due to a job failure.
                    setGlobalStatus(
                        i18n("Scan aborted: %1 failed.", failedJob),
                        StatusContext::Idle);
                } else if (stopped) {
                    setGlobalStatus(
                        i18n("Scans stopped by user."),
                        StatusContext::Idle);
                } else {
                    setGlobalStatus(
                        i18n("All scans completed."),
                        StatusContext::Idle);
                }
                updateGlobalActionState();
                if (m_consolidated) {
                    if (stopped && !failedJob.isEmpty()) {
                        const int findings = m_consolidated->findingCount();
                        QString summary = i18n("<b>Scan aborted: \"%1\" failed.</b>",
                                               failedJob);
                        if (findings > 0)
                            summary += QStringLiteral(" ") +
                                i18np("%1 finding so far.", "%1 findings so far.", findings);
                        m_consolidated->showChecklistSummary(summary,
                            findings > 0 ? i18n("Show consolidated results") : QString());
                    } else if (stopped) {
                        const int findings = m_consolidated->findingCount();
                        QString summary = i18n("<b>Scan stopped by user.</b>");
                        if (findings > 0)
                            summary += QStringLiteral(" ") +
                                i18np("%1 finding so far.", "%1 findings so far.", findings);
                        m_consolidated->showChecklistSummary(summary,
                            findings > 0 ? i18n("Show consolidated results") : QString());
                    } else {
                        const int findings = m_consolidated->findingCount();
                        const int skipped = m_skipped ? m_skipped->skippedCount() : 0;

                        if (findings > 0) {
                            QString summary = QStringLiteral(
                                "<b><span style='color:#cc0000'>%1</span></b>")
                                .arg(i18np("%1 finding", "%1 findings", findings));
                            if (skipped > 0)
                                summary += i18np(", %1 file skipped", ", %1 files skipped", skipped);
                            m_consolidated->showChecklistSummary(summary,
                                i18n("Show consolidated results"));
                        } else {
                            QString summary = QStringLiteral(
                                "<b><span style='color:#228b22'>%1</span></b>")
                                .arg(i18n("No infected files found."));
                            if (skipped > 0)
                                summary += i18np("  %1 file skipped.", "  %1 files skipped.", skipped);
                            m_consolidated->showChecklistSummary(summary, {});
                        }
                    }
                }
                if (!m_shutdownPending) {
                    m_orchestrator->disconnectSessions();
                    m_orchestrator->deleteLater();
                    m_orchestrator = nullptr;

                    // Apply a scanner-config change that arrived mid-scan and
                    // was deferred (see onManageScanners).  The pipeline is now
                    // disconnected and torn down, so rebuilding the per-scanner
                    // tabs is safe.  m_consolidated / m_skipped are preserved by
                    // buildTabs(), so the just-finished results stay visible.
                    if (m_pendingScannerRebuild) {
                        m_pendingScannerRebuild = false;
                        buildTabs();
                        updateStepperAnchors();
                    }
                }
                updateTargetLock();
            });
}

// ── Single-scanner pipeline (per-tab Scan/Update buttons) ────────────────────

void MainWindow::startScanForTab(ScannerTab *tab)
{
    // Check that targets are set.
    const QStringList targets = m_targetPanel ? m_targetPanel->targets()
                                              : QStringList{};
    if (targets.isEmpty()) {
        KMessageBox::information(this,
            i18n("Before starting a scanner, you need to select which files "
                 "it should examine.\n\n"
                 "\"Mount Drives\" adds FAT and NTFS partitions directly as "
                 "scan targets. In \"Scan Targets\" you can narrow the "
                 "selection to subdirectories or add additional directories "
                 "accessible from the base system."),
            i18n("No Scan Targets"));
        return;
    }

    if (!confirmTargetsNotProtected(targets))
        return;

    if (!confirmTargetsScannable(targets))
        return;

    // Prevent starting while another pipeline is running.
    if (m_orchestrator && m_orchestrator->isRunning()) {
        KMessageBox::information(this,
            i18n("A scan or update is already running.\n\n"
                 "Please wait for it to finish, or stop it first."),
            i18n("Scan Already Running"));
        return;
    }

    // Build a single-scanner pipeline.
    delete m_orchestrator;
    m_orchestrator = new ScanOrchestrator(this);
    m_orchestrator->addSession(&tab->session());

    // Always use the current targets from the target panel.
    if (m_targetPanel) {
        const QStringList targets = m_targetPanel->targets();
        m_orchestrator->setTargets(targets);
        const auto vi = m_targetPanel->volumeInfo();
        m_orchestrator->setVolumeInfo(vi.label, vi.uuid, vi.device);
        const auto vinfos = m_targetPanel->volumeInfos();
        m_orchestrator->setVolumeInfos(vinfos);
        // Register device→human-label so per-path prettifyPath() shows each
        // volume's real label instead of the sanitised synthetic-dir form.
        AVRunner::clearVolumeLabelRegistry();
        for (const auto &v : vinfos)
            AVRunner::registerVolumeLabel(v.device, v.label);
        const bool ntfs = std::any_of(targets.cbegin(), targets.cend(),
            [this](const QString &t) { return m_mountManager.isNtfsPath(t); });
        m_orchestrator->setHasNtfsTargets(ntfs);
    }

    setGlobalStatus(i18n("Scanning with %1\u2026", tab->displayName()),
                    StatusContext::Orchestrator);
    updateGlobalActionState();

    m_orchestrator->startAllScans(ScanOrchestrator::Sequential,
                                  m_config.currentScanOptions());

    // Reset prolonged-stall state for the new run.
    m_escalatedScanners.clear();
    m_stallDialogShown = false;

    wirePipelineChecklist();
    wireScanFinishedSummary();

    // Refresh all tab icons so the pre-scan-busy state shows up
    // immediately (see comment at the other startAllScans caller).
    // Same reset of pre-scan-log deduplication so the new pipeline's
    // first message isn't masked by an identical leftover from the
    // previous run.
    for (int i = 0; i < m_tabs->count(); ++i) {
        if (auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i)))
            tab->resetPreScanLogDedup();
        updateTabIcon(i);
    }

    updateGlobalActionState();
    updateTargetLock();
}

void MainWindow::startUpdateForTab(ScannerTab *tab)
{
    // Prevent starting while another pipeline is running.
    if (m_orchestrator && m_orchestrator->isRunning()) {
        KMessageBox::information(this,
            i18n("A scan or update is already running.\n\n"
                 "Please wait for it to finish, or stop it first."),
            i18n("Update not possible"));
        return;
    }

    // Build a single-scanner update orchestrator.
    delete m_orchestrator;
    m_orchestrator = new ScanOrchestrator(this);
    m_orchestrator->addSession(&tab->session());

    setGlobalStatus(i18n("Updating signatures for %1\u2026", tab->displayName()),
                    StatusContext::Orchestrator);
    updateGlobalActionState();

    // Show update checklist.
    if (m_consolidated) {
        QStringList steps;
        steps << tab->displayName();
        m_consolidated->showChecklist(steps, i18n("Signature update"), {true});
        m_checklistContext = ChecklistContext::Updates;
        m_consolidated->updateChecklistStep(0, true, false);
    }

    // Offline is reported per-scanner via updateRunFinished (no modal).

    // Per-tab update: route the checklist outcome through the tab's
    // poll-started / poll-finished signals.  Single writer per row,
    // same approach as in onUpdateAll.
    qCInfo(lcUpdate).noquote()
        << "startUpdateForTab: tab" << tab->session().profile().displayName
        << "-> stepIdx 0";

    connect(tab, &ScannerTab::updatePollingStarted,
            this, [this, tab]() {
                if (!m_consolidated) return;
                qCInfo(lcUpdate).noquote()
                    << "startUpdateForTab: polling started for"
                    << tab->session().profile().displayName;
                m_consolidated->updateChecklistStep(0, true, false,
                    i18nc("checklist detail while post-update polling runs",
                          "Update triggered, checking for new signatures\u2026"));
            });

    connect(tab, &ScannerTab::updatePollingFinished,
            this, [this, tab](ScannerTab::UpdatePollingOutcome outcome) {
                if (m_consolidated)
                    applyUpdateOutcomeToChecklist(0, tab, outcome);
                qCInfo(lcUpdate).noquote()
                    << "startUpdateForTab: poll finished for"
                    << tab->session().profile().displayName;
                // Accounting handled by the session/orchestrator (see
                // ScannerTab::finishUpdatePolling).  MainWindow only renders.
            });

    // Orchestrator-side updateFinished: status bar only.  Checklist
    // is exclusively driven by the tab signals above.
    connect(m_orchestrator, &ScanOrchestrator::updateFinished,
            this, [tab, this](int index, bool success) {
                Q_UNUSED(index)
                setGlobalStatus(success
                    ? i18n("%1: update triggered, checking for new signatures\u2026",
                           tab->session().profile().displayName)
                    : i18n("%1: update finished with error, "
                           "checking for new signatures\u2026",
                           tab->session().profile().displayName),
                    StatusContext::Orchestrator);
            });

    connect(m_orchestrator, &ScanOrchestrator::updateRunFinished,
            this, &MainWindow::onUpdateRunFinished);

    m_orchestrator->startAllUpdates();
    updateTargetLock();
}

void MainWindow::onStopAll()
{
    if (m_orchestrator && m_orchestrator->isUpdatingRun()) {
        // Abort a signature-update run: cancel each tab's post-update poll
        // first (so no stray outcome arrives), then let the orchestrator
        // mark the remaining scanners Aborted and finish the run through the
        // normal updateRunFinished() path.  abortUpdates() is synchronous and
        // onUpdateRunFinished() already sets the final status, so we return.
        qCInfo(lcUpdate).noquote() << "onStopAll: aborting signature update run";
        for (int i = 0; i < m_tabs->count(); ++i) {
            if (auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i)))
                tab->cancelUpdatePolling();
        }
        // Tear down the post-update countdown (deadline map + 1s timer).  It is
        // normally cleared per row via each tab's updatePollingFinished, which
        // cancelUpdatePolling does NOT emit — so without this the timer keeps
        // firing tickUpdateCountdown, re-writing "Checking for new signatures
        // (0:00 remaining)…" onto the checklist and making it reappear (with
        // the pulse) after the next scan.
        m_updateCountdownDeadlines.clear();
        if (m_updateCountdownTimer)
            m_updateCountdownTimer->stop();
        m_orchestrator->abortUpdates();
        return;
    }

    if (m_orchestrator && m_orchestrator->isRunning())
        m_orchestrator->stopAll();

    setGlobalStatus(i18n("Stopping all scanners\u2026"), StatusContext::Orchestrator);
}

void MainWindow::onSaveReport()
{
    if (m_consolidated)
        m_consolidated->exportHtml(m_skipped ? m_skipped->skippedModel()->collectForReport() : QList<ReportSkipped>());
}

void MainWindow::onResetAll()
{
    // Nothing count-related to clear here: the pre-count total is
    // re-established per scan (ScanJob injects the pipeline's fileCount into
    // the controller unconditionally), so a later scan of a different target
    // always uses its own freshly determined count.

    if (m_consolidated)
        m_consolidated->requestClear();
    if (m_skipped)
        m_skipped->clear();
}

void MainWindow::onClean()
{
    if (!m_consolidated || m_consolidated->findingCount() == 0) return;

    CleanDialog dlg(m_consolidated->model(), &m_mountManager, this);
    dlg.exec();
}

void MainWindow::onExportLogs()
{
    // The export (and its scratch space) live on DESINFECT_D.
    const DesinfectDStatus dd = locateDesinfectD(/*mountIfNeeded=*/true);
    if (dd.mountPoint.isEmpty()) {
        KMessageBox::error(
            this,
            i18n("The log export is saved to the data-exchange volume "
                 "(DESINFECT_D), but it could not be found or mounted."),
            i18n("DESINFECT_D Not Available"));
        return;
    }

    // Scope choice and data-sharing consent in one dialog.
    const auto choice = KMessageBox::questionTwoActionsCancel(
        this,
        i18n("A log export bundles avrunner's logs and system information "
             "into a ZIP archive on the data-exchange volume (DESINFECT_D).\n\n"
             "A debug report additionally includes the kernel log (dmesg), "
             "the current boot's system journal, and a crash backtrace if "
             "avrunner has crashed.\n\n"
             "Note: the export can contain personal data — file paths from the "
             "scanned Windows volume (including the Windows user name), volume "
             "identifiers and serial numbers. Only share it with people you "
             "trust."),
        i18n("Export Logs"),
        KGuiItem(i18n("Logs Only"), QStringLiteral("text-x-generic")),
        KGuiItem(i18n("Debug Report"), QStringLiteral("tools-report-bug")),
        KStandardGuiItem::cancel());

    QString scope;
    switch (choice) {
    case KMessageBox::PrimaryAction:   scope = QStringLiteral("minimal"); break;
    case KMessageBox::SecondaryAction: scope = QStringLiteral("full");    break;
    default:                           return;  // Cancel
    }

    auto *proc = new QProcess(this);
    proc->setProgram(QStringLiteral("/usr/lib/avrunner/avrunner-debug-report"));
    proc->setArguments({ QStringLiteral("--scope"), scope,
                         QStringLiteral("--dest"),  dd.mountPoint });
    connect(proc, &QProcess::finished, this,
            [this, proc](int exitCode, QProcess::ExitStatus status) {
        const QString out =
            QString::fromUtf8(proc->readAllStandardOutput()).trimmed();
        const QString err =
            QString::fromUtf8(proc->readAllStandardError()).trimmed();
        proc->deleteLater();
        if (status == QProcess::NormalExit && exitCode == 0 && !out.isEmpty()) {
            KMessageBox::information(
                this,
                i18n("The log export was saved to the data-exchange volume "
                     "(DESINFECT_D):\n\n%1", QFileInfo(out).fileName()),
                i18n("Log Export Complete"));
        } else {
            KMessageBox::error(
                this,
                i18n("The log export could not be completed.\n\n%1",
                     err.isEmpty() ? i18n("Unknown error.") : err),
                i18n("Log Export Failed"));
        }
    });
    proc->start();
}

// ── Tab context menu ──────────────────────────────────────────────────────────

void MainWindow::onTabContextMenu(const QPoint &pos)
{
    const int tabIndex = m_tabs->tabBar()->tabAt(pos);
    if (tabIndex < 0) return;

    // Only show context menu for scanner tabs (not consolidated/spacer).
    auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(tabIndex));
    if (!tab) return;

    const QString scannerId = m_tabs->tabBar()->tabData(tabIndex).toString();
    if (scannerId.isEmpty()) return;

    const bool enabled = m_config.scannerEnabled(scannerId);

    QMenu menu(this);

    // Enable/Disable toggle.
    auto *toggleAction = menu.addAction(
        enabled ? QIcon::fromTheme(QStringLiteral("media-playback-pause"))
                : QIcon::fromTheme(QStringLiteral("media-playback-start")),
        enabled ? i18n("Disable Scanner") : i18n("Enable Scanner"));

    menu.addSeparator();

    // Move left/right.
    // Find the first and last scanner tab indices (after spacer).
    int firstScannerIdx = -1, lastScannerIdx = -1;
    for (int i = 0; i < m_tabs->count(); ++i) {
        if (qobject_cast<ScannerTab *>(m_tabs->widget(i))) {
            if (firstScannerIdx < 0) firstScannerIdx = i;
            lastScannerIdx = i;
        }
    }

    auto *moveLeftAction = menu.addAction(
        QIcon::fromTheme(QStringLiteral("go-previous")),
        i18n("Move Left"));
    moveLeftAction->setEnabled(tabIndex > firstScannerIdx);

    auto *moveRightAction = menu.addAction(
        QIcon::fromTheme(QStringLiteral("go-next")),
        i18n("Move Right"));
    moveRightAction->setEnabled(tabIndex < lastScannerIdx);

    // Execute menu.
    auto *chosen = menu.exec(m_tabs->tabBar()->mapToGlobal(pos));
    if (!chosen) return;

    if (chosen == toggleAction) {
        const bool newEnabled = !enabled;
        m_config.setScannerEnabled(scannerId, newEnabled);
        updateTabIcon(tabIndex);
        m_tabs->tabBar()->setTabToolTip(tabIndex,
            newEnabled ? QString()
                       : i18n("%1 (disabled – not included in Scan All)",
                              tab->session().profile().displayName));
        // If a run is in progress, the orchestrator already captured its
        // session list when it started — this toggle only affects the next
        // "Scan All", it does NOT skip or stop the current run.  Tell the
        // user, exactly as the Manage-Scanners dialog does for the same
        // situation, so a mid-run toggle isn't mistaken for an immediate
        // effect.
        if (m_orchestrator && m_orchestrator->isRunning()) {
            KMessageBox::information(this,
                i18n("A scan is currently running. The new scanner "
                     "configuration has been saved and will take effect once "
                     "the scan finishes."),
                i18n("Scan in Progress"));
        }
    } else if (chosen == moveLeftAction) {
        swapScannerTabs(tabIndex, tabIndex - 1);
    } else if (chosen == moveRightAction) {
        swapScannerTabs(tabIndex, tabIndex + 1);
    }
}

void MainWindow::swapScannerTabs(int tabIndex1, int tabIndex2)
{
    // QTabWidget doesn't have a native swap. We remove the moving tab
    // and re-insert it at the target position.
    QWidget *widget = m_tabs->widget(tabIndex1);
    const QIcon icon = m_tabs->tabIcon(tabIndex1);
    const QString text = m_tabs->tabText(tabIndex1);
    const QString tooltip = m_tabs->tabBar()->tabToolTip(tabIndex1);
    const QVariant data = m_tabs->tabBar()->tabData(tabIndex1);

    m_tabs->removeTab(tabIndex1);
    m_tabs->insertTab(tabIndex2, widget, icon, text);
    m_tabs->tabBar()->setTabToolTip(tabIndex2, tooltip);
    m_tabs->tabBar()->setTabData(tabIndex2, data);
    m_tabs->setCurrentIndex(tabIndex2);

    persistScannerOrder();
}

void MainWindow::persistScannerOrder()
{
    QStringList order;
    for (int i = 0; i < m_tabs->count(); ++i) {
        const QString id = m_tabs->tabBar()->tabData(i).toString();
        if (!id.isEmpty() && id != QLatin1String("spacer"))
            order.append(id);
    }
    m_config.setScannerOrder(order);
}

void MainWindow::setGlobalStatus(const QString &msg, StatusContext ctx)
{
    // Only accept messages at the current or higher priority level.
    if (ctx >= m_statusContext) {
        m_statusContext = ctx;
        m_statusLabel->setText(msg);
    }
}

void MainWindow::clearGlobalStatus(StatusContext ctx)
{
    // Only clear if the current context matches — don't clear a
    // higher-priority message from a lower-priority completion.
    if (ctx >= m_statusContext) {
        m_statusContext = StatusContext::Idle;
        m_statusLabel->clear();
    }
}

void MainWindow::updateGlobalActionState()
{
    const bool orchestrating = m_orchestrator && m_orchestrator->isRunning();
    const bool anyScannerRunning = m_runningScanners > 0;
    const bool busy = orchestrating || anyScannerRunning;

    // Sync the target panel's lock state *before* reading isLocked()
    // below for the Mount action — both this function and
    // updateTargetLock react to the same lifecycle moments (start
    // scan, end scan, export, reset), so the lock state must be
    // settled before we propagate it to the action enabled flags.
    updateTargetLock();

    // A scan needs at least one target.  Without this guard the Scan
    // buttons stay clickable on an empty target list, fire the
    // orchestrator, and produce an immediate "no targets" failure
    // dialog — confusing.  Same logic applies to 'Scan All and Shut
    // Down' (scan_shutdown), which was previously not state-managed
    // at all.
    const bool hasTargets = m_targetPanel && !m_targetPanel->targets().isEmpty();

    // Mounting a Windows partition mutates the target set.  Once the
    // target list is locked (because findings need to be exported, or
    // because results are still present and would be discarded), we
    // disable Mount as well — otherwise the user could add new targets
    // that would never make it into the locked panel.
    const bool targetsLocked = m_targetPanel && m_targetPanel->isLocked();

    if (auto *a = actionCollection()->action(QStringLiteral("signature_updates")))
        a->setEnabled(!busy);
    if (auto *a = actionCollection()->action(QStringLiteral("scan")))
        a->setEnabled(!busy && hasTargets);
    if (auto *a = actionCollection()->action(QStringLiteral("scan_shutdown")))
        a->setEnabled(!busy && hasTargets);
    if (auto *a = actionCollection()->action(QStringLiteral("mount_windows")))
        a->setEnabled(!busy && !targetsLocked && !m_mountFlowBusy);
    if (auto *a = actionCollection()->action(QStringLiteral("scan_options")))
        a->setEnabled(!busy);

    // Clean is enabled only when findings exist AND nothing is running.
    const bool hasFindings = m_consolidated && m_consolidated->findingCount() > 0;
    if (auto *a = actionCollection()->action(QStringLiteral("clean")))
        a->setEnabled(hasFindings && !busy);

    // Save Report is enabled when any scan has completed AND nothing is running.
    const bool hasResults = m_consolidated
        && (m_consolidated->findingCount() > 0 || m_consolidated->hasReports());
    if (auto *a = actionCollection()->action(QStringLiteral("save_report")))
        a->setEnabled(hasResults && !busy);

    // Reset is enabled when any scan has run (reports exist) AND nothing is running.
    if (auto *a = actionCollection()->action(QStringLiteral("reset_all")))
        a->setEnabled(hasResults && !busy);

    // Stop is enabled only when something is running.
    if (auto *a = actionCollection()->action(QStringLiteral("stop_all")))
        a->setEnabled(busy);

    // Lock/unlock per-tab scan/update buttons.
    for (int i = 0; i < m_tabs->count(); ++i) {
        if (auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i)))
            tab->setLocked(busy);
    }

    // ── Update workflow stepper phase ─────────────────────────────────
    // Phase 3 (Report) is reached when at least one scan has produced
    // a report and nothing is currently running.  hasReports is the
    // right indicator (not hasFindings) because a clean scan is also
    // a completed scan — previously the stepper got stuck on Phase 2
    // after a no-findings run because the only path to Phase 3 was
    // through hasFindings.  The !busy guard prevents the phase from
    // ticking forward while a second scanner is still running.
    if (m_stepper) {
        const bool hasTargets = m_targetPanel && !m_targetPanel->targets().isEmpty();
        const bool hasReports = m_consolidated && m_consolidated->hasReports();
        if (hasReports && !busy)
            m_stepper->setPhase(WorkflowStepper::Report);
        else if (busy || hasTargets)
            m_stepper->setPhase(WorkflowStepper::Scan);
        else
            m_stepper->setPhase(WorkflowStepper::Mount);
    }
}

bool MainWindow::confirmExportBeforeQuit()
{
    const bool hasFindings = m_consolidated && m_consolidated->hasUnexportedFindings();
    const bool hasSkipped  = m_skipped && m_skipped->skippedCount() > 0
                             && m_consolidated && !m_consolidated->isHtmlExported();

    if (!hasFindings && !hasSkipped)
        return true;

    const QString message = hasFindings
        ? i18n("Scan results with findings have not been exported yet.\n\n"
               "Do you want to export the report before quitting?")
        : i18n("Some files were skipped by the scanners and the report "
               "has not been exported yet.\n\n"
               "Do you want to export the report before quitting?");

    const auto btn = KMessageBox::questionTwoActionsCancel(
        this,
        message,
        i18n("Unexported Scan Results"),
        KGuiItem(i18n("Export Now"), QStringLiteral("document-export")),
        KGuiItem(i18n("Quit Without Exporting"), QStringLiteral("application-exit")),
        KStandardGuiItem::cancel());

    if (btn == KMessageBox::Cancel)
        return false;       // stay in the application

    if (btn == KMessageBox::PrimaryAction) {
        m_consolidated->exportHtml(m_skipped ? m_skipped->skippedModel()->collectForReport() : QList<ReportSkipped>());
        // If user cancelled the file dialog, the flag is still unset —
        // let them try again or quit next time.
        if (m_consolidated->hasUnexportedFindings())
            return false;
    }

    return true;            // proceed with quitting
}

// ── Prolonged stall escalation ────────────────────────────────────────────────

void MainWindow::maybeShowStallEscalation()
{
    if (m_stallDialogShown)
        return;
    if (!m_orchestrator || !m_orchestrator->isRunning())
        return;

    // Offer the dialog only when *every* currently-running scanner is
    // escalation-due.  Equivalently: the most-recently-active scanner has
    // been idle for the escalation wall-time.  A single still-active
    // scanner suppresses the dialog.
    int running = 0;
    for (int i = 0; i < m_tabs->count(); ++i) {
        auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i));
        if (!tab || !tab->session().isRunning())
            continue;
        ++running;
        if (!m_escalatedScanners.contains(tab->session().profile().id))
            return;
    }
    if (running == 0)
        return;

    onStallEscalation();
}

void MainWindow::onStallEscalation()
{
    if (!m_orchestrator || !m_orchestrator->isRunning())
        return;
    m_stallDialogShown = true;

    // Collect resource info for the dialog message.
    const qint64 freeDisk = ResourceMonitor::freeDiskBytes();
    const qint64 freeRam  = ResourceMonitor::freeRamBytes();
    const qint64 diskMiB  = freeDisk / (1024 * 1024);
    const qint64 ramMiB   = freeRam  / (1024 * 1024);

    // Tmpfs is optional — /tmp may not be a tmpfs at all.  Both the
    // cap and the avail come from the same statvfs(2) call (via the
    // two helpers), so they cannot disagree.  Earlier code mixed
    // /tmp's cap with system-wide Shmem usage, which on a system
    // with multiple tmpfs mounts (Desinfect: /tmp, /run, /dev/shm)
    // could report nonsensical percentages.
    const qint64 tmpfsCap   = ResourceMonitor::tmpfsCapBytes();
    const qint64 tmpfsAvail = ResourceMonitor::tmpfsAvailableBytes();
    const int tmpfsPercent  = (tmpfsCap > 0 && tmpfsAvail >= 0)
        ? static_cast<int>(100 - (tmpfsAvail * 100 / tmpfsCap))
        : -1;

    // Only surface resources that are *actually* low.  The escalation is
    // triggered by inactivity, not by measurement, so a stall can have a
    // non-resource cause (e.g. a scanner deadlock).  Claiming "the system
    // may have run out of resources" while showing healthy numbers — as
    // the old text did via its else-branch — was misleading.
    QStringList lowResources;
    if (diskMiB < 512)
        lowResources << i18n("Disk space critically low: %1 MiB free",
                             QString::number(diskMiB));
    if (ramMiB < 256)
        lowResources << i18n("Memory critically low: %1 MiB free",
                             QString::number(ramMiB));
    if (tmpfsPercent >= 80)
        lowResources << i18n("Temporary storage (tmpfs) %1% full",
                             QString::number(tmpfsPercent));

    // Primary message: the honest fact is that a scan has not responded.
    QString msg = i18n(
        "A scan has not responded for more than %1 minutes.\n\n"
        "The scanner may be stuck on a single very large file, or it "
        "may have genuinely stalled.",
        QString::number(ScanSession::kEscalationMinutes));

    // Secondary, only when a resource really is low: then the
    // clean-shutdown warning is warranted.
    if (!lowResources.isEmpty()) {
        msg += QStringLiteral("\n\n");
        msg += i18n("The system is also low on resources:");
        msg += QLatin1Char('\n');
        msg += lowResources.join(QLatin1Char('\n'));
        msg += QStringLiteral("\n\n");
        msg += i18n("Shutting down cleanly may no longer be possible — a "
                    "hardware reset may be required.");
    }

    msg += QStringLiteral("\n\n");
    msg += i18n("You can stop the scan, or force the machine to shut down.");

    const auto btn = KMessageBox::warningTwoActionsCancel(this,
        msg,
        i18n("Scan Stalled"),
        KGuiItem(i18n("Stop Scan"), QStringLiteral("process-stop")),
        KGuiItem(i18n("Force Shutdown"), QStringLiteral("system-shutdown")),
        KGuiItem(i18n("Keep Waiting"), QStringLiteral("dialog-cancel")));

    if (btn == KMessageBox::PrimaryAction) {
        // Least drastic first step: stop the scanners.  May not succeed if
        // a scanner is in uninterruptible sleep, which is why the force
        // shutdown remains available as the secondary action.
        onStopAll();
    } else if (btn == KMessageBox::SecondaryAction) {
        // Last resort: sync what we can, then hard shutdown.
        sync();
        QProcess::startDetached(QStringLiteral("systemctl"),
            { QStringLiteral("poweroff"), QStringLiteral("--force") });
    } else {
        // Keep Waiting: the user chose to wait, so grant another full
        // escalation interval and ask again if it is still stuck.  Clear
        // the once-guard and re-arm every running scanner's watchdog;
        // since there is (by definition) no activity, the watchdogs would
        // not rearm on their own.
        m_stallDialogShown = false;
        m_escalatedScanners.clear();
        for (int i = 0; i < m_tabs->count(); ++i) {
            auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i));
            if (tab && tab->session().isRunning())
                tab->session().rearmEscalation();
        }
    }
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    // Persist splitter position
    if (m_splitter) {
        KSharedConfigPtr cfg = KSharedConfig::openConfig();
        KConfigGroup grp = cfg->group(QStringLiteral("MainWindow"));
        grp.writeEntry(QStringLiteral("SplitterState"),
                       QString::fromLatin1(m_splitter->saveState().toBase64()));
        cfg->sync();
    }

    // ── Step 1: Offer HTML export if there are unexported findings ─────
    // Skip if we're re-entering after async unmount (already confirmed).
    if (!m_closePending && !confirmExportBeforeQuit()) {
        m_keepMounted     = false;   // reset for next attempt
        m_remountRwOnQuit = false;
        event->ignore();
        return;
    }

    // ── Step 1b: Confirm stopping a running scan or update ─────────────
    if (!m_closePending) {
        // Distinguish what is actually running so the prompt is honest: a
        // signature update is not a scan, and saying "Scanners are still
        // running" during an update misleads.  Per-scanner controllers carry
        // the run mode directly (RunMode::Update vs Scan).
        bool anyUpdate = false;
        bool anyScan   = false;
        for (int i = 0; i < m_tabs->count(); ++i) {
            if (auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i))) {
                const auto &ctl = tab->controller();
                if (ctl.state() != ProcessController::State::Idle) {
                    if (ctl.runMode() == ProcessController::RunMode::Update)
                        anyUpdate = true;
                    else
                        anyScan = true;
                }
            }
        }
        // The orchestrator can be mid-run while a per-scanner controller is
        // momentarily Idle between pipeline stages (e.g. file counting before
        // the scan processes start).  isUpdatingRun() says which kind of run.
        if (m_orchestrator && m_orchestrator->isRunning()) {
            if (m_orchestrator->isUpdatingRun())
                anyUpdate = true;
            else
                anyScan = true;
        }

        if (anyUpdate || anyScan) {
            // Build the prompt from what is running.  Keep the scan-only text
            // unchanged (existing translation); add update-only and mixed.
            QString question;
            QString title;
            if (anyUpdate && anyScan) {
                question = i18n("A scan and a signature update are still "
                                "running.\n\n"
                                "Do you want to stop them and quit?");
                title    = i18n("Operations Still Running");
            } else if (anyUpdate) {
                question = i18n("A signature update is still running.\n\n"
                                "Do you want to stop it and quit?");
                title    = i18n("Update Still Running");
            } else {
                question = i18n("Scanners are still running.\n\n"
                                "Do you want to stop all scanners and quit?");
                title    = i18n("Scanners Running");
            }
            const auto btn = KMessageBox::warningTwoActions(this,
                question, title,
                KGuiItem(i18n("Stop and Quit"), QStringLiteral("application-exit")),
                KStandardGuiItem::cancel());
            if (btn != KMessageBox::PrimaryAction) {
                // Quit cancelled here — make sure neither keep-mounted nor
                // remount-writable intent survives into a later plain close().
                m_keepMounted     = false;
                m_remountRwOnQuit = false;
                event->ignore();
                return;
            }
            // Stop all scanners.
            if (m_orchestrator && m_orchestrator->isRunning())
                m_orchestrator->stopAll();
            for (int i = 0; i < m_tabs->count(); ++i) {
                if (auto *tab = qobject_cast<ScannerTab *>(m_tabs->widget(i))) {
                    if (tab->controller().state() != ProcessController::State::Idle)
                        tab->session().stop();
                }
            }
        }
    }

    // ── Step 1c: One-time hint that drives are left mounted ───────────────
    // Both "keep mounted" and "leave writable" quits leave avrunner's mounts in
    // place.  Tell the user once (dismissable) that a mounted drive must not be
    // pulled, and that the clean way to release everything is simply to start
    // avrunner again.  Only when the quit is committed (past the confirmations)
    // and there is actually a mount to leave behind.
    if ((m_keepMounted || m_remountRwOnQuit) && !m_closePending) {
        const auto parts = m_mountManager.partitions();
        const bool haveMounts = std::any_of(parts.cbegin(), parts.cend(),
            [](const WindowsPartition &p) {
                return p.isMounted
                    && p.mountPoint.startsWith(MountManager::runtimePrefix());
            });
        if (haveMounts) {
            KMessageBox::information(this,
                i18n("The drives mounted by AVRunner stay accessible after it "
                     "closes. Do not remove a drive while it is mounted — this "
                     "can lose data or corrupt the filesystem. When you are "
                     "finished, simply start AVRunner again; it will then "
                     "cleanly unmount all drives."),
                i18n("Drives Stay Mounted"),
                QStringLiteral("quit-leaves-drives-mounted"));
        }
    }

    // ── Step 2a: Quit, leaving drives mounted *writable* ──────────────────
    // We are now past every confirmation, so the quit is committed — only
    // here do we flip the drives read-write, so a cancelled quit can never
    // leave them writable.  Uses the same privileged remount helper as the
    // clean dialog.  Done synchronously: the window is closing right after.
    if (m_remountRwOnQuit) {
        const QList<WindowsPartition> mounted = [this]() {
            QList<WindowsPartition> list;
            for (const WindowsPartition &p : m_mountManager.partitions()) {
                if (p.isMounted
                    && p.mountPoint.startsWith(MountManager::runtimePrefix()))
                    list.append(p);
            }
            return list;
        }();

        if (!mounted.isEmpty()) {
            setEnabled(false);
            setGlobalStatus(i18n("Remounting drives read-write — please wait…"),
                            StatusContext::Mount);
            QApplication::processEvents();   // paint the status before blocking

            QStringList failed;
            for (const WindowsPartition &p : mounted) {
                MountManager::RemountOutcome r =
                    MountManager::remount(p.mountPoint, /*writable=*/true);
                if (r.ok)
                    continue;

                // Exit 4 = the NTFS volume is dirty (Windows fast startup /
                // hibernation) and a writable mount needs force.  Forcing can
                // corrupt pending Windows writes, so ask the user first — same
                // wording the clean dialog uses — and only force on consent.
                if (r.exitCode == 4) {
                    setEnabled(true);
                    const auto btn = KMessageBox::warningTwoActions(this,
                        i18n("The partition %1 could not be remounted read-write.\n\n"
                             "This is normal for Windows 10/11 with fast startup enabled: a "
                             "normal \"shut down\" does not fully shut down but saves the "
                             "running session, which leaves the filesystem locked against "
                             "writing.\n\n"
                             "Forcing the remount will DISCARD that saved Windows session and "
                             "any documents still open in it, and may leave the filesystem "
                             "inconsistent. Use this only as a last resort.\n\n"
                             "The safe alternative is to boot Windows, shut it down completely "
                             "(disable fast startup, do not hibernate), then return here.\n\n"
                             "Force remount anyway?", p.placesName()),
                        i18n("Dirty Filesystem"),
                        KGuiItem(i18n("Force Remount")),
                        KStandardGuiItem::cancel());
                    setEnabled(false);

                    if (btn == KMessageBox::PrimaryAction
                        && MountManager::remount(p.mountPoint, /*writable=*/true,
                                                 /*force=*/true).ok)
                        continue;
                }

                failed << p.placesName();
            }

            if (!failed.isEmpty()) {
                setEnabled(true);
                KMessageBox::error(this,
                    i18n("These drives could not be remounted read-write and "
                         "remain read-only:\n\n%1\n\n"
                         "This usually has one of two causes:\n\n"
                         "• The filesystem is still marked \"dirty\" because "
                         "Windows was not shut down cleanly (fast startup or "
                         "hibernation is enabled).  To fix this, boot Windows, "
                         "shut it down completely — not hibernate, and with "
                         "fast startup disabled — then return here.\n\n"
                         "• A file on the drive is currently in use.  Close the "
                         "programs or terminal windows accessing it.\n\n"
                         "The drives remain mounted read-only.",
                         failed.join(QLatin1Char('\n'))),
                    i18n("Remount Read-Write Failed"));
            }
        }

        m_remountRwOnQuit = false;
        m_keepMounted     = false;
        m_closePending    = false;
        event->accept();
        return;
    }

    // ── Step 2: Unmount partitions that avrunner mounted (unless keepMounted)
    if (!m_keepMounted) {
        // Unmount DESINFECT_D if we mounted it for report saving.
        const QString desinfectMp =
            QDir::tempPath() + QStringLiteral("/avrunner-desinfect-d");
        if (QFileInfo::exists(desinfectMp)) {
            QProcess umount;
            umount.start(QStringLiteral("pkexec"), {
                QStringLiteral("/usr/lib/avrunner/avrunner-run-as-root"),
                QStringLiteral("/bin/umount"), desinfectMp});
            umount.waitForFinished(10000);
            QDir().rmdir(desinfectMp);
        }

        const QList<WindowsPartition> mounted = [this]() {
            QList<WindowsPartition> list;
            for (const WindowsPartition &p : m_mountManager.partitions()) {
                // Only unmount partitions that avrunner mounted itself
                // (mountpoint under /tmp/avrunner-*).  Never touch
                // system mounts like /boot/efi.
                if (p.isMounted
                    && p.mountPoint.startsWith(
                           MountManager::runtimePrefix()))
                    list.append(p);
            }
            return list;
        }();

        if (!mounted.isEmpty()) {
            // Stop background SHA-256 hashing first.  Those worker threads read
            // the findings' files straight off the scanned volume; if they are
            // still running when we unmount, the volume is busy and fuser names
            // avrunner itself as the blocker.  Draining the pools (drop the
            // queue, finish the few in-flight reads) releases every handle.
            for (int i = 0; i < m_tabs->count(); ++i)
                if (auto *t = qobject_cast<ScannerTab *>(m_tabs->widget(i)))
                    t->cancelHashing();
            if (m_consolidated) m_consolidated->cancelHashing();
            if (m_skipped)      m_skipped->cancelHashing();

            // Unmounts are async (pkexec + process).  Keep the window alive
            // until all unmountFinished signals have arrived, then close again.
            event->ignore();
            m_closePending     = true;
            m_unmountsPending  = mounted.size();
            setEnabled(false);
            setGlobalStatus(i18n("Unmounting — please wait…"), StatusContext::Mount);
            for (const WindowsPartition &p : mounted)
                m_mountManager.unmountPartition(p);
            return;
        }
    }

    m_keepMounted = false;
    m_closePending = false;
    event->accept();
}

} // namespace AVRunner
