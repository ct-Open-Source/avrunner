// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "mountmanager.h"
#include "scannertab.h"
#include "resourcewarningformatter.h"
#include "scanreportformatter.h"

#include <algorithm>
#include <climits>
#include "lifecycle_debug.h"
#include "config/avconfig.h"
#include "resultwidget.h"
#include "scanresult.h"

#include <KActionCollection>
#include <KGuiItem>
#include <KLocalizedString>
#include <KMessageWidget>
#include <KMessageBox>

#include <QAction>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QFileInfo>
#include <QLocale>
#include <QLoggingCategory>
#include <QRegularExpression>
#include <QTimer>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QProgressBar>
#include <QTabWidget>
#include <QToolButton>
#include <QVBoxLayout>

namespace AVRunner {

Q_LOGGING_CATEGORY(lcUpdate, "avrunner.update")

ScannerTab::ScannerTab(const ScannerProfile &profile,
                       AVConfig &config,
                       QWidget *parent)
    : QWidget(parent)
    , m_profile(profile)
    , m_config(config)
    , m_session(profile, config.parserProfile(profile.parserProfile), this)
{
    LIFECYCLE_CTOR("ScannerTab");

    m_session.setTerminateTimeoutMs(config.terminateTimeoutMs());

    // ── Actions first, then UI (UI references the actions) ───────────────
    setupActions();
    setupUi();
    connectSession();

    // ── Wire aggregator → result widget ───────────────────────────────────
    m_resultWidget->connectAggregator(&m_session.aggregator());

    updateActionState();

    // ── Elapsed time display (1-second tick) ─────────────────────────────
    m_elapsedTimer.setInterval(1000);
    connect(&m_elapsedTimer, &QTimer::timeout,
            this, &ScannerTab::updateElapsedLabel);

    // ── Startup check: update daemon lock files + signature age ───────────
    QTimer::singleShot(0, this, [this](){
        const QString lockFile = updateDaemonLockFile();
        if (!lockFile.isEmpty()) {
            appendStatusLine(i18n(
                "\u26a0 Update daemon detected for %1 (lock file: %2). "
                "Manual signature updates are blocked while the daemon is running.",
                m_profile.displayName, lockFile));
            m_updateAction->setEnabled(false);
            m_updateAction->setToolTip(i18n(
                "Update daemon for %1 is running (%2).\n"
                "Please stop the daemon before triggering a manual signature update.",
                m_profile.displayName, lockFile));
        }
        refreshSignatureAge();

        // ── Startup health check (binary + EICAR, no elevation) ──────
        // The licence/service check is deferred to the first scan or
        // update because pkexec needs the Polkit agent which may not
        // be available yet at startup.
        ScannerProfile startupProfile = m_profile;
        startupProfile.healthCheckBinary.clear();  // skip licence check
        auto *hc = new HealthChecker(startupProfile, this);
        connect(hc, &HealthChecker::finished, this,
            [this, hc](HealthChecker::Status status) {
                m_healthStatus = status;
                m_healthMessage = hc->statusMessage();
                hc->deleteLater();

                if (status != HealthChecker::Status::Healthy) {
                    m_logView->appendSystemLine(i18n("%1: health check failed – %2",
                        m_profile.displayName, m_healthMessage));
                } else {
                    m_logView->appendSystemLine(i18n("%1: health check passed",
                        m_profile.displayName));
                }
                Q_EMIT healthCheckFinished();
            });
        hc->start();
    });
}

ScannerTab::~ScannerTab()
{
    LIFECYCLE_DTOR("ScannerTab");
}

// ── Session wiring ────────────────────────────────────────────────────────────

void ScannerTab::connectSession()
{
    const ParserProfile &pp = m_session.parserProfile();

    // ── State & lifecycle ─────────────────────────────────────────────────
    connect(&m_session, &ScanSession::stateChanged,
            this, &ScannerTab::onStateChanged);
    connect(&m_session, &ScanSession::processFinished,
            this, &ScannerTab::onProcessFinished);
    connect(&m_session, &ScanSession::statusMessage,
            this, [this](const QString &msg){
                appendStatusLine(msg);
                Q_EMIT statusMessage(msg);
            });

    // On-disk signature-date reads now happen in ScanSession (GUI-free);
    // the tab just renders the result into m_sigAgeLabel.
    connect(&m_session, &ScanSession::signatureDateChecking,
            this, &ScannerTab::onSignatureDateChecking);
    connect(&m_session, &ScanSession::signatureDateRead,
            this, &ScannerTab::onSignatureDateRead);

    // The post-update confirmation poll now lives in ScanSession; the tab
    // renders its start/outcome and forwards to MainWindow's checklist.
    // Connected here at construction so the tab's onSessionUpdateOutcome
    // runs BEFORE the orchestrator's (which connects per-run, later) —
    // preserving the render-then-account ordering on the shared signal.
    connect(&m_session, &ScanSession::updatePollingStarted,
            this, &ScannerTab::onSessionUpdatePollingStarted);
    connect(&m_session, &ScanSession::updateOutcome,
            this, &ScannerTab::onSessionUpdateOutcome);

    // ── Log view ──────────────────────────────────────────────────────────
    // The suppressUnmatched filter normally drops 'raw'-typed parser
    // output (lines that didn't match any pattern in the .conf).  That's
    // the right default — IKARUS' verbose mode for example writes a
    // '<file> - known CRC64' line for every scanned file that is neither
    // an infection nor an error, and without the filter those would flood
    // the activity log.
    //
    // In verbose-log mode the user explicitly asked to see everything,
    // so we override suppressUnmatched at scan time by consulting
    // m_session.activeOptions().verboseLog.  ClamAV is unaffected by this
    // change because its 'Scanning <file>' lines match the ProgressPattern
    // and arrive as type=progress, not type=raw — they were never
    // suppressed.  IKARUS lines are the actual win here.
    connect(&m_session, &ScanSession::lineParsed,
            m_logView, [this, logView = m_logView,
                        suppress = pp.suppressUnmatched,
                        skipSigs = pp.skipSignatures,
                        subPat   = pp.subObjectPattern]
                       (const QString &rawLine, const QJsonObject &parsed) {
                const bool verbose = m_session.activeOptions().verboseLog;
                if (suppress && !verbose
                    && parsed.value(QStringLiteral("type")).toString()
                           == QLatin1String("raw")) {
                    return;
                }
                // Suppress repeated sub-object lines for skip-signatures
                // (e.g. WithSecure Encrypted_archive member-name=...).
                // Only the first occurrence produces a Skipped finding;
                // subsequent members are noise.
                if (!skipSigs.isEmpty() && !subPat.isEmpty()
                    && parsed.value(QStringLiteral("type")).toString()
                           == QLatin1String("infected")) {
                    const QString sig = parsed.value(QStringLiteral("signature")).toString();
                    if (sig.contains(subPat)) {
                        // Check if the base signature (before sub-object marker)
                        // is a skip signature.
                        const int pos = sig.indexOf(subPat);
                        const QString baseSig = (pos > 0) ? sig.left(pos).trimmed() : sig;
                        if (skipSigs.contains(baseSig))
                            return;
                    }
                }
                logView->appendParsed(rawLine, parsed);
            });

    if (pp.id.isEmpty()) {
        connect(&m_session, &ScanSession::newLine,
                m_logView, &LogView::appendRaw);
    }

    // ── Infection alerts in status label ──────────────────────────────────
    connect(&m_session, &ScanSession::lineParsed,
            this, [this](const QString &rawLine, const QJsonObject &parsed) {
                Q_UNUSED(rawLine)
                // The update "already current" pattern match now lives in
                // ScanSession::onLineParsed.
                if (m_session.controller().runMode()
                        == ProcessController::RunMode::Scan) {
                    const QString type = parsed.value(QStringLiteral("type")).toString();
                    if (type == QLatin1String("infected")) {
                        const QString file = parsed.value(QStringLiteral("file")).toString();
                        if (!file.isEmpty())
                            m_statusLabel->setText(
                                i18n("\u26a0 FOUND: %1", file));
                    }
                }
            });

    // ── Progress bar ──────────────────────────────────────────────────────
    connect(&m_session, &ScanSession::scanProgress,
            this, &ScannerTab::onScanProgress);

    // ── Scan begin/end UI updates ─────────────────────────────────────────
    connect(&m_session, &ScanSession::stateChanged,
            this, [this](ProcessController::State state){
                if (state == ProcessController::State::Running &&
                        m_session.controller().runMode() == ProcessController::RunMode::Scan) {
                    m_resultWidget->onScanBegun(
                        m_profile.displayName,
                        m_session.targets().join(QStringLiteral(", ")));
                    m_resultWidget->setVolumeLabel(m_session.volumeLabel());
                    // Log scan start time.  ShortFormat keeps the line
                    // compact ('02.06.26, 14:46') instead of the German
                    // LongFormat horror that ends in 'Mitteleuropäische
                    // Sommerzeit'.
                    appendStatusLine(i18n("Scan started at %1",
                        QLocale().toString(QDateTime::currentDateTime(),
                                           QLocale::ShortFormat)));
                    // Reset progress bar to indeterminate until file monitor reports.
                    m_progressBar->setRange(0, 0);
                    // Hide any leftover resource banner from previous scan.
                    if (m_resourceBanner) m_resourceBanner->hide();
                } else if (state == ProcessController::State::Running &&
                        m_session.controller().runMode() == ProcessController::RunMode::Update) {
                    appendStatusLine(i18n("Signature update started"));
                } else if (state == ProcessController::State::Idle) {
                    if (m_resourceBanner && m_resourceBanner->isVisible())
                        m_resourceBanner->animatedHide();
                }
            });

    // ── Scan report ───────────────────────────────────────────────────────
    connect(&m_session, &ScanSession::scanReportReady,
            this, [this](const ScanReport &rpt) {
                appendReportToLog(rpt);
                Q_EMIT scanReportReady();
            });

    // ── Resource warnings → banner + dialog ───────────────────────────────
    connect(&m_session, &ScanSession::resourceWarning,
            this, &ScannerTab::onResourceWarning);
    connect(&m_session, &ScanSession::resourceCritical,
            this, &ScannerTab::onResourceCritical);

    // ── Stall detection → banner ──────────────────────────────────────────
    connect(&m_session, &ScanSession::stallDetected,
            this, &ScannerTab::onStallDetected);
    connect(&m_session, &ScanSession::stallResolved,
            this, [this]() {
                if (m_resourceBanner && m_resourceBanner->isVisible())
                    m_resourceBanner->animatedHide();
            });

    // ── Auto-switch to Results tab on first finding ────────────────────────
    connect(&m_session.aggregator(), &ResultAggregator::findingAdded,
            this, [this](){
                if (m_session.result().findingCount() == 1)
                    m_innerTabs->setCurrentWidget(m_resultWidget);
            });
}

// ── KActionCollection ─────────────────────────────────────────────────────────

KActionCollection *ScannerTab::actionCollection() const
{
    return m_actions;
}

// ── Action setup ──────────────────────────────────────────────────────────────

void ScannerTab::setupActions()
{
    m_actions = new KActionCollection(this, m_profile.id);
    m_actions->setComponentDisplayName(m_profile.displayName);

    auto makeAction = [&](const QString &key,
                          const QString &text,
                          const QString &iconName,
                          const QKeySequence &shortcut,
                          auto slot) -> QAction *
    {
        auto *a = new QAction(QIcon::fromTheme(iconName), text, this);
        a->setShortcut(shortcut);
        a->setShortcutContext(Qt::WidgetWithChildrenShortcut);
        connect(a, &QAction::triggered, this, slot);
        m_actions->addAction(key, a);
        addAction(a);
        return a;
    };

    m_updateAction = makeAction(
        m_profile.id + QStringLiteral("_update"),
        i18n("&Update Signatures"),
        QStringLiteral("system-software-update"),
        Qt::CTRL | Qt::Key_U,
        &ScannerTab::onStartUpdate);

    m_scanAction = makeAction(
        m_profile.id + QStringLiteral("_scan"),
        i18n("&Start Scan"),
        QStringLiteral("media-playback-start"),
        Qt::CTRL | Qt::Key_Return,
        &ScannerTab::onStartScan);

    m_stopAction = makeAction(
        m_profile.id + QStringLiteral("_stop"),
        i18n("S&top"),
        QStringLiteral("media-playback-stop"),
        Qt::Key_Escape,
        &ScannerTab::onStop);

    m_updateAction->setStatusTip(
        i18n("Download the latest virus signatures for %1",
             m_profile.displayName));
    m_scanAction->setStatusTip(
        i18n("Start a filesystem scan with %1", m_profile.displayName));
    m_stopAction->setStatusTip(
        i18n("Send SIGTERM to the running %1 process", m_profile.displayName));
}

// ── UI construction ───────────────────────────────────────────────────────────

void ScannerTab::setupUi()
{
    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(8, 8, 8, 8);
    root->setSpacing(6);

    // ── Status bar ────────────────────────────────────────────────────────
    auto *statusRow = new QHBoxLayout;
    m_statusLabel = new QLabel(i18n("Idle"), this);
    m_progressBar = new QProgressBar(this);
    m_progressBar->setRange(0, 0);
    m_progressBar->setVisible(false);
    m_progressBar->setMaximumWidth(120);
    m_elapsedLabel = new QLabel(this);
    m_elapsedLabel->setVisible(false);
    statusRow->addWidget(m_statusLabel, 1);
    statusRow->addWidget(m_elapsedLabel);
    statusRow->addWidget(m_progressBar);
    root->addLayout(statusRow);

    // ── Resource warning banner (hidden until needed) ─────────────────
    m_resourceBanner = new KMessageWidget(this);
    m_resourceBanner->setMessageType(KMessageWidget::Warning);
    m_resourceBanner->setCloseButtonVisible(true);
    m_resourceBanner->setWordWrap(true);
    m_resourceBanner->hide();
    root->addWidget(m_resourceBanner);

    // ── Action toolbar: all buttons in one row ───────────────────────────
    auto *toolRow = new QHBoxLayout;
    toolRow->setSpacing(2);

    auto *updateBtn = new QToolButton(this);
    updateBtn->setDefaultAction(m_updateAction);
    updateBtn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    updateBtn->setFocusPolicy(Qt::NoFocus);
    toolRow->addWidget(updateBtn);

    auto *scanBtn = new QToolButton(this);
    scanBtn->setDefaultAction(m_scanAction);
    scanBtn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    scanBtn->setFocusPolicy(Qt::NoFocus);
    toolRow->addWidget(scanBtn);

    auto *stopBtn = new QToolButton(this);
    stopBtn->setDefaultAction(m_stopAction);
    stopBtn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    stopBtn->setFocusPolicy(Qt::NoFocus);
    toolRow->addWidget(stopBtn);

    auto *sep = new QFrame(this);
    sep->setFrameShape(QFrame::VLine);
    sep->setFrameShadow(QFrame::Sunken);
    toolRow->addWidget(sep);

    m_sigAgeLabel = new QLabel(this);
    m_sigAgeLabel->setTextFormat(Qt::RichText);
    m_sigAgeLabel->setVisible(!m_profile.signatureFiles.isEmpty()
                              || !m_profile.sigDateBinary.isEmpty());
    toolRow->addWidget(m_sigAgeLabel);

    toolRow->addStretch();
    root->addLayout(toolRow);

    // ── Inner tab widget: Log | Results ───────────────────────────────────
    m_innerTabs = new QTabWidget(this);

    m_logView = new LogView(m_innerTabs);
    m_innerTabs->addTab(m_logView,
        QIcon::fromTheme(QStringLiteral("text-x-log")),
        i18n("Live Log"));

    m_resultWidget = new ResultWidget(m_innerTabs);
    m_innerTabs->addTab(m_resultWidget,
        QIcon::fromTheme(QStringLiteral("security-low")),
        i18n("Scan Results"));

    root->addWidget(m_innerTabs, 1);
}

void ScannerTab::showActivityView()
{
    if (m_session.isRunning())
        m_innerTabs->setCurrentWidget(m_logView);
    else
        m_innerTabs->setCurrentWidget(m_resultWidget);
}

// ── Slots ─────────────────────────────────────────────────────────────────────

QString ScannerTab::updateDaemonLockFile() const
{
    for (const QString &path : m_profile.updateLockFiles) {
        if (!path.trimmed().isEmpty() && QFile::exists(path.trimmed()))
            return path.trimmed();
    }
    return {};
}

void ScannerTab::onStartUpdate()
{
    const QString lockFile = updateDaemonLockFile();
    if (!lockFile.isEmpty()) {
        const QString msg = i18n(
            "Update daemon for %1 is running (lock file: %2).\n\n"
            "A manual signature update will very likely fail because "
            "the daemon holds an exclusive lock on the signature "
            "database.\n\n"
            "Please stop the daemon or let it handle updates.",
            m_profile.displayName, lockFile);
        KMessageBox::information(window(), msg,
                                 i18n("Update daemon active - %1", m_profile.displayName));
        return;
    }
    // The post-update poll (now owned by ScanSession) compares the
    // post-update signature date against the wall-clock moment the update
    // was kicked off; the session resets its per-run flags in startUpdate().

    qCInfo(lcUpdate).noquote()
        << "[" << m_profile.displayName << "]"
        << "user requested update; current signature date:"
        << (m_signatureDate.isValid()
                ? m_signatureDate.toString(Qt::ISODate)
                : QStringLiteral("<unknown>"));

    runLicenceCheckIfNeeded([this](bool ok) {
        if (ok)
            Q_EMIT updateRequested(this);
    });
}

bool ScannerTab::checkTargetReadability()
{
    const bool elevated = m_config.elevatedScanEnabled();
    if (elevated)
        return true;

    const QStringList targets = m_session.targets();
    for (const QString &target : targets) {
        if (target.startsWith(MountManager::runtimePrefix()) ||
            target.startsWith(QDir::tempPath() + QStringLiteral("/avrunner-fuse-")))
            continue;
        if (!QFileInfo(target).isReadable()) {
            const int choice = KMessageBox::questionTwoActions(
                this,
                i18n("<p>The directory <b>%1</b> does not appear to be "
                     "readable by the current user. Some files may be "
                     "skipped.</p>"
                     "<p>You can enable <b>Run scans with elevated "
                     "privileges</b> under <b>Scan Options</b> to allow "
                     "scanning directories owned by other users.</p>",
                     target),
                i18n("Limited Access"),
                KGuiItem(i18n("Scan Anyway")),
                KGuiItem(i18n("Cancel")));
            if (choice != KMessageBox::PrimaryAction)
                return false;
            break; // warn once, not for every target
        }
    }
    return true;
}

void ScannerTab::onStartScan()
{
    if (!checkTargetReadability())
        return;

    runLicenceCheckIfNeeded([this](bool ok) {
        if (ok)
            Q_EMIT scanRequested(this);
    });
}

void ScannerTab::onStop()
{
    m_session.stop();
}

void ScannerTab::onStateChanged(ProcessController::State state)
{
    const bool running  = (state == ProcessController::State::Running);
    const bool stopping = (state == ProcessController::State::Stopping);

    if (running) {
        // Verbose scans can emit a per-file line for every file (e.g.
        // IKARUS '-v'), and those bypass the suppressUnmatched filter on
        // purpose.  In that mode what matters is usually *where* the
        // scanner stopped, so a bounded tail of the log suffices.  Cap it
        // tightly: this markedly cuts RAM on memory-tight live systems
        // (tmpfs/zram), and lets the LogView's pre-flush trim drop
        // un-rendered lines during bursts.  Non-verbose scans keep the
        // generous default.
        constexpr int kDefaultLogLines = 50000;
        constexpr int kVerboseLogLines = 5000;
        m_logView->setMaxLineCount(m_session.activeOptions().verboseLog
                                       ? kVerboseLogLines
                                       : kDefaultLogLines);

        // Persist this scanner's activity protocol to
        // /var/log/avrunner/avrunner-<id>.log (the verbose-off view; the
        // per-file verbose flood stays in the GUI only).  Rotates the
        // previous run, like the main log.
        m_logView->setFileVerbose(m_session.activeOptions().verboseLog);
        m_logView->openScanLog(scannerId());

        // Show progress bar + elapsed label on entry into Running.
        m_progressBar->setVisible(true);
        m_elapsedLabel->setVisible(true);
        if (!m_elapsedTimer.isActive()) {
            // Capture the start time of this run (scan *or* update).
            // m_session.result().startedAt only tracks scans (the
            // aggregator only calls beginScan for RunMode::Scan), so
            // without our own timestamp an update would display the
            // elapsed time since the previous *scan* started.
            m_currentRunStartedAt = QDateTime::currentDateTime();
            m_elapsedTimer.start();
            updateElapsedLabel();
        }
    }
    // On the Idle transition we deliberately do NOT hide the animation
    // here.  ProcessController emits stateChanged(Idle) *before*
    // processFinished (see processcontroller.cpp:441/472), and for an
    // update run the session starts its confirmation poll from
    // onProcessFinished — so the run isn't really over yet.  If we hid the
    // animation now, an update run would briefly snap back to Idle before
    // the polling animation could re-show.  Instead, the concrete
    // lifecycle endpoints — onProcessFinished for scans, the session's
    // updateOutcome for updates — explicitly hide the animation when they
    // know the run is *really* done.
    //
    // Stopping is the exception: it's a visible intermediate state,
    // and we want to update the label immediately.
    if (stopping) {
        m_statusLabel->setText(i18n("Stopping\u2026"));
    } else if (running) {
        m_statusLabel->setText(i18n("Scanning\u2026"));
    }
    // For state == Idle: leave the status label alone.  Either:
    //   * onProcessFinished will overwrite it (scan ended cleanly), or
    //   * the polling loop has already set 'Waiting for updated
    //     signature database…' and will overwrite it from
    //     finishUpdatePolling.

    updateActionState();
}

void ScannerTab::hideRunAnimation()
{
    // Single place where the spinner/progress bar goes away.  Called
    // from the concrete lifecycle endpoints (scan finished, update
    // poll settled) — not from onStateChanged, see the comment there
    // for why.
    m_progressBar->setVisible(false);
    m_elapsedLabel->setVisible(false);
    m_elapsedTimer.stop();
}

void ScannerTab::onProcessFinished(int exitCode, QProcess::ExitStatus status)
{
    Q_UNUSED(status)
    Q_UNUSED(exitCode)
    const bool isUpdate =
        m_session.controller().runMode() == ProcessController::RunMode::Update;

    if (!isUpdate) {
        // Scan run finished — animation goes away.  Status label was
        // last set by onScanProgress and we leave it there ("Scanned:
        // X / Y") as a trailing record of the final count.
        hideRunAnimation();
        updateActionState();
        return;
    }

    // Update run: the session now owns the post-update confirmation poll and
    // drives this tab via updatePollingStarted() / updateOutcome() (see
    // onSessionUpdatePollingStarted / onSessionUpdateOutcome).  We keep the
    // animation visible — the session will wind it down when the poll settles.
}

void ScannerTab::onScanProgress(qint64 scannedCount, qint64 totalCount)
{
    if (totalCount > 0) {
        m_progressBar->setMaximum(static_cast<int>(
            std::min(totalCount, (qint64)INT_MAX)));
        if (scannedCount >= 0)
            m_progressBar->setValue(static_cast<int>(
                std::min(scannedCount, (qint64)INT_MAX)));
    }
    if (scannedCount < 0)
        return;   // Total-only update, don't overwrite status text.

    QString text = (totalCount > 0)
        ? i18n("Scanned: %1 / %2",
               QLocale().toString(scannedCount),
               QLocale().toString(totalCount))
        : i18n("Scanned: %1 files",
               QLocale().toString(scannedCount));

    m_statusLabel->setText(text);
}

void ScannerTab::onResourceWarning(ResourceMonitor::Resource res,
                                   qint64 available, qint64 threshold)
{
    Q_UNUSED(threshold)
    // Headline + optional tip from the central formatter, so the
    // checklist / activity log / banner all carry the same wording.
    const QString head =
        ResourceWarningFormatter::headline(res, available);
    const QString tip =
        ResourceWarningFormatter::tipText(res);

    // Activity log: headline as its own framed line; if there's an
    // actionable tip, append it as a second framed line.  Embedded
    // newlines don't survive the ── … ── framing or HTML escaping
    // appendRaw() does, so we render two log entries.
    appendLogLine(QStringLiteral("\u26a0 ") + head + progressSuffix());
    if (!tip.isEmpty())
        appendLogLine(tip);

    // Banner: KMessageWidget word-wraps multi-line content cleanly,
    // so the headline + tip combination fits in one box and reads
    // as one warning.
    //
    // Built in two steps (rather than one ternary expression) to
    // sidestep QT_USE_QSTRINGBUILDER's per-expression QStringBuilder
    // template type: the two ternary branches expand to
    // QStringBuilder<…> instantiations of different depth, which
    // are not assignable to each other and force the compiler to
    // refuse the conditional.  Assigning each branch's result to a
    // QString first collapses the builder into a plain QString.
    if (m_resourceBanner) {
        QString bannerText = QStringLiteral("\u26a0 ") + head + progressSuffix();
        if (!tip.isEmpty())
            bannerText += QLatin1Char('\n') + tip;
        m_resourceBanner->setMessageType(KMessageWidget::Warning);
        m_resourceBanner->setText(bannerText);
        m_resourceBanner->animatedShow();
    }
}

void ScannerTab::onResourceCritical(ResourceMonitor::Resource res,
                                    qint64 available, qint64 threshold)
{
    Q_UNUSED(threshold)
    auto formatBytes = [](qint64 bytes) -> QString {
        if (bytes >= 1024LL * 1024 * 1024)
            return QStringLiteral("%1 GiB").arg(bytes / (1024.0 * 1024 * 1024), 0, 'f', 1);
        return QStringLiteral("%1 MiB").arg(bytes / (1024.0 * 1024), 0, 'f', 0);
    };

    QString what;
    QString detail;
    QString critMsg;
    if (res == ResourceMonitor::Resource::Tmpfs) {
        const qint64 cap = ResourceMonitor::tmpfsCapBytes();
        const int percentUsed = (cap > 0)
            ? static_cast<int>(100 - (available * 100 / cap))
            : 0;
        what = i18n("temporary storage (tmpfs)");
        detail = i18n(
            "Temporary storage (tmpfs) is %1% full — only %2 left.\n\n"
            "This is RAM-backed storage shared by /tmp, /run and any "
            "private temp directory the scanners use.  When it fills up, "
            "scanners that extract archives or write logs will fail and "
            "may keep retrying, wearing out attached USB media.\n\n"
            "It is strongly recommended to stop the scan now.",
            percentUsed, formatBytes(available));
        critMsg = i18n("Critical: tmpfs %1% full (%2 free)",
                       percentUsed, formatBytes(available));
    } else if (res == ResourceMonitor::Resource::Swap) {
        const qint64 total = ResourceMonitor::swapTotalBytes();
        const int percentUsed = (total > 0)
            ? static_cast<int>(100 - (available * 100 / total))
            : 0;
        what = i18n("swap space");
        detail = i18n(
            "Swap is %1% full — only %2 left.\n\n"
            "When swap is exhausted the kernel starts killing processes "
            "(out-of-memory), which can abort a scanner mid-run. It is "
            "strongly recommended to stop the scan now.",
            percentUsed, formatBytes(available));
        critMsg = i18n("Critical: swap %1% full (%2 free)",
                       percentUsed, formatBytes(available));
    } else if (res == ResourceMonitor::Resource::Pressure) {
        const int pct = static_cast<int>(available / 100);
        what = i18n("memory");
        detail = i18n(
            "The system is stalled waiting for memory %1% of the time "
            "(thrashing).\n\nScans have nearly stopped making progress "
            "and an out-of-memory kill is likely. It is strongly "
            "recommended to stop the scan now.",
            pct);
        critMsg = i18n("Critical: memory pressure %1% (system thrashing)",
                       pct);
    } else {
        const bool isRam = (res == ResourceMonitor::Resource::Ram);
        what = isRam ? i18n("RAM") : i18n("disk space on /");
        detail = i18n(
            "Only %1 of %2 remains free.\n\n"
            "The system may become unstable. It is strongly recommended "
            "to stop the scan now.",
            formatBytes(available), what);
        critMsg = i18n("Critical: low %1 (%2 free)", what, formatBytes(available));
    }
    const QString suffix = progressSuffix();
    appendLogLine(critMsg + suffix);
    if (m_resourceBanner) {
        m_resourceBanner->setMessageType(KMessageWidget::Error);
        m_resourceBanner->setText(critMsg + suffix);
        m_resourceBanner->animatedShow();
    }

    // Append the same progress annotation to the modal dialog body so
    // the user can correlate the warning with the scan state when they
    // decide whether to stop or continue.
    const QString dialogBody = suffix.isEmpty()
        ? detail
        : detail + QStringLiteral("\n\n") + suffix.trimmed();

    const KGuiItem stopItem(i18n("Stop Scan"),
                            QStringLiteral("process-stop"));
    const KGuiItem continueItem(i18n("Continue"),
                                QStringLiteral("arrow-right"));

    const auto answer = KMessageBox::warningTwoActions(
        window(),
        dialogBody,
        i18n("Critical: Low %1", what),
        stopItem,
        continueItem,
        QString(),
        KMessageBox::Notify);

    if (answer == KMessageBox::PrimaryAction)
        onStop();
}

void ScannerTab::onStallDetected(const QString &message)
{
    const QString annotated = message + progressSuffix();
    appendLogLine(annotated);
    if (m_resourceBanner) {
        m_resourceBanner->setMessageType(KMessageWidget::Warning);
        m_resourceBanner->setText(annotated);
        m_resourceBanner->animatedShow();
    }
}

void ScannerTab::clearResults()
{
    m_logView->clearLog();
    m_resultWidget->clearResult();
    m_session.clearResult();
    Q_EMIT resultsCleared();
}

// ── Private helpers ───────────────────────────────────────────────────────────

void ScannerTab::updateActionState()
{
    const bool running = m_session.isRunning();
    // Treat the post-update poll cycle as "still busy" for Update and
    // Scan — otherwise the user could fire a second update while the
    // first one's signature change is still in flight, which would
    // wreck our pre-update snapshot.
    const bool idle = !m_locked && !running && !m_session.isUpdatePolling();
    const bool hasTargets = !m_session.targets().isEmpty();
    m_updateAction->setEnabled(idle);
    // Scan needs targets; the toolbar's global Scan action has the
    // same guard via updateGlobalActionState.  Without it the tab
    // button stays clickable on an empty target list and bounces
    // off with a "no targets" complaint.
    m_scanAction->setEnabled(idle && hasTargets);
    // Stop only reflects this scanner's own running state — the
    // external m_locked (set by MainWindow when *any* scanner runs)
    // would otherwise leave Stop clickable on tabs whose own scan
    // is already done while a peer scanner is still finishing.
    m_stopAction->setEnabled(running);
}

void ScannerTab::setLocked(bool locked)
{
    m_locked = locked;
    updateActionState();
}

void ScannerTab::updateElapsedLabel()
{
    // During the post-update signature poll, count up within the poll window
    // and show the target — "0:23 (von 2:00)" — so it mirrors the overview's
    // countdown (elapsed + remaining = the timeout).
    if (m_session.isUpdatePolling() && m_updatePollStartedAt.isValid()) {
        const auto mmss = [](qint64 s) {
            if (s < 0) s = 0;
            return QStringLiteral("%1:%2")
                .arg(s / 60).arg(s % 60, 2, 10, QLatin1Char('0'));
        };
        const qint64 elapsed = m_updatePollStartedAt
            .secsTo(QDateTime::currentDateTime());
        const int total = m_profile.updatePollTimeoutSeconds > 0
                              ? m_profile.updatePollTimeoutSeconds : 0;
        m_elapsedLabel->setText(
            i18nc("update-poll elapsed time and its limit; %1 elapsed, "
                  "%2 limit, both m:ss",
                  "%1 (of %2)", mmss(elapsed), mmss(total)));
        return;
    }

    if (!m_currentRunStartedAt.isValid()) {
        m_elapsedLabel->setText(QString());
        return;
    }

    const qint64 secs = m_currentRunStartedAt
        .secsTo(QDateTime::currentDateTime());
    const int h = static_cast<int>(secs / 3600);
    const int m = static_cast<int>((secs % 3600) / 60);
    const int s = static_cast<int>(secs % 60);

    QString text;
    if (h > 0)
        text = QStringLiteral("%1:%2:%3")
                   .arg(h).arg(m, 2, 10, QLatin1Char('0'))
                   .arg(s, 2, 10, QLatin1Char('0'));
    else
        text = QStringLiteral("%1:%2")
                   .arg(m).arg(s, 2, 10, QLatin1Char('0'));

    m_elapsedLabel->setText(text);
}

void ScannerTab::appendStatusLine(const QString &msg)
{
    // Status lines are AVRunner-originated; the LogView's blue
    // system-line colour replaces the older horizontal-rule decoration
    // we used to wrap around the text.
    m_logView->appendSystemLine(msg);
    m_statusLabel->setText(msg);
}

void ScannerTab::appendLogLine(const QString &msg)
{
    m_logView->appendSystemLine(msg);
}

void ScannerTab::cancelHashing()
{
    if (m_resultWidget)
        m_resultWidget->cancelHashing();
}

QString ScannerTab::progressSuffix() const
{
    const qint64 scanned = m_session.lastScanned();
    const qint64 total   = m_session.lastTotal();
    if (total <= 0)
        return {};
    const int pct = static_cast<int>(100LL * scanned / total);
    return QStringLiteral(" ") + i18nc(
        "Progress annotation appended to asynchronous warnings: "
        "<percent>, <scanned> / <total> files",
        "(at %1% – %2 / %3 files)", pct, scanned, total);
}

void ScannerTab::appendPreScanLog(const QString &stepName, const QString &detail)
{
    // Deduplicate against the previous pre-scan log emission for this
    // tab — a single job may emit several progressChanged() updates
    // with identical detail (e.g. FuseProxyJob's 'Counting files…'
    // sent twice as the proxy re-evaluates).  Without this filter the
    // log fills with duplicates that don't carry new information.
    const QString combined = stepName + QStringLiteral("\u2502") + detail;
    if (combined == m_lastPreScanLog)
        return;
    m_lastPreScanLog = combined;

    const QString line = detail.isEmpty()
        ? stepName
        : i18nc("Pre-scan log line: <step name>: <detail>",
                "%1: %2", stepName, detail);
    appendStatusLine(line);
}

void ScannerTab::setPreScanStatus(const QString &text)
{
    // The status label gets overwritten by ScanSession's own
    // statusMessage signal once the scanner actually starts, so we
    // don't need any guard against fighting with that path — the
    // pre-scan ticks naturally fall silent before scanning begins.
    if (m_statusLabel)
        m_statusLabel->setText(text);
}

void ScannerTab::setTargets(const QStringList &targets)
{
    m_session.setTargets(targets);
    // Scan action is now gated by hasTargets — refresh its enabled
    // state whenever the target set changes.
    updateActionState();
}

void ScannerTab::setVolumeInfo(const QString &label, const QString &uuid,
                               const QString &device)
{
    m_session.setVolumeInfo(label, uuid, device);
}

void ScannerTab::setVolumeInfos(const QList<VolumeInfo> &volumes)
{
    m_session.setVolumeInfos(volumes);
}

void ScannerTab::runLicenceCheckIfNeeded(std::function<void(bool)> callback)
{
    // No licence check configured, or already passed → proceed.
    if (m_profile.healthCheckBinary.isEmpty() || m_licenceChecked) {
        callback(true);
        return;
    }

    // Run the licence check (may show pkexec dialog).
    ScannerProfile lcProfile = m_profile;
    lcProfile.eicarDetects = false;  // only the licence part

    auto *hc = new HealthChecker(lcProfile, this);
    connect(hc, &HealthChecker::finished, this,
        [this, hc, cb = std::move(callback)](HealthChecker::Status status) {
            hc->deleteLater();

            if (status == HealthChecker::Status::Healthy
                || status == HealthChecker::Status::Pending) {
                m_licenceChecked = true;
                m_logView->appendSystemLine(i18n("%1: licence check passed",
                    m_profile.displayName));
                cb(true);
            } else {
                m_logView->appendSystemLine(i18n("%1: licence check failed – %2",
                    m_profile.displayName, hc->statusMessage()));
                m_healthStatus = status;
                m_healthMessage = hc->statusMessage();
                Q_EMIT healthCheckFinished();
                cb(false);
            }
        });
    hc->start();
}

void ScannerTab::refreshSignatureAge()
{
    if (!m_sigAgeLabel) return;

    // No reader configured for this scanner -> hide the label.
    if (m_profile.signatureFiles.isEmpty() && m_profile.sigDateBinary.isEmpty()) {
        m_sigAgeLabel->setVisible(false);
        return;
    }

    // The on-disk read now lives in ScanSession (GUI-free).  File-based
    // scanners resolve synchronously — onSignatureDateRead() fires before
    // this returns; command-based scanners resolve asynchronously.
    m_session.refreshOnDiskSignatureDate();
}

void ScannerTab::onSignatureDateChecking()
{
    if (!m_sigAgeLabel) return;
    m_sigAgeLabel->setVisible(true);
    m_sigAgeLabel->setText(
        QStringLiteral("<span style='color:grey'>%1</span>")
            .arg(i18n("Signatures: checking…")));
}

void ScannerTab::onSignatureDateRead(const QDateTime &date)
{
    if (!m_sigAgeLabel) return;
    if (date.isValid()) {
        displaySignatureAge(date);   // sets m_signatureDate + formats label
    } else {
        m_sigAgeLabel->setVisible(true);
        m_sigAgeLabel->setText(
            QStringLiteral("<span style='color:grey'>%1</span>")
                .arg(i18n("Signatures: unknown")));
    }
}

void ScannerTab::displaySignatureAge(const QDateTime &newest)
{
    m_sigAgeLabel->setVisible(true);
    m_signatureDate = newest;

    const qint64 ageDays = newest.daysTo(QDateTime::currentDateTime());

    QString color;
    QString verdict;
    if (ageDays <= 3) {
        color   = QStringLiteral("#007700");
        verdict = i18n("up to date");
    } else if (ageDays <= 7) {
        color   = QStringLiteral("#cc6600");
        verdict = i18n("older");
    } else {
        color   = QStringLiteral("#cc0000");
        verdict = i18n("outdated");
    }

    QString ageStr;
    if (ageDays == 0)
        ageStr = i18n("updated today at %1",
                      QLocale().toString(newest.time(), QLocale::ShortFormat));
    else if (ageDays == 1)
        ageStr = i18n("1 day old, %1",
                      QLocale().toString(newest.date(), QLocale::ShortFormat));
    else
        ageStr = i18n("%1 days old, %2", ageDays,
                      QLocale().toString(newest.date(), QLocale::ShortFormat));

    const QString status = QStringLiteral(
        "<span style='color:%1'><b>%2</b> (%3)</span>")
        .arg(color, verdict, ageStr);
    m_sigAgeLabel->setText(i18n("Signatures: %1", status));
    m_sigAgeLabel->setToolTip(
        i18n("Signature date: %1",
             QLocale().toString(newest, QLocale::ShortFormat)));
}

void ScannerTab::onSessionUpdatePollingStarted()
{
    // The update process returned; the session is now polling for the
    // signature change.  Keep the spinner running (visible from the Running
    // state) and switch the status text.
    m_updatePollStartedAt = QDateTime::currentDateTime();
    m_statusLabel->setText(i18n("Checking for new signatures\u2026"));
    appendStatusLine(i18n("Update triggered, checking for new signatures\u2026"));
    updateActionState();
    // Tell MainWindow to flip the checklist row into the "waiting" state.
    Q_EMIT updatePollingStarted();
}

void ScannerTab::onSessionUpdateOutcome(AVRunner::UpdateOutcome outcome)
{
    // Map the session's settled outcome to the tab/checklist outcome.  Only
    // the four poll outcomes reach here (abort does not emit updateOutcome).
    UpdatePollingOutcome pollOutcome = UpdatePollingOutcome::Unconfirmed;
    QString detail;
    switch (outcome) {
    case UpdateOutcome::Updated:
        pollOutcome = UpdatePollingOutcome::Updated;
        detail = i18n("New signatures installed.");
        break;
    case UpdateOutcome::AlreadyCurrent:
        pollOutcome = UpdatePollingOutcome::AlreadyCurrent;
        detail = i18n("Signatures were already current.");
        break;
    case UpdateOutcome::Failed:
        pollOutcome = UpdatePollingOutcome::Failed;
        detail = i18n("Signature update failed (exit code %1). "
                      "Signature date unchanged.",
                      m_session.lastUpdateExitCode());
        break;
    case UpdateOutcome::Unconfirmed:
        pollOutcome = UpdatePollingOutcome::Unconfirmed;
        detail = i18n("No new signatures found after %1 seconds.",
                      m_profile.updatePollTimeoutSeconds);
        break;
    case UpdateOutcome::SkippedOffline:
    case UpdateOutcome::Aborted:
    case UpdateOutcome::Skipped:
        return;  // not produced by the poll
    }

    appendStatusLine(detail);
    refreshSignatureAge();   // reflect the post-update date in the label
    hideRunAnimation();
    m_statusLabel->setText(i18n("Idle"));
    m_updatePollStartedAt = QDateTime();
    updateActionState();

    // Drive the consolidated checklist (MainWindow listens to this).
    Q_EMIT updatePollingFinished(pollOutcome);
}

void ScannerTab::cancelUpdatePolling()
{
    // The session owns the poll now; on abort it is stopped there.  Here we
    // only wind the tab's own animation down.
    m_updatePollStartedAt = QDateTime();
    hideRunAnimation();
    m_statusLabel->setText(i18n("Idle"));
    updateActionState();
}

void ScannerTab::appendReportToLog(const ScanReport &rpt)
{
    // Log the scan end timestamp before the summary block.  ShortFormat,
    // matching the start-time line above.
    appendStatusLine(i18n("Scan finished at %1",
        QLocale().toString(QDateTime::currentDateTime(),
                           QLocale::ShortFormat)));

    // ── Summary block ────────────────────────────────────────────────────
    // The end-of-scan summary is visually distinct from the regular
    // status lines: it's teal-coloured via appendSummaryLine, in the
    // same AVRunner-message family as the blue status lines but
    // recognisable as a closing artefact.
    m_logView->appendSummaryLine(QString());  // blank line as visual separator
    m_logView->appendSummaryLine(
        i18n("\u2500\u2500 AVRunner Summary \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500"));

    // Render the formatter's summary lines, but hold back the "Not scanned"
    // line: the formatter places it among the counts, *before* "Options:",
    // while the per-reason breakdown below is activity-log-only and gets
    // appended afterwards — so emitting it in place would let "Options:"
    // split the not-scanned header from its reasons.  We re-emit it together
    // with the breakdown after the options/pre-filters lines instead.  Match
    // on the same i18n label the formatter uses, so it stays correct in any
    // language.  (The HTML report and headless text keep the formatter's
    // original order; only this log view reorders.)
    const QString notScannedPrefix = i18n("Not scanned") + QLatin1Char(':');
    QString notScannedLine;
    for (const QString &line : ScanReportFormatter::toTextLines(rpt)) {
        if (line.startsWith(notScannedPrefix)) {
            notScannedLine = line;
            continue;
        }
        m_logView->appendSummaryLine(line);
    }

    // "Not scanned:" header + per-reason breakdown, kept contiguous and
    // placed after the options/pre-filters lines.
    if (!notScannedLine.isEmpty())
        m_logView->appendSummaryLine(notScannedLine);
    if (rpt.avrunnerSkipped > 0) {
        QHash<QString, int> reasonCounts;
        const ScanResult &result = m_session.result();
        for (const ScanFinding &f : result.findings) {
            if (f.type == ScanFinding::Type::Skipped && !f.skipReason.isEmpty())
                ++reasonCounts[f.skipReason];
        }
        if (!reasonCounts.isEmpty()) {
            QStringList reasons(reasonCounts.keyBegin(), reasonCounts.keyEnd());
            reasons.sort();
            for (const QString &reason : reasons)
                m_logView->appendSummaryLine(QStringLiteral("    %1: %2")
                                                 .arg(reason)
                                                 .arg(reasonCounts[reason]));
        }
    }

    // Outcome combines state (technical lifecycle) with verdict
    // (assessment: ok/warning/failed).  Three-stage verdict layered
    // on Finished, since QProcess::NormalExit doesn't distinguish
    // success-zero from error-100.  Central helper lives in
    // ScanReportFormatter so the same text appears in the HTML
    // report, the consolidated checklist, and the activity log.
    m_logView->appendSummaryLine(
        i18n("Result:       %1", ScanReportFormatter::outcomeText(rpt)));

    m_logView->appendSummaryLine(
        i18n("\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500"));
}

} // namespace AVRunner
