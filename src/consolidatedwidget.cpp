// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "consolidatedwidget.h"
#include "desinfectdmount.h"
#include "filemanagerlaunch.h"
#include "fileactions.h"
#include "findingcellroles.h"
#include "hashutils.h"
#include "htmlreportgenerator.h"
#include "pathutils.h"
#include "workflowstepper.h"
#include "lifecycle_debug.h"

#include <algorithm>

#include <KGuiItem>
#include <KLocalizedString>
#include <KMessageBox>
#include <KStandardGuiItem>

#include <QCheckBox>
#include <QClipboard>
#include <QCursor>
#include <QBuffer>
#include <QCoreApplication>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFileDialog>
#include <QFileInfo>
#include <QFont>
#include <QIcon>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QResizeEvent>
#include <QScrollArea>
#include <QShowEvent>
#include <QTimer>
#include <QGuiApplication>
#include <QMenu>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QProgressDialog>
#include <QPushButton>
#include <QRadioButton>
#include <QRunnable>
#include <QSortFilterProxyModel>
#include <QStackedWidget>
#include <QUrl>
#include <QWindow>

#include <QTableView>
#include <QTextStream>
#include <QThreadPool>
#include <QVBoxLayout>

namespace AVRunner {

/// file:// URI (ESET lslog) → local path; plain paths pass through.
static QString toLocalPath(const QString &s)
{
    return s.startsWith(QLatin1String("file://")) ? QUrl(s).toLocalFile() : s;
}

ConsolidatedWidget::ConsolidatedWidget(QWidget *parent)
    : QWidget(parent)
{
    LIFECYCLE_CTOR("ConsolidatedWidget");
    m_hashPool   = new QThreadPool(this);
    m_hashPool->setMaxThreadCount(2);
    m_model      = new ConsolidatedModel(this);

    // Pulse timer for the active checklist step.  600 ms feels lively
    // without flicker — fast enough that 'Counting files…' clearly
    // looks alive, slow enough that the user's eye isn't drawn to it
    // when other parts of the UI update.  Idle while no step is in
    // the Running state, started lazily by updateChecklistAnimation().
    m_checklistAnimTimer = new QTimer(this);
    m_checklistAnimTimer->setInterval(600);
    connect(m_checklistAnimTimer, &QTimer::timeout, this, [this]() {
        m_checklistAnimPhase = (m_checklistAnimPhase + 1) % 4;
        renderChecklist();
    });

    setupUi();
}

ConsolidatedWidget::~ConsolidatedWidget()
{
    LIFECYCLE_DTOR("ConsolidatedWidget");
    m_cancelHash->store(true, std::memory_order_relaxed);
    m_hashPool->clear();
    m_hashPool->waitForDone(2000);
}

void ConsolidatedWidget::cancelHashing()
{
    if (!m_hashPool)
        return;
    m_cancelHash->store(true, std::memory_order_relaxed);
    m_hashPool->clear();
    m_hashPool->waitForDone(2000);
    m_cancelHash = std::make_shared<std::atomic<bool>>(false);
}

// ── public interface ──────────────────────────────────────────────────────────

void ConsolidatedWidget::addFinding(const QString &scannerName, int runNumber,
                                     const ScanFinding &finding)
{
    const int prevCount = m_model->findingCount();
    m_model->addFinding(scannerName, runNumber, finding);
    const int newCount  = m_model->findingCount();

    // Schedule hash job only for newly inserted rows
    if (newCount > prevCount && !finding.file.isEmpty())
        scheduleHashJob(newCount - 1, finding.file);

    // Findings are surfaced in the dedicated "Overall results" tab, not in
    // the Overview — so adding a finding never switches this stack to the
    // (now unused) findings page.  The Overview keeps showing its welcome
    // page or checklist + summary.

    if (newCount != prevCount)
        Q_EMIT findingCountChanged(newCount);
}

void ConsolidatedWidget::clear()
{
    m_model->clear();
    m_reports.clear();
    m_stack->setCurrentIndex(0);
    m_htmlExported = false;
    m_hashErrors = 0;
    m_hashTotal  = 0;
    m_hashDone   = 0;
    m_checklist.clear();
    Q_EMIT findingCountChanged(0);
    Q_EMIT clearAllRequested();
}

bool ConsolidatedWidget::hasUnexportedFindings() const
{
    return !m_htmlExported && m_model->rowCount() > 0;
}

int ConsolidatedWidget::findingCount() const
{
    return m_model->rowCount();
}

void ConsolidatedWidget::exportHtml(const QList<ReportSkipped> &skipped)
{
    m_currentSkipped = skipped;
    onExportHtml();
}

bool ConsolidatedWidget::exportHtmlTo(const QString &path,
                                      const QList<ReportSkipped> &skipped,
                                      bool silent,
                                      bool hashSkipped)
{
    m_currentSkipped = skipped;
    // Scan-&-shutdown wants a complete report like headless: hash every
    // not-scanned file first (no size cap).  Runs the same cancellable,
    // progress-reporting batch as the interactive export; it is a no-op when
    // nothing still needs a hash.
    if (hashSkipped)
        computeSkippedHashes(/*applyCap=*/false);
    return exportHtmlFile(path, m_currentSkipped, silent);
}

QString ConsolidatedWidget::volumeLabel() const
{
    return m_model->volumeLabel();
}

void ConsolidatedWidget::setVolumeLabel(const QString &label)
{
    m_model->setVolumeLabel(label);
}

void ConsolidatedWidget::requestClear()
{
    onClearRequested();
}

void ConsolidatedWidget::addReport(const ScanReport &report, int runNumber)
{
    ScanReport stamped = report;
    stamped.runNumber = runNumber;   // authoritative, from the orchestrator index
    m_reports.append(stamped);
}

// ── UI construction ───────────────────────────────────────────────────────────

void ConsolidatedWidget::setupUi()
{
    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(6, 6, 6, 6);
    root->setSpacing(4);

    // ── Stacked: welcome / checklist ──────────────────────────────────────
    m_stack = new QStackedWidget(this);

    // Page 0: welcome / empty state (scrollable for small screens)
    {
        auto *welcomePage = new QWidget;
        auto *cl = new QVBoxLayout(welcomePage);
        cl->setContentsMargins(24, 12, 24, 8);
        cl->setSpacing(8);

        // App title + brief intro
        auto *title = new QLabel(
            QStringLiteral("<h2>%1</h2>").arg(i18n("Welcome to AVRunner")),
            welcomePage);
        title->setAlignment(Qt::AlignCenter);
        cl->addWidget(title);

        auto *intro = new QLabel(
            i18n("Scan Windows drives for malware using one or "
                 "more antivirus scanners. The following actions are "
                 "available for this:"),
            welcomePage);
        intro->setWordWrap(true);
        intro->setAlignment(Qt::AlignCenter);
        cl->addWidget(intro);

        cl->addSpacing(2);

        // Step descriptions — compact rows with numbered circles
        // matching the workflow stepper's visual language.
        const QPalette &stepPal = palette();
        int stepNum = 0;
        auto addStep = [&](const QString &heading,
                           const QString &description) {
            ++stepNum;
            auto *row = new QHBoxLayout;
            row->setSpacing(10);
            auto *icon = new QLabel(welcomePage);
            icon->setPixmap(WorkflowStepper::stepCirclePixmap(
                stepNum, 24, stepPal, QPalette::Highlight));
            icon->setFixedSize(24, 24);
            icon->setAlignment(Qt::AlignTop);
            row->addWidget(icon);
            auto *text = new QLabel(
                QStringLiteral("<b>%1</b> — %2").arg(heading, description),
                welcomePage);
            text->setWordWrap(true);
            row->addWidget(text, 1);
            cl->addLayout(row);
        };

        addStep(i18n("Mount Drives"),
            i18n("Click <i>Mount Drives</i> to make Windows "
                 "partitions accessible. BitLocker-encrypted volumes "
                 "require a password or recovery key."));

        addStep(i18n("Update & Scan"),
            i18n("Use <i>Update signatures</i> to download the latest "
                 "virus definitions, then start the scan with "
                 "<i>Scan All</i>. Scanners run in parallel by default."));

        addStep(i18n("Save & Clean"),
            i18n("Review the findings in the <i>Overall results</i> tab. "
                 "Use <i>Report</i> to export an HTML report, and "
                 "<i>Clean</i> to rename infected files so they cannot be "
                 "executed."));

        cl->addSpacing(4);

        auto *hint = new QLabel(
            i18n("The toolbar buttons above follow this order from left "
                 "to right. The progress indicator below the toolbar "
                 "shows your current step."),
            welcomePage);
        hint->setWordWrap(true);
        hint->setAlignment(Qt::AlignCenter);
        hint->setEnabled(false);
        cl->addWidget(hint);

        cl->addStretch(1);

        // Wrap in a scroll area so content scrolls on small screens.
        auto *scroll = new QScrollArea;
        scroll->setWidget(welcomePage);
        scroll->setWidgetResizable(true);
        scroll->setFrameShape(QFrame::NoFrame);
        m_stack->addWidget(scroll);   // index 0
    }

    // Page 1: orchestrator checklist with summary and action button
    {
        auto *checklistPage = new QWidget(this);
        auto *cl = new QVBoxLayout(checklistPage);
        cl->setContentsMargins(24, 12, 24, 8);

        m_checklistLabel = new QLabel(checklistPage);
        m_checklistLabel->setWordWrap(true);
        m_checklistLabel->setTextFormat(Qt::RichText);
        m_checklistLabel->setAlignment(Qt::AlignLeft | Qt::AlignTop);
        m_checklistLabel->setOpenExternalLinks(false);
        m_checklistLabel->setTextInteractionFlags(Qt::LinksAccessibleByMouse);
        connect(m_checklistLabel, &QLabel::linkActivated,
                this, [this](const QString &link) {
                    if (link.startsWith(QStringLiteral("step:"))) {
                        bool ok;
                        const int idx = link.mid(5).toInt(&ok);
                        if (ok)
                            Q_EMIT checklistStepClicked(idx);
                    }
                });
        cl->addWidget(m_checklistLabel);

        m_checklistSummary = new QLabel(checklistPage);
        m_checklistSummary->setWordWrap(true);
        m_checklistSummary->setTextFormat(Qt::RichText);
        m_checklistSummary->setVisible(false);
        cl->addWidget(m_checklistSummary);

        auto *btnRow = new QHBoxLayout;
        m_checklistPrimaryBtn = new QPushButton(checklistPage);
        m_checklistPrimaryBtn->setVisible(false);
        connect(m_checklistPrimaryBtn, &QPushButton::clicked,
                this, [this]() { Q_EMIT checklistActionRequested(); });
        btnRow->addWidget(m_checklistPrimaryBtn);

        m_checklistSecondaryBtn = new QPushButton(checklistPage);
        m_checklistSecondaryBtn->setVisible(false);
        connect(m_checklistSecondaryBtn, &QPushButton::clicked,
                this, [this]() { Q_EMIT showResultsRequested(); });
        btnRow->addWidget(m_checklistSecondaryBtn);

        btnRow->addStretch(1);
        cl->addLayout(btnRow);
        cl->addStretch(1);

        m_stack->addWidget(checklistPage);  // index 1
    }

    root->addWidget(m_stack, 1);
}



void ConsolidatedWidget::setOrchestratorStatus(const QString &status)
{
    m_orchestratorStatus = status;
}

void ConsolidatedWidget::clearOrchestratorStatus()
{
    m_orchestratorStatus.clear();
}

void ConsolidatedWidget::showChecklist(const QStringList &stepNames,
                                       const QString &title,
                                       const QList<bool> &clickableFlags)
{
    m_checklist.clear();
    for (int i = 0; i < stepNames.size(); ++i) {
        const bool clickable = (i < clickableFlags.size()) && clickableFlags[i];
        m_checklist.append({stepNames[i], ChecklistStep::Pending, {}, clickable});
    }

    m_checklistTitle = title;
    m_checklistWarnings.clear();
    m_removableWarnings.clear();
    m_checklistSummary->setVisible(false);
    m_checklistPrimaryBtn->setVisible(false);
    m_checklistSecondaryBtn->setVisible(false);
    renderChecklist();
    m_stack->setCurrentIndex(1);
}

void ConsolidatedWidget::showChecklistSummary(const QString &summaryHtml,
                                               const QString &primaryButtonText,
                                               const QString &secondaryButtonText)
{
    if (summaryHtml.isEmpty()) {
        m_checklistSummary->setVisible(false);
    } else {
        m_checklistSummary->setText(
            QStringLiteral("<hr><p style='margin-top:8px;'>%1</p>")
                .arg(summaryHtml));
        m_checklistSummary->setVisible(true);
    }

    if (primaryButtonText.isEmpty()) {
        m_checklistPrimaryBtn->setVisible(false);
    } else {
        m_checklistPrimaryBtn->setText(primaryButtonText);
        m_checklistPrimaryBtn->setVisible(true);
    }

    if (secondaryButtonText.isEmpty()) {
        m_checklistSecondaryBtn->setVisible(false);
    } else {
        m_checklistSecondaryBtn->setText(secondaryButtonText);
        m_checklistSecondaryBtn->setVisible(true);
    }
}

void ConsolidatedWidget::updateChecklistStep(int index, bool running, bool done,
                                              const QString &detail)
{
    if (index < 0 || index >= m_checklist.size()) return;
    auto &step = m_checklist[index];
    if (done)
        step.state = ChecklistStep::Done;
    else if (running)
        step.state = ChecklistStep::Running;
    else
        step.state = ChecklistStep::Pending;
    if (!detail.isEmpty())
        step.detail = detail;
    updateChecklistAnimation();
    renderChecklist();
}

void ConsolidatedWidget::failChecklistStep(int index, const QString &detail)
{
    if (index < 0 || index >= m_checklist.size()) return;
    m_checklist[index].state = ChecklistStep::Failed;
    if (!detail.isEmpty())
        m_checklist[index].detail = detail;
    updateChecklistAnimation();
    renderChecklist();
}

void ConsolidatedWidget::updateChecklistAnimation()
{
    // Run the pulse timer only when at least one step is Running.
    // Anything else (no checklist, all done, all pending) means the
    // animation should sit idle so we don't redraw the HTML widget
    // every 600 ms for no reason.
    bool anyRunning = false;
    for (const auto &s : std::as_const(m_checklist)) {
        if (s.state == ChecklistStep::Running) {
            anyRunning = true;
            break;
        }
    }
    if (anyRunning) {
        if (!m_checklistAnimTimer->isActive())
            m_checklistAnimTimer->start();
    } else {
        m_checklistAnimTimer->stop();
        m_checklistAnimPhase = 0;
    }
}

void ConsolidatedWidget::renderChecklist()
{
    // Helper: convert a theme icon to a base64 <img> tag for rich text.
    auto iconImg = [](const QString &name, int size = 16) -> QString {
        const QIcon ico = QIcon::fromTheme(name);
        if (ico.isNull()) return {};
        const QPixmap pix = ico.pixmap(size, size);
        QByteArray ba;
        QBuffer buf(&ba);
        buf.open(QIODevice::WriteOnly);
        pix.save(&buf, "PNG");
        return QStringLiteral("<img src='data:image/png;base64,%1' width='%2' height='%2'>")
            .arg(QString::fromLatin1(ba.toBase64())).arg(size);
    };

    QString html = QStringLiteral("<h2>%1</h2><table style='border:none;'>")
        .arg(m_checklistTitle.toHtmlEscaped());
    for (int i = 0; i < m_checklist.size(); ++i) {
        const ChecklistStep &s = m_checklist[i];
        QString icon;
        QString style;
        switch (s.state) {
        case ChecklistStep::Pending:
            icon = iconImg(QStringLiteral("security-low"));
            style = QStringLiteral("color:#888;");
            break;
        case ChecklistStep::Running:
            icon = iconImg(QStringLiteral("media-playback-start"));
            style = QStringLiteral("font-weight:bold;");
            break;
        case ChecklistStep::Done:
            icon = iconImg(QStringLiteral("security-high"));
            style.clear();
            break;
        case ChecklistStep::Failed:
            // Use dialog-error rather than security-medium — the latter
            // sits visually too close to security-high (the Done icon),
            // so users couldn't tell at a glance whether a scanner had
            // succeeded or failed.  dialog-error is the same icon the
            // tab bar uses for failed scans.
            icon = iconImg(QStringLiteral("dialog-error"));
            style.clear();
            break;
        }
        const QString nameHtml = s.clickable
            ? QStringLiteral("<a href='step:%1' style='text-decoration:none; color:inherit;'>%2</a>")
                  .arg(i).arg(s.name.toHtmlEscaped())
            : s.name.toHtmlEscaped();

        // For the running step, append a pulsing dot suffix so the row
        // visibly breathes even if the underlying job's detail text is
        // unchanged for a while (e.g. during FileCountJob's silent
        // 'find' phase).  The phase counter is driven by the animation
        // timer; the suffix is fixed-width (three NBSPs) so the row
        // doesn't reflow as dots come and go.
        QString detailHtml = s.detail.toHtmlEscaped();
        if (s.state == ChecklistStep::Running) {
            static const QChar dot(0x2022);  // BULLET
            static const QChar nbsp(0x00A0);
            QString pulse;
            for (int p = 0; p < 3; ++p) {
                pulse += (p < m_checklistAnimPhase)
                    ? QString(dot) : QString(nbsp);
            }
            if (!detailHtml.isEmpty())
                detailHtml += QStringLiteral(" ");
            detailHtml += QStringLiteral("<span style='color:#888;'>%1</span>")
                              .arg(pulse);
        }

        html += QStringLiteral("<tr style='%1; cursor:pointer;'>"
                               "<td style='padding:4px 8px; vertical-align:middle;'>%2</td>"
                               "<td style='padding:4px 8px;'>%3</td>"
                               "<td style='padding:4px 8px; color:#666;'>%4</td></tr>")
            .arg(style, icon, nameHtml, detailHtml);
    }
    html += QStringLiteral("</table>");

    // Append any warnings below the checklist.  Newlines in the
    // warning string become <br> so callers can fit a short
    // explanation plus an actionable tip on a second line — see
    // the tmpfs warning in MainWindow for an example.
    for (const QString &w : std::as_const(m_checklistWarnings)) {
        const QString escaped = w.toHtmlEscaped().replace(
            QLatin1Char('\n'),
            QStringLiteral("<br>"));
        html += QStringLiteral(
            "<p style='color:#cc6600; margin:4px 8px;'>\u26a0 %1</p>")
            .arg(escaped);
    }

    m_checklistLabel->setText(html);
}

void ConsolidatedWidget::addChecklistWarning(const QString &scannerName,
                                              const QString &message,
                                              bool removableOnResolve)
{
    const QString text = scannerName.isEmpty()
        ? message
        : QStringLiteral("%1: %2").arg(scannerName, message);

    if (removableOnResolve && !m_removableWarnings.contains(text))
        m_removableWarnings.append(text);

    // Avoid duplicates
    if (m_checklistWarnings.contains(text))
        return;

    m_checklistWarnings.append(text);
    renderChecklist();
}

void ConsolidatedWidget::removeChecklistWarnings(const QString &scannerName)
{
    const QString prefix = scannerName + QStringLiteral(": ");
    int removed = 0;
    for (int i = m_checklistWarnings.size() - 1; i >= 0; --i) {
        // Only clear warnings explicitly marked removable (stall warnings);
        // sticky ones like low-resource notices stay until the next run.
        if (m_checklistWarnings[i].startsWith(prefix)
            && m_removableWarnings.contains(m_checklistWarnings[i])) {
            m_removableWarnings.removeAll(m_checklistWarnings[i]);
            m_checklistWarnings.removeAt(i);
            ++removed;
        }
    }
    if (removed > 0)
        renderChecklist();
}

// ── slots ─────────────────────────────────────────────────────────────────────



void ConsolidatedWidget::onExportHtml()
{
    if (m_model->findingCount() == 0 && m_reports.isEmpty()) {
        QMessageBox::information(this, i18n("Export"),
            i18n("No findings to export."));
        return;
    }

    // Not-scanned files are no longer hashed during the scan, so some skipped
    // rows reach the report without a SHA-256.  Offer to compute them now
    // (bounded by a size cap, or all of them) — opt-in, so the common export
    // stays fast.  Returns Cancelled if the user backs out entirely.
    // Sum the sizes up front (stat only, metadata) so the dialog can name the
    // concrete amount that "include all files" would read, and cache each size
    // on the row so the hashing batch's cap check does not stat again.  A wait
    // cursor signals that this (brief) pass is working — it runs before any
    // dialog is up, so without it the window would look frozen.
    int missing = 0;
    qint64 missingBytes = 0;
    QGuiApplication::setOverrideCursor(Qt::WaitCursor);
    for (ReportSkipped &s : m_currentSkipped) {
        if (FindingCellRoles::hashIsReal(s.sha256)
            || s.sha256 == QStringLiteral("—"))   // archive member: n/a by design
            continue;
        ++missing;
        const QFileInfo fi(toLocalPath(s.filePath));
        if (fi.exists()) {
            s.fileSize = fi.size();
            missingBytes += fi.size();
        }
    }
    QGuiApplication::restoreOverrideCursor();

    SkippedHashChoice choice = SkippedHashChoice::Skip;
    if (missing > 0) {
        choice = askSkippedHashChoice(missing, missingBytes);
        if (choice == SkippedHashChoice::Cancelled)
            return;
    }

    // Default destination: DESINFECT_D if present (mount it via the
    // avrunner Polkit helper if needed — proceeds silently thanks to
    // 50-avrunner.rules).  Falls back to the working directory if
    // DESINFECT_D is not available, preserving the previous behaviour.
    QString defaultDir;
    {
        const DesinfectDStatus d = locateDesinfectD(/*mountIfNeeded=*/true);
        if (!d.mountPoint.isEmpty())
            defaultDir = d.mountPoint + QLatin1Char('/');
    }

    // Find a filename that doesn't already exist in the chosen directory.
    auto pathFor = [&defaultDir](const QString &name) {
        return defaultDir.isEmpty() ? name : (defaultDir + name);
    };
    QString suggested = QStringLiteral("avrunner-findings.html");
    if (QFile::exists(pathFor(suggested))) {
        for (int n = 2; ; ++n) {
            suggested = QStringLiteral("avrunner-findings-%1.html").arg(n);
            if (!QFile::exists(pathFor(suggested)))
                break;
        }
    }

    const QString path = QFileDialog::getSaveFileName(
        this, i18n("Save Report"),
        pathFor(suggested),
        i18n("HTML files (*.html);;JSON files (*.json);;All files (*)"));
    if (path.isEmpty()) return;

    // Run the opt-in hashing batch (fills m_currentSkipped in place) now that
    // the user has committed to a destination.  Cancelling the batch still
    // proceeds to write the report with whatever hashes completed.
    if (choice == SkippedHashChoice::Capped || choice == SkippedHashChoice::All)
        computeSkippedHashes(/*applyCap=*/choice == SkippedHashChoice::Capped);

    if (path.endsWith(QLatin1String(".json"), Qt::CaseInsensitive)) {
        exportJson(path, m_currentSkipped);
    } else {
        exportHtmlFile(path, m_currentSkipped, /*silent=*/false);
    }
}

ConsolidatedWidget::SkippedHashChoice
ConsolidatedWidget::askSkippedHashChoice(int missingCount, qint64 missingBytes)
{
    QDialog dlg(this);
    dlg.setWindowTitle(i18n("Hash Not-Scanned Files"));

    auto *lay = new QVBoxLayout(&dlg);

    auto *intro = new QLabel(
        i18np("The hash computation was skipped for %1 file. "
              "AVRunner can do it now for the report.",
              "The hash computation was skipped for %1 files. "
              "AVRunner can do it now for the report.",
              missingCount),
        &dlg);
    intro->setWordWrap(true);
    lay->addWidget(intro);

    auto *cb = new QCheckBox(
        i18n("Compute the SHA-256 hashes now"), &dlg);
    cb->setChecked(true);
    lay->addWidget(cb);

    // Indented all/cap choice; the cap is the safe default so a handful of
    // huge files (pagefile.sys, *.wim, …) don't stall the export.  Name the
    // concrete amount "all files" would read, rather than a vague warning.
    auto *rbCap = new QRadioButton(
        i18n("Skip files larger than %1 MB",
             QString::number(m_skippedHashCapMiB)), &dlg);
    auto *rbAll = new QRadioButton(
        missingBytes > 0
            ? i18n("Include all files (read ~%1)", formatFileSize(missingBytes))
            : i18n("Include all files"), &dlg);
    rbCap->setChecked(true);

    auto *radioBox = new QWidget(&dlg);
    auto *radioLay = new QVBoxLayout(radioBox);
    radioLay->setContentsMargins(24, 0, 0, 0);
    radioLay->addWidget(rbCap);
    radioLay->addWidget(rbAll);
    lay->addWidget(radioBox);

    connect(cb, &QCheckBox::toggled, radioBox, &QWidget::setEnabled);
    radioBox->setEnabled(cb->isChecked());

    auto *buttons = new QDialogButtonBox(
        QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    lay->addWidget(buttons);

    if (dlg.exec() != QDialog::Accepted)
        return SkippedHashChoice::Cancelled;
    if (!cb->isChecked())
        return SkippedHashChoice::Skip;
    return rbAll->isChecked() ? SkippedHashChoice::All
                              : SkippedHashChoice::Capped;
}

void ConsolidatedWidget::computeSkippedHashes(bool applyCap)
{
    const qint64 capBytes = qint64(m_skippedHashCapMiB) * 1024LL * 1024LL;

    // Pre-pass: mark over-cap files as "not computed (too large)" and build the
    // worklist of entries that still need a hash.
    QList<int> work;
    for (int i = 0; i < m_currentSkipped.size(); ++i) {
        ReportSkipped &s = m_currentSkipped[i];
        if (FindingCellRoles::hashIsReal(s.sha256)
            || s.sha256 == QStringLiteral("—"))
            continue;                        // already hashed / archive member
        if (applyCap) {
            // Reuse the size cached by onExportHtml's pre-pass; only stat here
            // if it is still unknown (e.g. a path that did not exist then).
            qint64 sz = s.fileSize;
            if (sz < 0)
                sz = QFileInfo(toLocalPath(s.filePath)).size();
            if (sz > capBytes) {
                s.sha256 = reportHashTooLargeMarker();
                if (s.fileSize < 0)
                    s.fileSize = sz;
                continue;
            }
        }
        work.append(i);
    }
    if (work.isEmpty())
        return;

    // Hash smallest files first: the bar then advances quickly at the start
    // (many small files clear fast), giving immediate visible motion, and the
    // few big files land at the end instead of stalling it up front.  Sizes are
    // the ones cached by onExportHtml's pre-pass; an unknown size (-1, usually a
    // missing/garbled path that fails fast) sorts first.
    std::sort(work.begin(), work.end(), [this](int a, int b) {
        // Unknown size (-1) counts as 0 (sorts first).  Plain comparison, not
        // qMax<qint64>(0, …), to avoid the Promoted-overload ambiguity QtGlobal's
        // qMin/qMax/qBound hit with a mixed int/qint64 literal (see CLAUDE.md).
        const qint64 sa = m_currentSkipped[a].fileSize < 0
            ? 0 : m_currentSkipped[a].fileSize;
        const qint64 sb = m_currentSkipped[b].fileSize < 0
            ? 0 : m_currentSkipped[b].fileSize;
        return sa < sb;
    });

    // A wait cursor covers the brief span until the window is on screen — on the
    // first export the OS content cache is cold, so even getting the dialog up
    // can take a moment; the cursor makes clear the program is working.
    QGuiApplication::setOverrideCursor(Qt::WaitCursor);

    QProgressDialog dlg(
        i18n("Computing SHA-256 hashes for not-scanned files…"),
        i18n("Cancel"), 0, work.size(), this);
    dlg.setWindowTitle(i18n("Report"));
    dlg.setWindowModality(Qt::WindowModal);
    dlg.setMinimumDuration(0);
    dlg.setValue(0);
    dlg.show();
    dlg.raise();
    // The real fix for the first-run gap: do NOT start the (blocking, cold-cache)
    // first hash until the window is actually mapped and painted.  A fixed
    // processEvents() budget was unreliable because window mapping on Wayland/KWin
    // is an async compositor round-trip that may not finish within it — so the
    // window only appeared *after* the first slow hash, looking like a freeze.
    // Spin the event loop until the backing window reports it is exposed (bounded,
    // so a platform that never reports exposure cannot hang us).
    QElapsedTimer paintTimer;
    paintTimer.start();
    while (paintTimer.elapsed() < 2000
           && (!dlg.windowHandle() || !dlg.windowHandle()->isExposed())) {
        QCoreApplication::processEvents(
            QEventLoop::AllEvents | QEventLoop::WaitForMoreEvents, 50);
    }
    QGuiApplication::restoreOverrideCursor();

    // Synchronous, but responsive: the per-file label + processEvents() keep the
    // dialog live and let Cancel register.  Cancellation takes effect at the
    // next file boundary (the current file finishes first); with the size cap in
    // force each file is bounded, so this stays snappy.  Entries not reached
    // stay un-hashed and render as "not computed".
    for (int n = 0; n < work.size(); ++n) {
        if (dlg.wasCanceled())
            break;
        ReportSkipped &s = m_currentSkipped[work[n]];
        const QString name = QFileInfo(toLocalPath(s.filePath)).fileName();
        dlg.setLabelText(s.fileSize >= 0
            ? i18n("Hashing %1 (%2)…", name, formatFileSize(s.fileSize))
            : i18n("Hashing %1…", name));
        dlg.setValue(n);
        QCoreApplication::processEvents();
        const HashResult hr = computeFileHash(toLocalPath(s.filePath));
        s.sha256 = hr.sha256;
        if (hr.fileSize >= 0)
            s.fileSize = hr.fileSize;
        if (hr.isError)
            ++m_hashErrors;
    }
    dlg.setValue(work.size());

    // Back-fill the just-computed hashes into the live results view, so the
    // skipped table no longer shows "compute" for files the report now has.
    Q_EMIT skippedHashesUpdated(m_currentSkipped);
}

bool ConsolidatedWidget::exportHtmlFile(const QString &path,
                                        const QList<ReportSkipped> &skipped,
                                        bool silent)
{
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        // Always log — even in silent mode, the failure should be traceable.
        qWarning().noquote()
            << "Report export failed:" << path
            << "—" << file.errorString();
        if (!silent) {
            QMessageBox::critical(this, i18n("Export Error"),
                i18n("Could not open file for writing:\n%1",
                     file.errorString()));
        }
        return false;
    }

    // Collect findings from the model into plain structs.
    const QList<ReportFinding> findings = collectModelFindings();

    const QString html = generateHtmlReport(
        m_reports, findings, skipped, m_model->volumeLabel(), m_hashErrors);
    file.write(html.toUtf8());
    file.close();
    m_htmlExported = true;
    Q_EMIT htmlExported();
    return true;
}

void ConsolidatedWidget::exportJson(const QString &path,
                                    const QList<ReportSkipped> &skipped)
{
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        QMessageBox::critical(this, i18n("Export Error"),
            i18n("Could not open file for writing:\n%1",
                 file.errorString()));
        return;
    }

    // Same consolidated inputs as the HTML export, fed through the shared JSON
    // generator — so the JSON carries every detail the HTML does: per-scanner
    // metadata, merged findings *and* the skipped/not-scanned list, each with
    // signatures, scanners, sha256 and size.
    const QString json = generateJsonReport(
        m_reports, collectModelFindings(), skipped,
        m_model->volumeLabel(), m_hashErrors);
    file.write(json.toUtf8());
    file.close();
    m_htmlExported = true;
    Q_EMIT htmlExported();
}

QList<ReportFinding> ConsolidatedWidget::collectModelFindings() const
{
    QList<ReportFinding> findings;
    findings.reserve(m_model->rowCount());
    for (int row = 0; row < m_model->rowCount(); ++row) {
        ReportFinding f;
        f.filePath   = m_model->filePathAt(row);
        f.sha256     = m_model->sha256At(row);
        f.fileSize   = m_model->fileSizeAt(row);
        f.runNumbers = m_model->runNumbersAt(row);
        f.scanners   = m_model->scannerNamesAt(row);

        // Signatures from the model's display role (comma-separated).
        const QModelIndex sigIdx =
            m_model->index(row, ConsolidatedModel::ColSignatures);
        const QStringList sigs =
            m_model->data(sigIdx).toString()
                .split(QStringLiteral(", "), Qt::SkipEmptyParts);
        for (const QString &s : sigs)
            f.signatures.insert(s);

        findings.append(f);
    }
    return findings;
}

void ConsolidatedWidget::onClearRequested()
{
    if (hasUnexportedFindings()) {
        const auto btn = KMessageBox::questionTwoActionsCancel(
            this,
            i18n("Scan results with findings have not been exported yet.\n\n"
                 "Do you want to export the consolidated findings as HTML "
                 "before clearing?"),
            i18n("Unexported Scan Results"),
            KGuiItem(i18n("Export Now"), QStringLiteral("document-export")),
            KGuiItem(i18n("Clear Without Exporting"), QStringLiteral("edit-clear")),
            KStandardGuiItem::cancel());

        if (btn == KMessageBox::Cancel)
            return;

        if (btn == KMessageBox::PrimaryAction) {
            onExportHtml();
            // If user cancelled the file dialog, don't clear.
            if (hasUnexportedFindings())
                return;
        }
    }

    clear();
}

// ── private helpers ───────────────────────────────────────────────────────────

void ConsolidatedWidget::scheduleHashJob(int /*row*/, const QString &filePath)
{
    if (hashingDisabled())
        return;

    ++m_hashTotal;

    scheduleFileHash(m_hashPool, this, filePath, m_cancelHash,
                     [this, filePath](const HashResult &hr) {
        if (hr.isError)
            qWarning("SHA-256: cannot hash '%s'", qPrintable(filePath));

        // Update the path first if fuzzy matching resolved a garbled path.
        if (!hr.resolvedPath.isEmpty())
            m_model->updateFilePath(filePath, hr.resolvedPath);

        const QString &key = hr.resolvedPath.isEmpty()
            ? filePath : hr.resolvedPath;
        m_model->updateSha256(key, hr.sha256);
        if (hr.fileSize >= 0)
            m_model->updateFileSize(key, hr.fileSize);
        if (hr.isError)
            ++m_hashErrors;

        ++m_hashDone;
        Q_EMIT hashProgress(m_hashDone, m_hashTotal);
    });
}

} // namespace AVRunner
