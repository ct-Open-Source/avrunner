// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "resultwidget.h"
#include "pathelidedelegate.h"
#include "findingcellroles.h"
#include "findingtableview.h"
#include "uimetrics.h"
#include "filemanagerlaunch.h"
#include "fileactions.h"
#include "hashutils.h"
#include "lifecycle_debug.h"

#include <KLocalizedString>

#include <QClipboard>
#include <QDesktopServices>
#include <QIcon>
#include <QMenu>
#include <QRunnable>
#include <QThreadPool>
#include <QUrl>
#include <QResizeEvent>
#include <QShowEvent>
#include <QTimer>
#include <QFont>
#include <QFrame>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QButtonGroup>
#include <QToolButton>
#include <QAbstractItemModel>
#include <QSortFilterProxyModel>
#include <QTableView>
#include <QTextStream>
#include <QVBoxLayout>

namespace AVRunner {

// ── construction ──────────────────────────────────────────────────────────────

ResultWidget::ResultWidget(QWidget *parent)
    : QWidget(parent)
{
    LIFECYCLE_CTOR("ResultWidget");
    m_hashPool   = new QThreadPool(this);
    m_hashPool->setMaxThreadCount(2);
    m_model      = new ResultModel(this);
    m_proxyModel = new ResultFilterProxy(this);
    m_proxyModel->setSourceModel(m_model);
    m_proxyModel->setFilterCaseSensitivity(Qt::CaseInsensitive);
    m_proxyModel->setFilterKeyColumn(-1);

    setupUi();
    clearResult();
}

ResultWidget::~ResultWidget()
{
    LIFECYCLE_DTOR("ResultWidget");
    // Signal cancellation before draining so in-flight jobs bail within one
    // read chunk; ~QThreadPool then joins them quickly instead of blocking on
    // a large file.
    m_cancelHash->store(true, std::memory_order_relaxed);
    m_hashPool->clear();
    m_hashPool->waitForDone(2000);
}

void ResultWidget::cancelHashing()
{
    if (!m_hashPool)
        return;
    // Ask in-flight jobs to abort (checked between 256 KB chunks), drop the
    // queued ones, then drain.  Because the jobs bail almost immediately this
    // returns fast instead of freezing the GUI until a big file is hashed.
    m_cancelHash->store(true, std::memory_order_relaxed);
    m_hashPool->clear();
    m_hashPool->waitForDone(2000);
    // Hand out a fresh flag so a subsequent scan hashes normally.  Any job that
    // somehow outlived the drain still holds (and honours) the old flag.
    m_cancelHash = std::make_shared<std::atomic<bool>>(false);
}

void ResultWidget::connectAggregator(ResultAggregator *aggregator)
{
    if (!aggregator) return;

    connect(aggregator, &ResultAggregator::findingAdded,
            this,       &ResultWidget::onFindingAdded);
    connect(aggregator, &ResultAggregator::summaryUpdated,
            this,       &ResultWidget::onSummaryUpdated);
    connect(aggregator, &ResultAggregator::scanFinished,
            this,       &ResultWidget::onScanFinished);
    // warningAdded carries system-level warnings (low RAM/disk); these are
    // forwarded to the activity log by ScannerTab — nothing to do here.
}

// ── UI construction ───────────────────────────────────────────────────────────

void ResultWidget::setupUi()
{
    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(6, 6, 6, 6);
    root->setSpacing(4);

    // ── Toolbar: category filter · text filter · status badge ─────────────
    // The old "Scanner / Target / Started / Findings / State" header row is
    // gone: scanner is the tab label, target/started belong in the Overview,
    // and the findings counts now live in the category filter buttons.
    auto *toolRow = new QHBoxLayout;
    toolRow->setSpacing(8);

    // Category filter — checkable, mutually exclusive (segmented-style).
    m_filterGroup = new QButtonGroup(this);
    m_filterGroup->setExclusive(true);

    auto makeFilterButton = [&](const QString &color) -> QToolButton * {
        auto *btn = new QToolButton(this);
        btn->setCheckable(true);
        btn->setToolButtonStyle(Qt::ToolButtonTextOnly);
        btn->setAutoRaise(true);
        if (!color.isEmpty())
            btn->setStyleSheet(
                QStringLiteral("QToolButton { color: %1; }").arg(color));
        toolRow->addWidget(btn);
        m_filterGroup->addButton(btn);
        return btn;
    };
    m_btnAll      = makeFilterButton(QString());
    m_btnInfected = makeFilterButton(QStringLiteral("#cc0000"));  // red
    m_btnSkipped  = makeFilterButton(QStringLiteral("#b86c00"));  // orange
    m_btnAll->setChecked(true);

    toolRow->addSpacing(8);

    m_filterEdit = new QLineEdit(this);
    m_filterEdit->setPlaceholderText(i18n("Filter by file path or signature…"));
    m_filterEdit->setClearButtonEnabled(true);
    toolRow->addWidget(m_filterEdit, 1);

    m_btnNegate = new QToolButton(this);
    m_btnNegate->setCheckable(true);
    m_btnNegate->setAutoRaise(true);
    {
        const QIcon inv = QIcon::fromTheme(QStringLiteral("edit-select-invert"));
        if (inv.isNull())
            m_btnNegate->setText(QStringLiteral("≠"));
        else
            m_btnNegate->setIcon(inv);
    }
    m_btnNegate->setToolTip(i18n("Exclude matches (invert the text filter)"));
    toolRow->addWidget(m_btnNegate);

    m_countLabel = new QLabel(this);
    m_countLabel->setStyleSheet(QStringLiteral("color: palette(mid);"));
    m_countLabel->setToolTip(i18n("Visible / total rows"));
    toolRow->addWidget(m_countLabel);

    // Compact status badge (formerly the header "State:" entry).
    m_stateLabel = new QLabel(this);
    m_stateLabel->setTextFormat(Qt::RichText);
    toolRow->addWidget(m_stateLabel);

    root->addLayout(toolRow);

    // ── Horizontal separator ──────────────────────────────────────────────
    auto *sep1 = new QFrame(this);
    sep1->setFrameShape(QFrame::HLine);
    sep1->setFrameShadow(QFrame::Sunken);
    root->addWidget(sep1);

    // ── Findings table ────────────────────────────────────────────────────
    m_tableView = new QTableView(this);
    m_tableView->setModel(m_proxyModel);
    FindingTableView::configure(m_tableView, ResultModel::ColFile);
    // All columns user-resizable.  File column gets remaining space
    // via resizeEvent / showEvent (no Stretch — that blocks manual resize).
    auto *hdr = m_tableView->horizontalHeader();
    hdr->setStretchLastSection(false);
    hdr->setSectionResizeMode(QHeaderView::Interactive);
    hdr->resizeSection(ResultModel::ColSignature, UiMetrics::chars(this, 20));
    hdr->resizeSection(ResultModel::ColStatus, UiMetrics::chars(this, 10));
    hdr->resizeSection(ResultModel::ColSize, UiMetrics::chars(this, 11));
    hdr->resizeSection(ResultModel::ColHash, UiMetrics::chars(this, 19));
    root->addWidget(m_tableView, 1);

    // ── Connections ───────────────────────────────────────────────────────
    connect(m_filterEdit, &QLineEdit::textChanged,
            this, &ResultWidget::onFilterChanged);
    connect(m_btnAll, &QToolButton::clicked, this, [this]() {
        m_proxyModel->setTypeFilter(ResultFilterProxy::TypeFilter::All);
    });
    connect(m_btnInfected, &QToolButton::clicked, this, [this]() {
        m_proxyModel->setTypeFilter(ResultFilterProxy::TypeFilter::Infected);
    });
    connect(m_btnSkipped, &QToolButton::clicked, this, [this]() {
        m_proxyModel->setTypeFilter(ResultFilterProxy::TypeFilter::Skipped);
    });
    connect(m_btnNegate, &QToolButton::toggled, this, [this](bool on) {
        m_proxyModel->setTextFilterNegated(on);
    });

    // Keep the visible/total counter in sync with every change to the filtered
    // row set — text filter, category switch, and rows streaming in live.
    connect(m_proxyModel, &QAbstractItemModel::rowsInserted,
            this, [this]() { updateMatchCount(); });
    connect(m_proxyModel, &QAbstractItemModel::rowsRemoved,
            this, [this]() { updateMatchCount(); });
    connect(m_proxyModel, &QAbstractItemModel::modelReset,
            this, [this]() { updateMatchCount(); });
    connect(m_proxyModel, &QAbstractItemModel::layoutChanged,
            this, [this]() { updateMatchCount(); });

    connect(m_tableView, &QTableView::doubleClicked,
            this, &ResultWidget::onTableDoubleClicked);

    connect(m_tableView, &QWidget::customContextMenuRequested,
            this, [this](const QPoint &pos) {
        const QModelIndex proxyIdx = m_tableView->indexAt(pos);
        if (!proxyIdx.isValid()) return;
        const QModelIndex srcIdx = m_proxyModel->mapToSource(proxyIdx);
        const int col = srcIdx.column();
        const ScanFinding f = m_model->findingAt(srcIdx.row());
        if (f.file.isEmpty()) return;

        QMenu menu;

        if (col == ResultModel::ColFile) {
            const QString realPath = f.file;
            menu.addAction(QIcon::fromTheme(QStringLiteral("system-file-manager")),
                           i18n("Show in File Manager"),
                           this, [realPath]() {
                showInFileManager(realPath);
            });
            menu.addAction(QIcon::fromTheme(QStringLiteral("edit-copy")),
                           i18n("Copy file path"),
                           this, [realPath]() {
                QGuiApplication::clipboard()->setText(realPath);
            });
            addFileActions(&menu, realPath, this);
        } else if (col == ResultModel::ColHash) {
            const QString hash = f.sha256;
            if (FindingCellRoles::hashIsReal(hash)) {
                menu.addAction(QIcon::fromTheme(QStringLiteral("internet-services")),
                               i18n("Open on VirusTotal"),
                               this, [hash]() {
                    FindingTableView::openVirusTotal(hash);
                });
                menu.addAction(QIcon::fromTheme(QStringLiteral("edit-copy")),
                               i18n("Copy hash"),
                               this, [hash]() {
                    QGuiApplication::clipboard()->setText(hash);
                });
            } else if (hash.isEmpty() && !hashingDisabled()) {
                const int srcRow = srcIdx.row();
                const QString file = f.file;
                menu.addAction(QIcon::fromTheme(QStringLiteral("text-x-hex")),
                               i18n("Compute SHA-256"),
                               this, [this, srcRow, file]() {
                    scheduleHashJob(srcRow, file);
                });
            }
        } else if (col == ResultModel::ColSignature) {
            const QString text = srcIdx.data(Qt::DisplayRole).toString();
            if (!text.isEmpty()) {
                menu.addAction(QIcon::fromTheme(QStringLiteral("edit-copy")),
                               i18n("Copy signature"),
                               this, [text]() {
                    QGuiApplication::clipboard()->setText(text);
                });
            }
        }

        if (!menu.isEmpty())
            menu.exec(m_tableView->viewport()->mapToGlobal(pos));
    });
}

// ── public interface ──────────────────────────────────────────────────────────

void ResultWidget::displayResult(const ScanResult &result)
{
    m_result = result;
    m_model->setFindings(result.findings);
    updateHeader();
}

void ResultWidget::clearResult()
{
    m_result = ScanResult{};
    m_model->clear();
    m_filterEdit->clear();
    updateHeader();
}

void ResultWidget::setVolumeLabel(const QString &label)
{
    m_model->setVolumeLabel(label);
}

void ResultWidget::resizeEvent(QResizeEvent *event)
{
    QWidget::resizeEvent(event);
    stretchFileColumn();
}

void ResultWidget::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    QTimer::singleShot(0, this, &ResultWidget::stretchFileColumn);
}

void ResultWidget::stretchFileColumn()
{
    if (!m_tableView) return;
    auto *hdr = m_tableView->horizontalHeader();
    int used = 0;
    for (int c = 1; c < hdr->count(); ++c)
        used += hdr->sectionSize(c);
    const int avail = m_tableView->viewport()->width() - used;
    if (avail > 100)
        hdr->resizeSection(ResultModel::ColFile, avail);
}

// ── slots from aggregator ─────────────────────────────────────────────────────

void ResultWidget::onScanBegun(const QString &scannerName,
                               const QString &targetPath)
{
    m_result             = ScanResult{};
    m_result.scannerName = scannerName;
    m_result.targetPath  = targetPath;
    m_result.startedAt   = QDateTime::currentDateTime();
    m_result.state       = ScanResult::State::Running;

    m_model->clear();
    m_model->setHashingEnabled(!hashingDisabled());
    m_filterEdit->clear();
    updateHeader();
}

void ResultWidget::onFindingAdded(const ScanFinding &finding)
{
    const int row = m_result.findings.size();
    m_result.findings.append(finding);
    m_model->appendFinding(finding);

    // Hash infected findings eagerly (there are few, and the hash feeds the
    // VirusTotal lookup and the clean dialog).  Not-scanned (skipped) files
    // are NOT hashed here — on a real volume they number in the thousands and
    // dominated the post-scan hashing load.  Their SHA-256 is computed on
    // demand (a click in the Hash column) or in a batch at report-export time.
    // Either way we still show the Size: it is a cheap stat, and used to arrive
    // only as a by-product of hashing — so fill it directly for every row that
    // is not being hashed (skipped files, or anything when hashing is off).
    if (!finding.file.isEmpty()) {
        if (finding.type == ScanFinding::Type::Infected && !hashingDisabled())
            scheduleHashJob(row, finding.file);
        else
            scheduleSizeJob(row, finding.file);
    }

    updateFilterButtons();
}

void ResultWidget::onSummaryUpdated(const ScanSummary &summary)
{
    m_result.summary = summary;
    updateHeader();
}

void ResultWidget::onScanFinished(const ScanResult &result)
{
    m_result = result;
    updateHeader();
}

// ── private slots ─────────────────────────────────────────────────────────────

void ResultWidget::onFilterChanged(const QString &text)
{
    m_proxyModel->setFilterFixedString(text);
}

void ResultWidget::onTableDoubleClicked(const QModelIndex &proxyIndex)
{
    const QModelIndex srcIndex = m_proxyModel->mapToSource(proxyIndex);
    const ScanFinding f = m_model->findingAt(srcIndex.row());
    if (f.file.isEmpty()) return;

    const int col = proxyIndex.column();

    if (col == ResultModel::ColHash) {
        if (FindingCellRoles::hashIsReal(f.sha256)) {
            FindingTableView::openVirusTotal(f.sha256);
        } else if (f.sha256.isEmpty() && !hashingDisabled()) {
            // On-demand hash of a not-yet-hashed row (typically a skipped
            // file).  An explicit click is never size-capped.
            scheduleHashJob(srcIndex.row(), f.file);
        }
        return;
    }

    if (col == ResultModel::ColFile) {
        // Show the finding's containing directory in the file manager,
        // file selected.  Matches the 'Show in File Manager' context
        // menu entry; double-click is the shortcut for the most common
        // action on this column.
        showInFileManager(f.file);
        return;
    }

    // Other columns: no double-click action.  Use the right-click
    // context menu for any further actions.
}

// ── private helpers ───────────────────────────────────────────────────────────

void ResultWidget::updateFilterButtons()
{
    const int infected = m_result.infectedCount();
    const int skipped  = m_result.skippedCount();

    m_btnAll->setText(i18nc("result filter button: all rows",
                            "All (%1)", infected + skipped));
    m_btnInfected->setText(i18nc("result filter button: infected only",
                                 "Infected (%1)", infected));
    m_btnSkipped->setText(i18nc("result filter button: not-scanned only",
                                "Not scanned (%1)", skipped));

    // Disable empty categories.  If the active one just became empty
    // (e.g. after a clear), fall back to "All" so the table is not stuck
    // on an empty, disabled filter.
    m_btnInfected->setEnabled(infected > 0);
    m_btnSkipped->setEnabled(skipped > 0);
    if ((m_btnInfected->isChecked() && infected == 0)
        || (m_btnSkipped->isChecked() && skipped == 0)) {
        m_btnAll->setChecked(true);
        m_proxyModel->setTypeFilter(ResultFilterProxy::TypeFilter::All);
    }
    updateMatchCount();
}

void ResultWidget::updateMatchCount()
{
    if (!m_countLabel)
        return;
    const int total   = m_model ? m_model->rowCount() : 0;
    const int visible = m_proxyModel ? m_proxyModel->rowCount() : 0;
    if (total <= 0) {
        m_countLabel->clear();
        return;
    }
    // Plain total when nothing is filtered out; "visible / total" once a text
    // or category filter narrows the set, so it is obvious the filter bit.
    m_countLabel->setText(visible == total
        ? QString::number(total)
        : i18nc("filter match count: visible / total", "%1 / %2",
                visible, total));
}

void ResultWidget::updateHeader()
{
    updateFilterButtons();

    // State
    const int infected = m_result.infectedCount();
    const int skipped  = m_result.skippedCount();
    QString stateText, stateColor;
    switch (m_result.state) {
    case ScanResult::State::Running:
        stateText  = i18n("Running…");
        stateColor = QStringLiteral("#0055cc");
        break;
    case ScanResult::State::Finished:
        if (infected > 0) {
            stateText  = i18n("Done – threats found!");
            stateColor = QStringLiteral("#cc0000");
        } else if (skipped > 0) {
            stateText  = i18n("Done – files not scanned");
            stateColor = QStringLiteral("#b86c00");
        } else {
            stateText  = i18n("Done – clean");
            stateColor = QStringLiteral("#007700");
        }
        break;
    case ScanResult::State::Aborted:
        stateText  = i18n("Aborted by user");
        stateColor = QStringLiteral("#e65c00");
        break;
    case ScanResult::State::Crashed:
        stateText  = i18n("Process crashed or was killed");
        stateColor = QStringLiteral("#cc0000");
        break;
    }

    m_stateLabel->setText(
        stateText.isEmpty()
        ? i18n("<b>State:</b> —")
        : QStringLiteral("<b>%1</b> <span style='color:%2'>%3</span>")
              .arg(i18n("State:"), stateColor, stateText));
}

void ResultWidget::scheduleHashJob(int row, const QString &filePath)
{
    if (hashingDisabled())
        return;

    // Show "calculating…" until the background job posts its result back.
    m_model->setHashPending(row);

    // filePath may be a file:// URI (e.g. from ESET lslog output) or a plain
    // filesystem path (e.g. from ClamAV); convert to a local path first.
    const QString localPath = filePath.startsWith(QLatin1String("file://"))
        ? QUrl(filePath).toLocalFile()
        : filePath;

    // computeFileHash() is the single, ADS-aware hashing entry point (shared
    // with the combined and consolidated views).  It hashes regular files,
    // reads NTFS Alternate Data Streams via getxattr("user.<stream>") on the
    // mounted ntfs-3g volume — which works at results-display time without the
    // FUSE proxy still running — and returns an em-dash for archive members
    // instead of failing.
    scheduleFileHash(m_hashPool, this, localPath, m_cancelHash,
                     [this, row](const HashResult &hr) {
        m_model->updateSha256(row, hr.sha256);
        if (hr.fileSize >= 0)
            m_model->updateFileSize(row, hr.fileSize);
        if (row < m_result.findings.size()) {
            m_result.findings[row].sha256 = hr.sha256;
            if (hr.fileSize >= 0)
                m_result.findings[row].fileSize = hr.fileSize;
        }
    });
}

void ResultWidget::scheduleSizeJob(int row, const QString &filePath)
{
    const QString localPath = filePath.startsWith(QLatin1String("file://"))
        ? QUrl(filePath).toLocalFile()
        : filePath;

    scheduleFileSize(m_hashPool, this, localPath, [this, row](qint64 size) {
        if (size < 0)
            return;
        m_model->updateFileSize(row, size);
        if (row < m_result.findings.size())
            m_result.findings[row].fileSize = size;
    });
}

} // namespace AVRunner
