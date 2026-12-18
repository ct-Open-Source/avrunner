// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "combinedresultswidget.h"
#include "pathelidedelegate.h"
#include "findingcellroles.h"
#include "findingtableview.h"
#include "uimetrics.h"
#include "filemanagerlaunch.h"
#include "fileactions.h"
#include "hashutils.h"

#include <KLocalizedString>

#include <QButtonGroup>
#include <QClipboard>
#include <QColor>
#include <QAbstractItemModel>
#include <QConcatenateTablesProxyModel>
#include <QDesktopServices>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QResizeEvent>
#include <QRunnable>
#include <QStackedWidget>
#include <QTableView>
#include <QThreadPool>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>

namespace AVRunner {

// Columns are identical across ConsolidatedModel and SkippedModel, so the
// concatenation preserves them.  Use the consolidated names as the canonical
// column indices.
namespace {
constexpr int ColFile     = ConsolidatedModel::ColFile;      // 0
constexpr int ColMiddle   = ConsolidatedModel::ColSignatures; // 1 (sig / reason)
constexpr int ColScanners = ConsolidatedModel::ColScanners;  // 2
constexpr int ColSize     = ConsolidatedModel::ColSize;      // 3
constexpr int ColHash     = ConsolidatedModel::ColHash;      // 4
} // namespace

// ── CombinedFilterProxy ───────────────────────────────────────────────────────

bool CombinedFilterProxy::filterAcceptsRow(int sourceRow,
                                           const QModelIndex &sourceParent) const
{
    if (m_typeFilter != TypeFilter::All) {
        const QModelIndex idx = sourceModel()->index(sourceRow, 0, sourceParent);
        const auto type = static_cast<ScanFinding::Type>(
            idx.data(ConsolidatedModel::TypeRole).toInt());
        const bool wantInfected = (m_typeFilter == TypeFilter::Infected);
        if ((type == ScanFinding::Type::Infected) != wantInfected)
            return false;
    }
    const bool textMatch =
        QSortFilterProxyModel::filterAcceptsRow(sourceRow, sourceParent);
    if (m_negateText && !filterRegularExpression().pattern().isEmpty())
        return !textMatch;
    return textMatch;
}

bool CombinedFilterProxy::lessThan(const QModelIndex &left,
                                   const QModelIndex &right) const
{
    if (left.column() == ColSize) {
        return left.data(Qt::UserRole).toLongLong()
             < right.data(Qt::UserRole).toLongLong();
    }
    return QSortFilterProxyModel::lessThan(left, right);
}

QVariant CombinedFilterProxy::data(const QModelIndex &index, int role) const
{
    // Colour the whole row by category (red = infected, orange = skipped),
    // matching the per-scanner view — but keep the source models' own cues
    // (hash-link blue, multi-scanner red) where they provide one.
    if (role == Qt::ForegroundRole && index.isValid() && index.column() != ColHash) {
        const QVariant src = QSortFilterProxyModel::data(index, Qt::ForegroundRole);
        if (src.isValid())
            return src;
        const auto type = static_cast<ScanFinding::Type>(
            QSortFilterProxyModel::data(index, ConsolidatedModel::TypeRole).toInt());
        return type == ScanFinding::Type::Skipped
            ? QColor(0xB8, 0x6C, 0x00)   // orange
            : QColor(0xCC, 0x00, 0x00);  // red
    }
    return QSortFilterProxyModel::data(index, role);
}

QVariant CombinedFilterProxy::headerData(int section, Qt::Orientation orientation,
                                         int role) const
{
    // Column 1 is "Signatures" in the findings model and "Reason" in the
    // skipped model; relabel it neutrally.  Other columns keep the
    // concatenation's (consolidated model's) already-translated headers.
    if (orientation == Qt::Horizontal && role == Qt::DisplayRole
        && section == ColMiddle)
        return i18n("Signature / Reason");
    return QSortFilterProxyModel::headerData(section, orientation, role);
}

// ── CombinedResultsWidget ─────────────────────────────────────────────────────

CombinedResultsWidget::CombinedResultsWidget(ConsolidatedModel *findingsModel,
                                             QWidget *parent)
    : QWidget(parent)
    , m_findingsModel(findingsModel)
{
    m_skippedModel = new SkippedModel(this);
    m_skippedModel->setHashingEnabled(!hashingDisabled());
    m_hashPool     = new QThreadPool(this);
    m_hashPool->setMaxThreadCount(2);

    m_concat = new QConcatenateTablesProxyModel(this);
    if (m_findingsModel)
        m_concat->addSourceModel(m_findingsModel);
    m_concat->addSourceModel(m_skippedModel);

    m_proxyModel = new CombinedFilterProxy(this);
    m_proxyModel->setSourceModel(m_concat);
    m_proxyModel->setFilterCaseSensitivity(Qt::CaseInsensitive);
    m_proxyModel->setFilterKeyColumn(-1);

    setupUi();

    // Findings arrive via the borrowed model (fed by ConsolidatedWidget),
    // skipped via this widget — react to either so the empty/table state and
    // the category counts stay in sync.
    connect(m_concat, &QAbstractItemModel::rowsInserted,
            this, [this]() { updateView(); });
    connect(m_concat, &QAbstractItemModel::rowsRemoved,
            this, [this]() { updateView(); });
    connect(m_concat, &QAbstractItemModel::modelReset,
            this, [this]() { updateView(); });
    connect(m_concat, &QAbstractItemModel::layoutChanged,
            this, [this]() { updateView(); });

    updateView();
}

CombinedResultsWidget::~CombinedResultsWidget()
{
    m_cancelHash->store(true, std::memory_order_relaxed);
    m_hashPool->clear();
    m_hashPool->waitForDone(2000);
}

void CombinedResultsWidget::cancelHashing()
{
    if (!m_hashPool)
        return;
    m_cancelHash->store(true, std::memory_order_relaxed);
    m_hashPool->clear();
    m_hashPool->waitForDone(2000);
    m_cancelHash = std::make_shared<std::atomic<bool>>(false);
}

void CombinedResultsWidget::setupUi()
{
    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(6, 6, 6, 6);
    root->setSpacing(4);

    // ── Toolbar: category filter + free-text filter ──────────────────────
    auto *toolRow = new QHBoxLayout;
    toolRow->setSpacing(8);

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
    m_btnInfected = makeFilterButton(QStringLiteral("#cc0000"));
    m_btnSkipped  = makeFilterButton(QStringLiteral("#b86c00"));
    m_btnAll->setChecked(true);

    toolRow->addSpacing(8);

    m_filterEdit = new QLineEdit(this);
    m_filterEdit->setPlaceholderText(
        i18n("Filter by file path, signature or reason…"));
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

    root->addLayout(toolRow);

    // ── Stack: empty-state label / table ──────────────────────────────────
    m_stack = new QStackedWidget(this);

    auto *emptyLabel = new QLabel(
        i18n("No findings yet. This view combines the infected and skipped "
             "files from every scanner and scan run."),
        this);
    emptyLabel->setAlignment(Qt::AlignCenter);
    emptyLabel->setWordWrap(true);
    m_stack->addWidget(emptyLabel);

    m_tableView = new QTableView(this);
    m_tableView->setModel(m_proxyModel);
    FindingTableView::configure(m_tableView, ColFile);
    auto *hdr = m_tableView->horizontalHeader();
    hdr->setStretchLastSection(false);
    hdr->setSectionResizeMode(QHeaderView::Interactive);
    hdr->resizeSection(ColMiddle, UiMetrics::chars(this, 25));
    hdr->resizeSection(ColScanners, UiMetrics::chars(this, 10));
    hdr->resizeSection(ColSize, UiMetrics::chars(this, 11));
    hdr->resizeSection(ColHash, UiMetrics::chars(this, 19));
    m_stack->addWidget(m_tableView);

    root->addWidget(m_stack, 1);

    // ── Connections ───────────────────────────────────────────────────────
    connect(m_filterEdit, &QLineEdit::textChanged,
            m_proxyModel, &QSortFilterProxyModel::setFilterFixedString);
    connect(m_btnAll, &QToolButton::clicked, this, [this]() {
        m_proxyModel->setTypeFilter(CombinedFilterProxy::TypeFilter::All);
    });
    connect(m_btnInfected, &QToolButton::clicked, this, [this]() {
        m_proxyModel->setTypeFilter(CombinedFilterProxy::TypeFilter::Infected);
    });
    connect(m_btnSkipped, &QToolButton::clicked, this, [this]() {
        m_proxyModel->setTypeFilter(CombinedFilterProxy::TypeFilter::Skipped);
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

    // Double-click: file column → file manager, hash column → VirusTotal
    // (populated hash) or on-demand compute (un-hashed skipped file).
    connect(m_tableView, &QTableView::doubleClicked,
            this, [this](const QModelIndex &proxyIdx) {
        if (!proxyIdx.isValid()) return;
        const int col = proxyIdx.column();
        const QModelIndex src =
            m_concat->mapToSource(m_proxyModel->mapToSource(proxyIdx));
        if (col == ColHash) {
            const QString hash =
                proxyIdx.siblingAtColumn(ColHash).data(Qt::UserRole).toString();
            if (FindingCellRoles::hashIsReal(hash)) {
                FindingTableView::openVirusTotal(hash);
            } else if (hash.isEmpty() && !hashingDisabled()
                       && src.model() == m_skippedModel) {
                // Skipped files are hashed only on demand.  An explicit click
                // is never size-capped.
                const QString path = m_skippedModel->filePathAt(src.row());
                if (!path.isEmpty()) {
                    m_skippedModel->setHashPending(path);
                    scheduleHashJob(src.row(), path);
                }
            }
        } else if (col == ColFile) {
            QString path;
            if (src.model() == m_findingsModel && m_findingsModel)
                path = m_findingsModel->filePathAt(src.row());
            else if (src.model() == m_skippedModel)
                path = m_skippedModel->filePathAt(src.row());
            if (!path.isEmpty())
                showInFileManager(path);
        }
    });

    // Right-click context menu.
    connect(m_tableView, &QWidget::customContextMenuRequested,
            this, [this](const QPoint &pos) {
        const QModelIndex proxyIdx = m_tableView->indexAt(pos);
        if (!proxyIdx.isValid()) return;
        const int col = proxyIdx.column();
        const QModelIndex src =
            m_concat->mapToSource(m_proxyModel->mapToSource(proxyIdx));
        QString path;
        if (src.model() == m_findingsModel && m_findingsModel)
            path = m_findingsModel->filePathAt(src.row());
        else if (src.model() == m_skippedModel)
            path = m_skippedModel->filePathAt(src.row());

        QMenu menu;

        if (col == ColFile && !path.isEmpty()) {
            menu.addAction(QIcon::fromTheme(QStringLiteral("system-file-manager")),
                           i18n("Show in File Manager"),
                           this, [path]() { showInFileManager(path); });
            menu.addAction(QIcon::fromTheme(QStringLiteral("edit-copy")),
                           i18n("Copy file path"),
                           this, [path]() {
                QGuiApplication::clipboard()->setText(path);
            });
            addFileActions(&menu, path, this);
        } else if (col == ColHash) {
            const QString hash =
                proxyIdx.siblingAtColumn(ColHash).data(Qt::UserRole).toString();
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
            } else if (hash.isEmpty() && !hashingDisabled()
                       && src.model() == m_skippedModel) {
                const int srcRow = src.row();
                menu.addAction(QIcon::fromTheme(QStringLiteral("text-x-hex")),
                               i18n("Compute SHA-256"),
                               this, [this, srcRow]() {
                    const QString path = m_skippedModel->filePathAt(srcRow);
                    if (!path.isEmpty()) {
                        m_skippedModel->setHashPending(path);
                        scheduleHashJob(srcRow, path);
                    }
                });
            }
        } else if (col == ColMiddle) {
            const QString text = proxyIdx.data(Qt::DisplayRole).toString();
            if (!text.isEmpty())
                menu.addAction(QIcon::fromTheme(QStringLiteral("edit-copy")),
                               i18n("Copy text"),
                               this, [text]() {
                    QGuiApplication::clipboard()->setText(text);
                });
        }

        if (!menu.isEmpty())
            menu.exec(m_tableView->viewport()->mapToGlobal(pos));
    });
}

// ── skipped-files feed ─────────────────────────────────────────────────────────

void CombinedResultsWidget::addSkipped(const QString &scannerName,
                                       const ScanFinding &finding)
{
    const int oldCount = m_skippedModel->skippedCount();
    m_skippedModel->addSkipped(scannerName, finding);
    const int newCount = m_skippedModel->skippedCount();

    if (newCount != oldCount) {
        // Not-scanned files are no longer hashed eagerly: their SHA-256 is
        // computed on demand (a click in the Hash column) or in a batch at
        // report-export time.  This removes the dominant post-scan hashing
        // load on real volumes (thousands of skipped files).  We still fill the
        // Size via a cheap stat (no hash) — it used to arrive only as a
        // by-product of the (now removed) eager hashing.
        scheduleSizeJob(finding.file);
        Q_EMIT skippedCountChanged(newCount);
    }
    // updateView() runs via the concat's rowsInserted signal.
}

void CombinedResultsWidget::setVolumeLabel(const QString &label)
{
    m_skippedModel->setVolumeLabel(label);
}

void CombinedResultsWidget::clear()
{
    m_hashPool->clear();
    m_skippedModel->clear();
    // Reflect this session's hashing gate so un-hashed cells show either the
    // actionable "compute" affordance or a neutral marker (when disabled).
    m_skippedModel->setHashingEnabled(!hashingDisabled());
    m_filterEdit->clear();
    m_hashTotal = 0;
    m_hashDone  = 0;
    Q_EMIT skippedCountChanged(0);
    // Findings are cleared by ConsolidatedWidget; updateView() reacts to both.
    updateView();
}

int CombinedResultsWidget::skippedCount() const
{
    return m_skippedModel->skippedCount();
}

// ── helpers ─────────────────────────────────────────────────────────────────────

void CombinedResultsWidget::updateView()
{
    const int rows = m_concat->rowCount();
    if (m_stack)
        m_stack->setCurrentIndex(rows > 0 ? 1 : 0);
    updateFilterButtons();
    updateMatchCount();
}

void CombinedResultsWidget::updateFilterButtons()
{
    const int infected = m_findingsModel ? m_findingsModel->rowCount() : 0;
    const int skipped  = m_skippedModel->rowCount();

    m_btnAll->setText(i18nc("result filter button: all rows",
                            "All (%1)", infected + skipped));
    m_btnInfected->setText(i18nc("result filter button: infected only",
                                 "Infected (%1)", infected));
    m_btnSkipped->setText(i18nc("result filter button: not-scanned only",
                                "Not scanned (%1)", skipped));

    m_btnInfected->setEnabled(infected > 0);
    m_btnSkipped->setEnabled(skipped > 0);
    if ((m_btnInfected->isChecked() && infected == 0)
        || (m_btnSkipped->isChecked() && skipped == 0)) {
        m_btnAll->setChecked(true);
        m_proxyModel->setTypeFilter(CombinedFilterProxy::TypeFilter::All);
    }
}

void CombinedResultsWidget::updateMatchCount()
{
    if (!m_countLabel)
        return;
    const int total   = m_concat ? m_concat->rowCount() : 0;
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

void CombinedResultsWidget::scheduleSizeJob(const QString &filePath)
{
    const QString localPath = filePath.startsWith(QLatin1String("file://"))
        ? QUrl(filePath).toLocalFile()
        : filePath;

    // Key the model update by the original path (that is how addSkipped stored
    // the row); stat the resolved local path.
    scheduleFileSize(m_hashPool, this, localPath, [this, filePath](qint64 size) {
        if (size >= 0)
            m_skippedModel->updateFileSize(filePath, size);
    });
}

void CombinedResultsWidget::scheduleHashJob(int /*row*/, const QString &filePath)
{
    if (hashingDisabled())
        return;

    ++m_hashTotal;

    scheduleFileHash(m_hashPool, this, filePath, m_cancelHash,
                     [this, filePath](const HashResult &hr) {
        m_skippedModel->updateSha256(filePath, hr.sha256);
        if (hr.fileSize >= 0)
            m_skippedModel->updateFileSize(filePath, hr.fileSize);

        ++m_hashDone;
        Q_EMIT hashProgress(m_hashDone, m_hashTotal);
    });
}

void CombinedResultsWidget::stretchFileColumn()
{
    if (!m_tableView) return;
    auto *hdr = m_tableView->horizontalHeader();
    int used = 0;
    for (int c = 1; c < hdr->count(); ++c)
        used += hdr->sectionSize(c);
    const int avail = m_tableView->viewport()->width() - used;
    if (avail > 100)
        hdr->resizeSection(ColFile, avail);
}

void CombinedResultsWidget::resizeEvent(QResizeEvent *event)
{
    QWidget::resizeEvent(event);
    stretchFileColumn();
}

void CombinedResultsWidget::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    stretchFileColumn();
}

} // namespace AVRunner
