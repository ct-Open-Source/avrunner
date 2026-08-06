// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "mountmanager.h"
#include "targetlistwidget.h"
#include "lifecycle_debug.h"

#include <KLocalizedString>
#include <KMessageBox>

#include <QApplication>
#include <QDrag>
#include <QDropEvent>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMimeData>
#include <QMouseEvent>
#include <QRegularExpression>
#include <QSet>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

namespace AVRunner {

namespace {

// True if @p text looks like a URL with a scheme (smb://, sftp://, ftp://,
// http://, file://, tar://, …) rather than a local filesystem path.  The
// match is deliberately broad: any "scheme://" prefix qualifies, not just
// network protocols — Dolphin-style KIO addresses of every kind are equally
// unusable as a scan target.
//
// A scan target must be a local path: the antivirus scanners read files from
// a mounted path, not from a KIO/gio URL the way Dolphin does.  Without this
// guard such an address entered in the target field is silently dropped
// downstream (ScanSession skips it because QFileInfo::exists() is false),
// leaving the user with no feedback at all.  Local absolute/relative paths
// and Windows "C:\" forms never contain the "://" sequence, so the match is
// safe.
bool looksLikeUrl(const QString &text)
{
    static const QRegularExpression re(
        QStringLiteral("^[A-Za-z][A-Za-z0-9+.\\-]*://"));
    return re.match(text).hasMatch();
}

} // namespace

// Forward declaration so DragListWidget can call back into TargetListWidget
class TargetListWidget;

// ── DragListWidget ────────────────────────────────────────────────────────────
// QListWidget subclass with two responsibilities:
//
// 1. Drag initiation: RowWidget::mousePressEvent calls armDrag() when the
//    press lands on the handle; mouseMoveEvent starts the drag via
//    QAbstractItemView::startDrag() so the source is our own viewport and
//    Qt's InternalMove drop handler accepts it.
//
// 2. Post-drop widget repair: QListWidget::InternalMove moves the underlying
//    QListWidgetItem but leaves the item widget behind (it stays attached to
//    the old row index).  dropEvent() calls back into TargetListWidget to
//    rebuild all item widgets from the item Role data after every drop.
//    It also prevents the placeholder row from being used as a drop target
//    (redirecting drops that land on it to the row above).

class DragListWidget : public QListWidget
{
public:
    // Set by TargetListWidget constructor immediately after construction.
    TargetListWidget *owner { nullptr };

    // Roles mirrored here so dropEvent can query them without including
    // the full TargetListWidget private enum.
    static constexpr int PlaceholderRole = Qt::UserRole + 3;

    explicit DragListWidget(QWidget *parent = nullptr)
        : QListWidget(parent)
    {
        setDragDropMode(QAbstractItemView::InternalMove);
        setDefaultDropAction(Qt::MoveAction);
        setSelectionMode(QAbstractItemView::SingleSelection);
        setSpacing(1);
    }

    void armDrag(QListWidgetItem *item, const QPoint &globalPressPos)
    {
        m_dragItem     = item;
        m_dragPressPos = globalPressPos;
        m_dragArmed    = true;
    }

    void disarmDrag()
    {
        m_dragArmed = false;
        m_dragItem  = nullptr;
    }

protected:
    void mouseMoveEvent(QMouseEvent *ev) override
    {
        if (m_dragArmed && m_dragItem
                && (ev->globalPosition().toPoint() - m_dragPressPos)
                       .manhattanLength() >= QApplication::startDragDistance())
        {
            m_dragArmed = false;
            setCurrentItem(m_dragItem);
            startDrag(Qt::MoveAction);   // source == our viewport()
            return;
        }
        QListWidget::mouseMoveEvent(ev);
    }

    void mouseReleaseEvent(QMouseEvent *ev) override
    {
        disarmDrag();
        QListWidget::mouseReleaseEvent(ev);
    }

    void dropEvent(QDropEvent *ev) override;   // defined after TargetListWidget

private:
    bool             m_dragArmed   { false };
    QListWidgetItem *m_dragItem    { nullptr };
    QPoint           m_dragPressPos;
};

// ── RowWidget ─────────────────────────────────────────────────────────────────

class RowWidget : public QWidget
{
public:
    static constexpr int kHandleWidth = 22;

    explicit RowWidget(DragListWidget *list, QListWidgetItem *item,
                       QWidget *parent = nullptr)
        : QWidget(parent), m_list(list), m_item(item)
    {
        LIFECYCLE_CTOR("RowWidget");
    }

    ~RowWidget() override
    {
        LIFECYCLE_DTOR("RowWidget");
    }

protected:
    void mousePressEvent(QMouseEvent *ev) override
    {
        if (ev->button() == Qt::LeftButton && ev->pos().x() < kHandleWidth)
            m_list->armDrag(m_item, ev->globalPosition().toPoint());
        QWidget::mousePressEvent(ev);
    }

    void mouseReleaseEvent(QMouseEvent *ev) override
    {
        m_list->disarmDrag();
        QWidget::mouseReleaseEvent(ev);
    }

private:
    DragListWidget  *m_list;
    QListWidgetItem *m_item;
};

// ── TargetListWidget ──────────────────────────────────────────────────────────

TargetListWidget::TargetListWidget(QWidget *parent)
    : QWidget(parent)
{
    LIFECYCLE_CTOR("TargetListWidget");
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(2);

    auto *dl = new DragListWidget(this);
    dl->owner = this;
    m_list = dl;

    // rowsMoved fires after InternalMove drop — rebuild widgets & notify.
    connect(m_list->model(), &QAbstractItemModel::rowsMoved,
            this, [this]() {
        rebuildAllWidgets();
        Q_EMIT targetsChanged();
    });

    layout->addWidget(m_list);
    ensurePlaceholder();

    // Lock hint — shown when targets are locked due to unexported results.
    m_lockHint = new QLabel(this);
    m_lockHint->setWordWrap(true);
    m_lockHint->setStyleSheet(
        QStringLiteral("QLabel { color: palette(dark); font-style: italic; "
                        "padding: 4px; }"));
    m_lockHint->hide();
    layout->addWidget(m_lockHint);
}

// ── public API ────────────────────────────────────────────────────────────────

QStringList TargetListWidget::targets() const
{
    QStringList result;
    for (int i = 0; i < m_list->count(); ++i) {
        QListWidgetItem *item = m_list->item(i);
        if (item->data(PlaceholderRole).toBool()) continue;
        if (item->data(InvalidRole).toBool())     continue;
        const QString path = item->data(ScanPathRole).toString().trimmed();
        if (!path.isEmpty())
            result << path;
    }
    return result;
}

bool TargetListWidget::hasTargets() const { return !targets().isEmpty(); }

TargetListWidget::VolumeInfo TargetListWidget::volumeInfo() const
{
    for (int i = 0; i < m_list->count(); ++i) {
        QListWidgetItem *item = m_list->item(i);
        if (item->data(PlaceholderRole).toBool()) continue;
        if (item->data(InvalidRole).toBool())     continue;
        const QString uuid = item->data(VolumeUuidRole).toString();
        if (!uuid.isEmpty())
            return { item->data(VolumeLabelRole).toString(),
                     uuid,
                     item->data(VolumeDeviceRole).toString() };
    }
    return {};
}

QList<TargetListWidget::VolumeInfo> TargetListWidget::volumeInfos() const
{
    QList<VolumeInfo> result;
    QSet<QString> seenUuids;
    for (int i = 0; i < m_list->count(); ++i) {
        QListWidgetItem *item = m_list->item(i);
        if (item->data(PlaceholderRole).toBool()) continue;
        if (item->data(InvalidRole).toBool())     continue;
        const QString uuid = item->data(VolumeUuidRole).toString();
        if (uuid.isEmpty() || seenUuids.contains(uuid))
            continue;  // skip non-partition targets and repeats of a volume
        seenUuids.insert(uuid);
        result.append({ item->data(VolumeLabelRole).toString(),
                        uuid,
                        item->data(VolumeDeviceRole).toString() });
    }
    return result;
}

void TargetListWidget::addMountedPartition(const WindowsPartition &partition)
{
    const QString label = partition.label.isEmpty()
                          ? partition.devicePath : partition.label;
    const QString disp  = QStringLiteral("%1 (%2) \u2013 %3")
                              .arg(label, partition.devicePath,
                                   partition.mountPoint);

    QListWidgetItem *ph = placeholderItem();
    const int row = ph ? m_list->row(ph) : m_list->count();

    auto *item = new QListWidgetItem;
    item->setData(ScanPathRole,    partition.mountPoint);
    item->setData(MountPointRole,  partition.mountPoint);
    item->setData(DisplayTextRole, disp);
    item->setData(InvalidRole,     false);
    item->setData(PlaceholderRole, false);
    item->setData(VolumeLabelRole, partition.label);
    item->setData(VolumeUuidRole,  partition.uuid);
    item->setData(VolumeDeviceRole,partition.devicePath);
    item->setText(QString());
    item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsDragEnabled);

    m_list->insertItem(row, item);
    attachRowWidget(item);
    Q_EMIT targetsChanged();
}

void TargetListWidget::invalidateMountedPartition(const QString &mountPoint)
{
    for (int i = 0; i < m_list->count(); ++i) {
        auto *item = m_list->item(i);
        if (item->data(MountPointRole).toString() == mountPoint) {
            delete m_list->takeItem(i);
            Q_EMIT targetsChanged();
            return;
        }
    }
}

void TargetListWidget::setEditable(bool editable)
{
    m_list->setEnabled(editable);
}

void TargetListWidget::setLocked(bool locked, const QString &reason)
{
    m_locked = locked;
    m_list->setEnabled(!locked);
    if (locked && !reason.isEmpty()) {
        m_lockHint->setText(reason);
        m_lockHint->show();
    } else {
        m_lockHint->hide();
    }
}

// ── private helpers ───────────────────────────────────────────────────────────

QListWidgetItem *TargetListWidget::addPathRow(const QString &displayText,
                                              const QString &scanPath,
                                              const QString &mountPoint)
{
    QListWidgetItem *ph = placeholderItem();
    const int row = ph ? m_list->row(ph) : m_list->count();

    auto *item = new QListWidgetItem;
    item->setData(ScanPathRole,    scanPath);
    item->setData(MountPointRole,  mountPoint);
    item->setData(DisplayTextRole, displayText);
    item->setData(InvalidRole,     false);
    item->setData(PlaceholderRole, false);
    item->setText(QString());
    item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable
                   | Qt::ItemIsDragEnabled | Qt::ItemIsEditable);

    m_list->insertItem(row, item);
    attachRowWidget(item);
    return item;
}

QListWidgetItem *TargetListWidget::placeholderItem() const
{
    for (int i = 0; i < m_list->count(); ++i)
        if (m_list->item(i)->data(PlaceholderRole).toBool())
            return m_list->item(i);
    return nullptr;
}

void TargetListWidget::ensurePlaceholder()
{
    if (!placeholderItem()) {
        auto *item = new QListWidgetItem;
        item->setData(PlaceholderRole, true);
        item->setData(InvalidRole,     false);
        item->setData(DisplayTextRole, QString());
        item->setData(ScanPathRole,    QString());
        item->setText(QString());
        item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsDropEnabled);
        m_list->addItem(item);
        attachRowWidget(item);
    }

    // Always move placeholder to the last position.
    QListWidgetItem *ph = placeholderItem();
    const int last = m_list->count() - 1;
    if (m_list->row(ph) != last) {
        // takeItem / insertItem preserves item data but loses the widget —
        // rebuildAllWidgets() called by the rowsMoved signal will fix it.
        // Use model directly to move without triggering a spurious remove.
        m_list->model()->moveRow({}, m_list->row(ph), {}, last + 1);
    }
}

// Rebuild every item widget from its stored Role data.
// Called after every InternalMove drop (via rowsMoved signal) and after
// placeholder repositioning.
void TargetListWidget::rebuildAllWidgets()
{
    for (int i = 0; i < m_list->count(); ++i)
        attachRowWidget(m_list->item(i));

    // Enforce placeholder at end without recursing infinitely:
    // check position, move silently via model if needed.
    QListWidgetItem *ph = placeholderItem();
    if (ph) {
        const int last = m_list->count() - 1;
        if (m_list->row(ph) != last)
            m_list->model()->moveRow({}, m_list->row(ph), {}, last + 1);
    }
}

TargetListWidget::~TargetListWidget()
{
    LIFECYCLE_DTOR("TargetListWidget");
}

void TargetListWidget::attachRowWidget(QListWidgetItem *item)
{
    const bool isPartition   = !item->data(MountPointRole).toString().isEmpty();
    const bool isPlaceholder = item->data(PlaceholderRole).toBool();
    const QString displayText = item->data(DisplayTextRole).toString();

    // Explicitly delete the previous widget for this item before replacing it.
    // Qt's setItemWidget() calls removeItemWidget() internally which only
    // calls setParent(nullptr) on the old widget — it does NOT delete it.
    // Without explicit deletion the old RowWidget leaks, and if Qt's internal
    // bookkeeping still holds a reference, a double-free occurs at shutdown.
    if (QWidget *old = m_list->itemWidget(item)) {
        m_list->removeItemWidget(item);
        delete old;
    }

    auto *list      = static_cast<DragListWidget *>(m_list);
    auto *container = new RowWidget(list, item);
    auto *hbox      = new QHBoxLayout(container);
    hbox->setContentsMargins(4, 2, 4, 2);
    hbox->setSpacing(4);

    // ── Drag handle ───────────────────────────────────────────────────────
    if (!isPlaceholder) {
        auto *handle = new QLabel(QStringLiteral("\u2807"), container);
        handle->setToolTip(i18n("Drag to reorder"));
        handle->setFixedWidth(RowWidget::kHandleWidth);
        handle->setAlignment(Qt::AlignCenter);
        handle->setStyleSheet(
            QStringLiteral("color: palette(mid); font-size: 14px;"));
        handle->setAttribute(Qt::WA_TransparentForMouseEvents);
        hbox->addWidget(handle);
    }

    // ── Text field ────────────────────────────────────────────────────────
    auto *edit = new QLineEdit(container);
    edit->setText(displayText);
    edit->setReadOnly(isPartition);
    if (isPlaceholder)
        edit->setPlaceholderText(i18n("Add path\u2026 (or drag a folder here)"));
    hbox->addWidget(edit, 1);

    // ── Browse button ─────────────────────────────────────────────────────
    {
        auto *browseBtn = new QToolButton(container);
        browseBtn->setText(QStringLiteral("\u2026"));
        browseBtn->setToolTip(isPartition
            ? i18n("Browse for a subdirectory to scan")
            : i18n("Browse for a directory"));
        hbox->addWidget(browseBtn);

        connect(browseBtn, &QToolButton::clicked, this,
                [this, item, edit, isPartition]() {
            const QString mountPoint = item->data(MountPointRole).toString();
            const QString cur = isPartition
                ? (mountPoint.isEmpty() ? QDir::homePath() : mountPoint)
                : (edit->text().isEmpty() ? QDir::homePath() : edit->text());
            const QString dir = QFileDialog::getExistingDirectory(
                this, i18n("Select Scan Target"), cur);
            if (dir.isEmpty()) return;

            item->setData(ScanPathRole,    dir);
            item->setData(DisplayTextRole, dir);

            const bool wasPlaceholder = item->data(PlaceholderRole).toBool();
            if (wasPlaceholder) {
                item->setData(PlaceholderRole, false);
                item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable
                               | Qt::ItemIsDragEnabled | Qt::ItemIsEditable);
                ensurePlaceholder();
            }
            // Rebuild this row so the remove button appears if it was a placeholder
            attachRowWidget(item);
            Q_EMIT targetsChanged();
        });
    }

    // ── Remove button (always rightmost, not on placeholder) ──────────────
    if (!isPlaceholder) {
        auto *removeBtn = new QToolButton(container);
        removeBtn->setText(QStringLiteral("\u2715"));
        removeBtn->setToolTip(i18n("Remove this target"));
        hbox->addWidget(removeBtn);

        connect(removeBtn, &QToolButton::clicked, this,
                [this, item]() {
            delete m_list->takeItem(m_list->row(item));
            ensurePlaceholder();
            Q_EMIT targetsChanged();
        });
    }

    // ── Text-change (plain rows + placeholder) ────────────────────────────
    if (!isPartition) {
        connect(edit, &QLineEdit::textChanged, this,
                [this, item](const QString &text) {
            item->setData(ScanPathRole,    text);
            item->setData(DisplayTextRole, text);
            if (item->data(PlaceholderRole).toBool() && !text.isEmpty()) {
                item->setData(PlaceholderRole, false);
                item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable
                               | Qt::ItemIsDragEnabled | Qt::ItemIsEditable);
                ensurePlaceholder();
                // Rebuild this row so it gains a remove button — but on the
                // NEXT event-loop turn, never synchronously.  We are inside
                // this line edit's own textChanged emission; attachRowWidget()
                // deletes the line edit, and QWidgetLineControl::finishChange()
                // keeps using it after we return — a use-after-free that
                // crashes on the very first character typed.  Defer the
                // rebuild, then restore focus and move the cursor to the end
                // so typing continues seamlessly.
                QTimer::singleShot(0, this, [this, item]() {
                    attachRowWidget(item);
                    if (QWidget *w = m_list->itemWidget(item)) {
                        if (auto *le = w->findChild<QLineEdit *>()) {
                            le->setFocus(Qt::OtherFocusReason);
                            le->end(false);   // cursor to end, no selection
                        }
                    }
                });
            }
            Q_EMIT targetsChanged();
        });

        // ── Reject URL-style addresses on commit (Enter / focus-out) ──────
        // Checked on editingFinished rather than per-keystroke so the user
        // can type freely; we only object once the entry is finalised.
        connect(edit, &QLineEdit::editingFinished, this,
                [this, item, edit]() {
            const QString text = edit->text().trimmed();
            if (!looksLikeUrl(text))
                return;

            // editingFinished can fire twice (Enter followed by focus-out);
            // guard so the dialog is shown only once per rejected entry.
            if (edit->property("avr_rejecting").toBool())
                return;
            edit->setProperty("avr_rejecting", true);

            KMessageBox::information(this,
                i18n("AVRunner can mount Windows drives and use local "
                     "filesystem paths as scan targets. The address entered "
                     "is a URL-style location (for example smb://, http:// or "
                     "sftp://) and cannot be used as a scan target.\n\n"
                     "To scan a network share, for example, it must first be "
                     "mounted into the Linux filesystem tree; it can then be "
                     "selected here as a scan target."),
                i18n("Scan Target Format Not Supported"));

            // Remove the offending row *after* this signal returns: deleting
            // the row now would destroy the RowWidget that owns `edit` while
            // we are still inside its own signal handler.  The queued lambda
            // re-finds the item by identity in case the list changed.
            QTimer::singleShot(0, this, [this, item]() {
                for (int i = 0; i < m_list->count(); ++i) {
                    if (m_list->item(i) == item) {
                        delete m_list->takeItem(i);
                        break;
                    }
                }
                ensurePlaceholder();
                Q_EMIT targetsChanged();
            });
        });
    }

    item->setSizeHint(container->sizeHint());
    m_list->setItemWidget(item, container);
}

// ── DragListWidget::dropEvent ─────────────────────────────────────────────────
// Defined here (after TargetListWidget) so it can call owner->rebuildAllWidgets().
//
// Problem: QListWidget::InternalMove moves the QListWidgetItem in the model
// but the item widget (set via setItemWidget) is NOT moved — it stays bound
// to the original row index via an internal map.  After the move the item at
// the destination has no widget, and the item at the source still has the old
// widget.  Result: rows appear blank or show wrong content.
//
// Fix: let the base class do the move, then rebuild all widgets from the
// authoritative item Role data.
//
// Additionally: prevent drops *onto* the placeholder row by redirecting such
// drops to the row above it (i.e. just before the placeholder).

void DragListWidget::dropEvent(QDropEvent *ev)
{
    // Find the row the drop is aimed at.
    const QModelIndex target = indexAt(ev->position().toPoint());
    if (target.isValid()) {
        QListWidgetItem *targetItem = item(target.row());
        if (targetItem && targetItem->data(PlaceholderRole).toBool()) {
            // Redirect: pretend the drop landed one row above the placeholder.
            const int above = qMax(0, target.row() - 1);
            QPointF redirected = ev->position();
            const QRect r = visualRect(model()->index(above, 0));
            redirected.setY(r.center().y());
            QDropEvent redirectedEv(redirected, ev->possibleActions(),
                                    ev->mimeData(), ev->buttons(),
                                    ev->modifiers());
            QListWidget::dropEvent(&redirectedEv);
            if (owner) owner->rebuildAllWidgets();
            return;
        }
    }

    QListWidget::dropEvent(ev);

    // After the base-class move: restore all item widgets from Role data.
    if (owner) owner->rebuildAllWidgets();
}

} // namespace AVRunner
