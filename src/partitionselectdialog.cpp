// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "mountmanager.h"
#include "uimetrics.h"
#include "partitionselectdialog.h"

#include <KLocalizedString>

#include <QApplication>
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QLabel>
#include <QPushButton>
#include <QTabWidget>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>

namespace AVRunner {

// ── Column indices (shared between both trees) ─────────────────────────────────
enum Col { ColDevice = 0, ColLabel, ColSize, ColType, ColStatus, ColCount };

// ── helpers ───────────────────────────────────────────────────────────────────

static QTreeWidgetItem *makePartitionItem(QTreeWidget *parent,
                                          const WindowsPartition &p,
                                          int /*index*/,
                                          bool forUnmount)
{
    const QIcon driveIcon = QIcon::fromTheme(QStringLiteral("drive-harddisk"));
    const QIcon lockIcon  = QIcon::fromTheme(QStringLiteral("object-locked"));
    const QIcon unlockIcon = QIcon::fromTheme(QStringLiteral("object-unlocked"));

    auto *item = new QTreeWidgetItem(parent);
    // Store devicePath as UserRole so selectedFor*() can match correctly,
    // regardless of what text we show.
    item->setData(ColDevice, Qt::UserRole, p.devicePath);
    item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
    // Unchecked by default: system partitions (WinRE, MSR, …) and BitLocker
    // volumes Windows is still encrypting — the latter aren't mountable yet,
    // so pre-selecting them would only queue a guaranteed mount failure.
    // (The status column already explains the "encryption in progress" case;
    // the user can still tick it manually once it's finished.)
    const bool preselect = !p.isSystemPartition() && !p.bitlockerConverting;
    item->setCheckState(ColDevice, preselect ? Qt::Checked : Qt::Unchecked);
    item->setIcon(ColDevice, p.isBitLocker
        ? (p.bitlockerClearKey ? unlockIcon : lockIcon)
        : driveIcon);

    // ColDevice: partition device node (always the real block device, not a loop)
    item->setText(ColDevice, p.devicePath);

    // ColLabel: volume label if available, else em-dash
    item->setText(ColLabel,  p.label.isEmpty() ? QStringLiteral("—") : p.label);

    // ColSize: partition size
    item->setText(ColSize,   p.sizeString());

    // ColType: filesystem type + BitLocker indicator
    item->setText(ColType,   p.isBitLocker
        ? i18n("BitLocker") : p.fstype.toUpper());

    // ColStatus: GPT type / disk hardware info / mount state
    if (forUnmount) {
        const QString mp = p.mountPoint.isEmpty() ? i18n("unknown") : p.mountPoint;
        item->setText(ColStatus, p.isBitLocker
            ? (p.bitlockerClearKey
                ? i18n("Mounted at %1 – will be ejected", mp)
                : i18n("Mounted at %1 – will also be locked", mp))
            : i18n("Mounted at %1", mp));
    } else {
        QStringList parts;

        // GPT type name (most informative if available)
        if (!p.gptTypeName.isEmpty())
            parts << p.gptTypeName;

        // Vendor/model/disk size
        QString hw;
        if (!p.diskVendor.isEmpty()) hw = p.diskVendor;
        if (!p.diskModel.isEmpty())
            hw += (hw.isEmpty() ? QString() : QLatin1String(" ")) + p.diskModel;
        if (p.diskSizeBytes > 0)
            hw += (hw.isEmpty() ? QString() : QStringLiteral(", ")) + p.diskSizeString();
        if (!hw.isEmpty())
            parts << i18n("on %1", hw);

        QString status;
        if (p.isBitLocker)
            status = p.bitlockerConverting
                ? i18n("BitLocker – encryption still in progress, mountable when finished")
                : p.bitlockerClearKey
                    ? i18n("BitLocker – device encryption unlocked, no key needed")
                    : i18n("BitLocker – recovery key required");
        else if (p.isSystemPartition())
            status = i18n("System partition – not pre-selected");
        else
            status = i18n("Not mounted");

        if (!parts.isEmpty())
            status += QStringLiteral(" · ") + parts.join(QStringLiteral(", "));

        item->setText(ColStatus, status);
    }

    return item;
}

static QWidget *buildTreeWidget(QTreeWidget *&treeOut,
                                const QList<WindowsPartition> &items,
                                const QString &introText,
                                bool forUnmount,
                                QPushButton *&selAll,
                                QPushButton *&selNone,
                                QPushButton *&okBtn,
                                const QString &okLabel,
                                const QString &okIcon,
                                QDialog *dlg)
{
    auto *page   = new QWidget;
    auto *layout = new QVBoxLayout(page);
    layout->setSpacing(8);

    auto *intro = new QLabel(introText, page);
    intro->setTextFormat(Qt::RichText);
    intro->setWordWrap(true);
    layout->addWidget(intro);

    treeOut = new QTreeWidget(page);
    treeOut->setColumnCount(ColCount);
    treeOut->setHeaderLabels({
        i18n("Device"), i18n("Label"), i18n("Size"),
        i18n("Type"),   i18n("Info / Status"),
    });
    treeOut->header()->setSectionResizeMode(ColDevice, QHeaderView::ResizeToContents);
    treeOut->header()->setSectionResizeMode(ColLabel,  QHeaderView::ResizeToContents);
    treeOut->header()->setSectionResizeMode(ColSize,   QHeaderView::ResizeToContents);
    treeOut->header()->setSectionResizeMode(ColType,   QHeaderView::ResizeToContents);
    treeOut->header()->setSectionResizeMode(ColStatus, QHeaderView::Stretch);
    treeOut->setRootIsDecorated(false);
    treeOut->setAlternatingRowColors(true);

    for (int i = 0; i < items.size(); ++i)
        makePartitionItem(treeOut, items.at(i), i, forUnmount);

    layout->addWidget(treeOut, 1);

    // Hint
    auto *hint = new QLabel(
        forUnmount
            ? i18n("<i>BitLocker partitions will be ejected; their decrypted "
                   "access is closed.</i>")
            : i18n("<i>Mounted partitions are added as scan targets. "
                   "BitLocker partitions marked with a closed lock icon "
                   "require a password or a 48-digit recovery key; those "
                   "marked with an open lock icon are mounted without a "
                   "key.</i>"),
        page);
    hint->setTextFormat(Qt::RichText);
    hint->setWordWrap(true);
    layout->addWidget(hint);

    // Select all/none row
    auto *selRow = new QHBoxLayout;
    selAll  = new QPushButton(i18n("Select &All"),  page);
    selNone = new QPushButton(i18n("Select &None"), page);
    selRow->addWidget(selAll);
    selRow->addWidget(selNone);
    selRow->addStretch();
    layout->addLayout(selRow);

    // Button box
    auto *buttons = new QDialogButtonBox(page);
    okBtn = buttons->addButton(okLabel, QDialogButtonBox::AcceptRole);
    okBtn->setIcon(QIcon::fromTheme(okIcon));
    buttons->addButton(QDialogButtonBox::Cancel);
    layout->addWidget(buttons);

    QObject::connect(buttons, &QDialogButtonBox::accepted, dlg, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, dlg, &QDialog::reject);

    return page;
}

// ── Construction ──────────────────────────────────────────────────────────────

PartitionSelectDialog::PartitionSelectDialog(
    const QList<WindowsPartition> &partitions,
    bool showAllPartitions,
    QWidget *parent)
    : QDialog(parent)
    , m_partitions(partitions)
    , m_showAll(showAllPartitions)
{
    setWindowTitle(i18n("Windows Drives"));
    setMinimumWidth(UiMetrics::chars(this, 78));
    setMinimumHeight(UiMetrics::lines(this, 22));
    setupUi(partitions);
}

void PartitionSelectDialog::setupUi(const QList<WindowsPartition> &partitions)
{
    // Split into mounted / unmounted, optionally hiding system partitions.
    QList<WindowsPartition> toMount, toUnmount;
    for (const WindowsPartition &p : partitions) {
        const bool isSys = p.isSystemPartition();
        const bool isBoot = p.isOnBootDevice();
        const bool isFstab = p.isInFstab();
        const bool hidden = !m_showAll && (isSys || isBoot || isFstab);

        if (p.isMounted) {
            // Unmount tab: only show partitions mounted by avrunner,
            // never system mounts like /boot/efi or /run/media/...
            if (p.mountPoint.startsWith(MountManager::runtimePrefix()))
                toUnmount.append(p);
        } else if (!hidden && !p.staleLeftover) {
            // Not offered for mounting if it is a leftover from a previous
            // session still mounted elsewhere — mounting it again would
            // double-mount the device (see MountManager::mountPartition).
            toMount.append(p);
        }
    }

    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(8, 8, 8, 8);

    m_tabs = new QTabWidget(this);

    // ── Mount tab — always present ────────────────────────────────────────
    {
        auto *mountPage = buildTreeWidget(
            m_mountTree, toMount,
            toMount.isEmpty()
                ? i18n("No unmounted partitions were found.")
                : i18n("The following partitions were detected.<br>"
                       "Select the ones you want to mount <b>read-only</b> for scanning."),
            false,
            m_selectAll, m_selectNone, m_mountOkBtn,
            i18n("Mount &Selected"),
            QStringLiteral("drive-harddisk"),
            this);

        m_tabs->addTab(mountPage,
            QIcon::fromTheme(QStringLiteral("drive-harddisk")),
            toMount.isEmpty()
                ? i18n("Mount")
                : i18n("Mount (%1)", toMount.size()));

        if (!toMount.isEmpty()) {
            connect(m_mountTree, &QTreeWidget::itemChanged,
                    this, &PartitionSelectDialog::onItemChanged);
            connect(m_selectAll,  &QPushButton::clicked,
                    this, &PartitionSelectDialog::onSelectAll);
            connect(m_selectNone, &QPushButton::clicked,
                    this, &PartitionSelectDialog::onSelectNone);
            updateMountButtonState();
        }
    }

    // ── Unmount tab — always present, disabled when nothing is mounted ─────
    {
        auto *unmountPage = buildTreeWidget(
            m_unmountTree, toUnmount,
            toUnmount.isEmpty()
                ? i18n("No mounted partitions were found.")
                : i18n("The following partitions are currently mounted.<br>"
                       "Select the ones you want to <b>unmount</b>."),
            true,
            m_unselAll, m_unselNone, m_unmountOkBtn,
            i18n("Unmount &Selected"),
            QStringLiteral("media-eject"),
            this);

        const int unmountTabIdx = m_tabs->addTab(unmountPage,
            QIcon::fromTheme(QStringLiteral("media-eject")),
            toUnmount.isEmpty()
                ? i18n("Unmount")
                : i18n("Unmount (%1)", toUnmount.size()));

        // Disable the tab when there is nothing to unmount so the user
        // can see it exists but understands it is not yet applicable.
        m_tabs->setTabEnabled(unmountTabIdx, !toUnmount.isEmpty());

        if (!toUnmount.isEmpty()) {
            connect(m_unmountTree, &QTreeWidget::itemChanged,
                    this, &PartitionSelectDialog::onUnmountItemChanged);
            connect(m_unselAll,  &QPushButton::clicked,
                    this, &PartitionSelectDialog::onUnmountSelectAll);
            connect(m_unselNone, &QPushButton::clicked,
                    this, &PartitionSelectDialog::onUnmountSelectNone);
            updateUnmountButtonState();
        }
    }

    // ── Active tab: Unmount if anything is mounted, otherwise Mount ────────
    if (!toUnmount.isEmpty())
        m_tabs->setCurrentIndex(1);  // Unmount tab
    else
        m_tabs->setCurrentIndex(0);  // Mount tab

    root->addWidget(m_tabs);
}

// ── Public interface ──────────────────────────────────────────────────────────

QList<WindowsPartition> PartitionSelectDialog::selectedForMount() const
{
    QList<WindowsPartition> result;
    if (!m_mountTree) return result;

    // Only return mount selections if the Mount tab was active when
    // the dialog was accepted.  Otherwise pressing OK on the Unmount
    // tab would also trigger mounts for pre-checked items.
    if (m_tabs && m_tabs->currentWidget() != m_mountTree->parentWidget())
        return result;

    for (int row = 0; row < m_mountTree->topLevelItemCount(); ++row) {
        const QTreeWidgetItem *item = m_mountTree->topLevelItem(row);
        if (item->checkState(ColDevice) != Qt::Checked) continue;
        const QString dev = item->data(ColDevice, Qt::UserRole).toString();
        for (const WindowsPartition &p : m_partitions) {
            if (p.devicePath == dev && !p.isMounted) {
                result.append(p);
                break;
            }
        }
    }
    return result;
}

QList<WindowsPartition> PartitionSelectDialog::selectedForUnmount() const
{
    QList<WindowsPartition> result;
    if (!m_unmountTree) return result;

    // Only return unmount selections if the Unmount tab was active.
    if (m_tabs && m_tabs->currentWidget() != m_unmountTree->parentWidget())
        return result;

    for (int row = 0; row < m_unmountTree->topLevelItemCount(); ++row) {
        const QTreeWidgetItem *item = m_unmountTree->topLevelItem(row);
        if (item->checkState(ColDevice) != Qt::Checked) continue;
        const QString dev = item->data(ColDevice, Qt::UserRole).toString();
        for (const WindowsPartition &p : m_partitions) {
            if (p.devicePath == dev && p.isMounted) {
                result.append(p);
                break;
            }
        }
    }
    return result;
}

// ── Slots ─────────────────────────────────────────────────────────────────────

void PartitionSelectDialog::onSelectAll()
{
    m_mountTree->blockSignals(true);
    for (int r = 0; r < m_mountTree->topLevelItemCount(); ++r)
        m_mountTree->topLevelItem(r)->setCheckState(ColDevice, Qt::Checked);
    m_mountTree->blockSignals(false);
    updateMountButtonState();
}

void PartitionSelectDialog::onSelectNone()
{
    m_mountTree->blockSignals(true);
    for (int r = 0; r < m_mountTree->topLevelItemCount(); ++r)
        m_mountTree->topLevelItem(r)->setCheckState(ColDevice, Qt::Unchecked);
    m_mountTree->blockSignals(false);
    updateMountButtonState();
}

void PartitionSelectDialog::onUnmountSelectAll()
{
    m_unmountTree->blockSignals(true);
    for (int r = 0; r < m_unmountTree->topLevelItemCount(); ++r)
        m_unmountTree->topLevelItem(r)->setCheckState(ColDevice, Qt::Checked);
    m_unmountTree->blockSignals(false);
    updateUnmountButtonState();
}

void PartitionSelectDialog::onUnmountSelectNone()
{
    m_unmountTree->blockSignals(true);
    for (int r = 0; r < m_unmountTree->topLevelItemCount(); ++r)
        m_unmountTree->topLevelItem(r)->setCheckState(ColDevice, Qt::Unchecked);
    m_unmountTree->blockSignals(false);
    updateUnmountButtonState();
}

void PartitionSelectDialog::onItemChanged(QTreeWidgetItem *, int)
{
    updateMountButtonState();
}

void PartitionSelectDialog::onUnmountItemChanged(QTreeWidgetItem *, int)
{
    updateUnmountButtonState();
}

// ── Helpers ───────────────────────────────────────────────────────────────────

void PartitionSelectDialog::updateMountButtonState()
{
    if (!m_mountOkBtn) return;
    bool any = false;
    for (int r = 0; r < m_mountTree->topLevelItemCount(); ++r) {
        if (m_mountTree->topLevelItem(r)->checkState(ColDevice) == Qt::Checked) {
            any = true; break;
        }
    }
    m_mountOkBtn->setEnabled(any);
}

void PartitionSelectDialog::updateUnmountButtonState()
{
    if (!m_unmountOkBtn) return;
    bool any = false;
    for (int r = 0; r < m_unmountTree->topLevelItemCount(); ++r) {
        if (m_unmountTree->topLevelItem(r)->checkState(ColDevice) == Qt::Checked) {
            any = true; break;
        }
    }
    m_unmountOkBtn->setEnabled(any);
}

} // namespace AVRunner
