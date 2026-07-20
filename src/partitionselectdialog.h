// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "mountmanager.h"

#include <QDialog>
#include <QList>

QT_FORWARD_DECLARE_CLASS(QDialogButtonBox)
QT_FORWARD_DECLARE_CLASS(QLabel)
QT_FORWARD_DECLARE_CLASS(QTabWidget)
QT_FORWARD_DECLARE_CLASS(QTreeWidget)
QT_FORWARD_DECLARE_CLASS(QTreeWidgetItem)
QT_FORWARD_DECLARE_CLASS(QPushButton)

namespace AVRunner {

/**
 * @brief Combined mount/unmount dialog for NTFS partitions.
 *
 * Two tabs:
 *
 *  "Mount"   - unmounted partitions with checkboxes; user selects which
 *               to mount.  BitLocker volumes show lock icon + key note.
 *
 *  "Unmount" - currently mounted partitions with checkboxes; user selects
 *               which to unmount.  BitLocker volumes note that the device
 *               will also be re-locked.
 *
 * The active tab is determined by whether any partitions are already mounted.
 * If none are mounted the Unmount tab is hidden.
 *
 * After acceptance:
 *   selectedForMount()   -> partitions to mount
 *   selectedForUnmount() -> partitions to unmount
 */
class PartitionSelectDialog : public QDialog
{
    Q_OBJECT

public:
    explicit PartitionSelectDialog(const QList<WindowsPartition> &partitions,
                                   bool showAllPartitions,
                                   QWidget *parent = nullptr);

    [[nodiscard]] QList<WindowsPartition> selectedForMount()   const;
    [[nodiscard]] QList<WindowsPartition> selectedForUnmount() const;

private Q_SLOTS:
    void onSelectAll();
    void onSelectNone();
    void onUnmountSelectAll();
    void onUnmountSelectNone();
    void onItemChanged(QTreeWidgetItem *item, int column);
    void onUnmountItemChanged(QTreeWidgetItem *item, int column);

private:
    void setupUi(const QList<WindowsPartition> &partitions);
    void updateMountButtonState();
    void updateUnmountButtonState();

    QList<WindowsPartition>  m_partitions;
    bool                     m_showAll { false };

    // Mount tab
    QTreeWidget  *m_mountTree     { nullptr };
    QPushButton  *m_selectAll     { nullptr };
    QPushButton  *m_selectNone    { nullptr };
    QPushButton  *m_mountOkBtn    { nullptr };

    // Unmount tab
    QTreeWidget  *m_unmountTree   { nullptr };
    QPushButton  *m_unselAll      { nullptr };
    QPushButton  *m_unselNone     { nullptr };
    QPushButton  *m_unmountOkBtn  { nullptr };

    QTabWidget   *m_tabs          { nullptr };
};

} // namespace AVRunner
