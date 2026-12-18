// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "mountmanager.h"
#include "scanresult.h"

#include <QWidget>
#include <QListWidget>

QT_FORWARD_DECLARE_CLASS(QLabel)
QT_FORWARD_DECLARE_CLASS(QToolButton)
QT_FORWARD_DECLARE_CLASS(QUrl)

namespace AVRunner {

/**
 * @brief A drag-reorderable list of scan target paths.
 *
 * Built on QListWidget with InternalMove drag-drop so the user can
 * reorder entries by dragging.  A persistent empty placeholder row at
 * the bottom (not draggable) invites adding further targets.
 *
 * Row types:
 *  - Plain path row   user-entered or browsed directory
 *  - Partition row    added by addMountedPartition(); read-only display
 *                     text, actual scanner path stored in UserRole data;
 *                     turns red when the partition is unmounted
 *  - Placeholder      single empty editable row, always last
 *
 * Public API matches the previous implementation so callers need no changes.
 */
class TargetListWidget : public QWidget
{
    Q_OBJECT

public:
    explicit TargetListWidget(QWidget *parent = nullptr);
    ~TargetListWidget() override;

    /// All non-empty, valid target paths (passed to the scanner).
    [[nodiscard]] QStringList targets() const;

    /// True if @p text is a KIO/network location that cannot be scanned
    /// directly: a scheme:// URL (smb://, sftp://, http://, …) or a
    /// kio-fuse / gvfs mount path under /run/user/<uid>/.  Such locations are
    /// user-private and lazily populated, so the (often elevated) scan engines
    /// cannot read them; the user must mount the share into the filesystem
    /// first.  Static so the scan-start guard can reuse it.
    [[nodiscard]] static bool isNetworkLocation(const QString &text);

    /// Add local filesystem paths dropped onto the widget (from a file
    /// manager) as new scan targets.  file:// URLs are translated to local
    /// paths; non-local / KIO / network URLs are rejected with a guidance
    /// dialog (see isNetworkLocation()).
    void addDroppedUrls(const QList<QUrl> &urls);

    /// True if at least one valid, non-empty target is set.
    [[nodiscard]] bool hasTargets() const;

    /// Insert a row for a freshly mounted NTFS partition.
    void addMountedPartition(const WindowsPartition &partition);

    /// Mark the row for @p mountPoint as invalid (red).
    void invalidateMountedPartition(const QString &mountPoint);

    /// Lock / unlock editing (call while a scan is running).
    void setEditable(bool editable);

    /// Lock targets with a visible hint explaining why.
    /// Passing an empty reason unlocks and hides the hint.
    void setLocked(bool locked, const QString &reason = {});

    /// True iff targets are currently locked (set by the last setLocked call).
    /// Used by MainWindow to decide whether actions that *change* the target
    /// set (mounting a Windows partition) should be available.
    [[nodiscard]] bool isLocked() const { return m_locked; }

    /// Volume metadata for partition-backed targets (shared report type).
    using VolumeInfo = AVRunner::VolumeInfo;

    /// Returns volume info for the first partition-backed target (if any).
    [[nodiscard]] VolumeInfo volumeInfo() const;

    /// Returns volume info for every partition-backed target, de-duplicated
    /// by UUID and in list order.  Empty if no target is partition-backed.
    [[nodiscard]] QList<VolumeInfo> volumeInfos() const;

Q_SIGNALS:
    void targetsChanged();

private:
    // Item data roles
    enum Role {
        ScanPathRole    = Qt::UserRole,
        MountPointRole  = Qt::UserRole + 1,
        InvalidRole     = Qt::UserRole + 2,
        PlaceholderRole = Qt::UserRole + 3,
        DisplayTextRole = Qt::UserRole + 4,
        VolumeLabelRole = Qt::UserRole + 5,
        VolumeUuidRole  = Qt::UserRole + 6,
        VolumeDeviceRole= Qt::UserRole + 7
    };

    QListWidgetItem *addPathRow(const QString &displayText,
                                const QString &scanPath,
                                const QString &mountPoint = {});
    QListWidgetItem *placeholderItem() const;
    void             ensurePlaceholder();
    void             rebuildAllWidgets();
    void             attachRowWidget(QListWidgetItem *item);

    QListWidget *m_list { nullptr };
    bool         m_locked { false };          ///< Mirrors the last setLocked call
    QLabel      *m_lockHint { nullptr };

    friend class DragListWidget;
};

} // namespace AVRunner
