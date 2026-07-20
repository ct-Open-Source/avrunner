// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "consolidatedmodel.h"
#include "mountmanager.h"

#include <QDialog>
#include <QList>

QT_FORWARD_DECLARE_CLASS(QLabel)
QT_FORWARD_DECLARE_CLASS(QLineEdit)
QT_FORWARD_DECLARE_CLASS(QProgressBar)
QT_FORWARD_DECLARE_CLASS(QPushButton)
QT_FORWARD_DECLARE_CLASS(QSortFilterProxyModel)
QT_FORWARD_DECLARE_CLASS(QTableView)

namespace AVRunner {

/**
 * @brief Modal dialog for selective renaming ("cleaning") of infected files.
 *
 * Displays all findings from the consolidated model with checkboxes for
 * selection.  For each file, shows the hard-link count (read via libc
 * stat() at construction).  Renaming appends "_desinfected" to the
 * filename; if the file has more than one hard link, the alternative
 * paths are looked up lazily via `find -samefile` at the moment of
 * renaming and the suffix is applied to all of them.
 *
 * If the files reside on NTFS partitions, the dialog handles remounting
 * them read-write (and back to read-only on close).
 */
class CleanDialog : public QDialog
{
    Q_OBJECT

public:
    /**
     * @param model       The consolidated findings model (not modified).
     * @param mountMgr    Access to mounted NTFS partitions for remount.
     * @param parent      Parent widget (MainWindow).
     */
    explicit CleanDialog(ConsolidatedModel *model,
                         MountManager *mountMgr,
                         QWidget *parent = nullptr);
    ~CleanDialog() override;

    /// Entry for one file to be cleaned.
    struct FileEntry {
        QString filePath;
        QString signatures;
        QString scanners;
        QString sha256;
        qint64  fileSize { -1 };
        int     hardlinkCount { 1 };
        bool    checked { false };
        bool    renamed { false };
    };

protected:
    void closeEvent(QCloseEvent *event) override;
    void done(int result) override;

private Q_SLOTS:
    void onSelectAll();
    void onSelectNone();
    void onRename();

private:
    void buildUi();
    void populateFromModel(const ConsolidatedModel *model);

    /// Read st_nlink for every entry in m_entries via libc stat() and
    /// fill in hardlinkCount.  Replaces the previous N-parallel-stat(1)
    /// subprocess storm.  Cheap enough to be synchronous on the UI
    /// thread for any realistic finding count.
    void populateHardlinkCounts();

    /// Run `find -samefile` to enumerate paths sharing an inode with
    /// @p filePath.  Synchronous — only called from onRenameClicked()
    /// for the few entries with hardlinkCount > 1 that the user is
    /// actually about to rename, not for the whole entry list up front.
    [[nodiscard]] QStringList findHardlinksFor(const QString &filePath) const;

    /// Determine which NTFS mount points need remounting for the selection.
    /// Collect mount points containing selected files that need a
    /// read-write remount before rename can succeed.  Covers NTFS
    /// (kernel ntfs/ntfs3 and ntfs-3g/fuseblk) as well as exFAT and
    /// VFAT — every filesystem type AVRunner mounts read-only by
    /// default.
    QStringList remountableMountPointsForSelection() const;

    /// Remount a partition read-write.  Returns true on success.
    /// If normal remount fails, offers force-remount dialog.
    bool remountRw(const QString &mountPoint);

    /// Remount a partition read-only.
    void remountRo(const QString &mountPoint);
    void restoreReadOnly();

    /// Rename a single file by prepending "desinfected_" to the basename.
    /// Returns the new path, or empty string on failure.
    QString renameFile(const QString &filePath);

    QList<FileEntry>        m_entries;
    MountManager           *m_mountMgr;
    ConsolidatedModel      *m_consolidatedModel;
    QString                 m_volumeLabel;
    QStringList             m_remountedRw;  ///< Mount points we switched to rw
    QString                 m_lastRenameError; ///< Error from last failed rename

    // UI
    QTableView             *m_tableView    { nullptr };
    QAbstractTableModel    *m_tableModel   { nullptr };
    QSortFilterProxyModel  *m_proxyModel   { nullptr };
    QLineEdit              *m_searchField  { nullptr };
    QLabel                 *m_statusLabel   { nullptr };
    QProgressBar           *m_progressBar   { nullptr };
    QPushButton            *m_renameBtn     { nullptr };
    QPushButton            *m_selectAllBtn  { nullptr };
    QPushButton            *m_selectNoneBtn { nullptr };
    QPushButton            *m_closeBtn      { nullptr };
    QPushButton            *m_quarantineBtn { nullptr };
};

} // namespace AVRunner
