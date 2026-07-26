// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "cleandialog.h"
#include "uimetrics.h"
#include "pathelidedelegate.h"
#include "pipelinecontext.h"
#include "pathutils.h"
#include "desinfectdmount.h"

#include <KGuiItem>
#include <KLocalizedString>
#include <KMessageBox>
#include <KStandardGuiItem>

#include <QCloseEvent>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QLoggingCategory>
#include <QMessageBox>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QSortFilterProxyModel>
#include <QTableView>
#include <QTimer>

#include <sys/stat.h>
#include <cerrno>
#include <QVBoxLayout>

namespace AVRunner {

Q_LOGGING_CATEGORY(lcClean, "avrunner.clean")

// ── Internal table model ──────────────────────────────────────────────────────

class CleanTableModel : public QAbstractTableModel
{
public:
    enum Column {
        ColCheck      = 0,
        ColFile       = 1,
        ColSignatures = 2,
        ColScanners   = 3,
        ColSize       = 4,
        ColLinks      = 5,
        ColumnCount
    };

    explicit CleanTableModel(QList<CleanDialog::FileEntry> &entries,
                             const QString &volumeLabel,
                             QObject *parent)
        : QAbstractTableModel(parent), m_entries(entries)
        , m_volumeLabel(volumeLabel) {}

    int rowCount(const QModelIndex & = {}) const override { return m_entries.size(); }
    int columnCount(const QModelIndex & = {}) const override { return ColumnCount; }

    QVariant data(const QModelIndex &index, int role) const override
    {
        if (!index.isValid() || index.row() >= m_entries.size())
            return {};

        const auto &e = m_entries[index.row()];
        const int col = index.column();

        if (role == Qt::CheckStateRole && col == ColCheck)
            return e.checked ? Qt::Checked : Qt::Unchecked;

        if (role == Qt::DisplayRole) {
            switch (col) {
            // Per-path label (aggregated across volumes) — see ConsolidatedModel.
            case ColFile:       return prettifyPath(e.filePath);
            case ColSignatures: return e.signatures;
            case ColScanners:   return e.scanners;
            case ColSize:
                return e.fileSize >= 0
                    ? QLocale().formattedDataSize(e.fileSize, 1)
                    : QString();
            case ColLinks:      return e.hardlinkCount > 1
                    ? QString::number(e.hardlinkCount)
                    : QString();
            default: return {};
            }
        }

        if (role == Qt::ToolTipRole) {
            if (col == ColFile) return e.filePath;
            if (col == ColLinks && e.hardlinkCount > 1)
                return i18np(
                    "This file has %1 hard link in total. "
                    "All hard links to this file will be renamed.",
                    "This file has %1 hard links in total. "
                    "All hard links to this file will be renamed.",
                    e.hardlinkCount);
            if (col == ColSignatures) return e.signatures;
        }

        if (role == Qt::ForegroundRole && e.renamed)
            return QColor(Qt::gray);

        return {};
    }

    bool setData(const QModelIndex &index, const QVariant &value, int role) override
    {
        if (role == Qt::CheckStateRole && index.column() == ColCheck
            && index.row() < m_entries.size()) {
            m_entries[index.row()].checked =
                (value.toInt() == Qt::Checked);
            Q_EMIT dataChanged(index, index, {role});
            return true;
        }
        return false;
    }

    Qt::ItemFlags flags(const QModelIndex &index) const override
    {
        auto f = QAbstractTableModel::flags(index);
        if (index.column() == ColCheck && !m_entries[index.row()].renamed)
            f |= Qt::ItemIsUserCheckable;
        return f;
    }

    QVariant headerData(int section, Qt::Orientation orientation, int role) const override
    {
        if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
            return {};
        switch (section) {
        case ColCheck:      return {};
        case ColFile:       return i18n("File");
        case ColSignatures: return i18n("Signatures");
        case ColScanners:   return i18n("Scanners");
        case ColSize:       return i18n("Size");
        case ColLinks:      return i18n("Links");
        default:            return {};
        }
    }

    void refreshRow(int row)
    {
        Q_EMIT dataChanged(index(row, 0), index(row, ColumnCount - 1));
    }

    void refreshAll()
    {
        Q_EMIT dataChanged(index(0, 0),
                           index(m_entries.size() - 1, ColumnCount - 1));
    }

private:
    QList<CleanDialog::FileEntry> &m_entries;
    QString m_volumeLabel;
};

// ── CleanDialog ───────────────────────────────────────────────────────────────

CleanDialog::CleanDialog(ConsolidatedModel *model,
                         MountManager *mountMgr,
                         QWidget *parent)
    : QDialog(parent)
    , m_mountMgr(mountMgr)
    , m_consolidatedModel(model)
{
    setWindowTitle(i18n("Clean Infected Files"));
    setMinimumSize(UiMetrics::chars(this, 110), UiMetrics::lines(this, 26));
    setModal(true);

    m_volumeLabel = model->volumeLabel();
    populateFromModel(model);
    buildUi();
    populateHardlinkCounts();
}

CleanDialog::~CleanDialog() = default;

void CleanDialog::closeEvent(QCloseEvent *event)
{
    restoreReadOnly();
    event->accept();
}

void CleanDialog::done(int result)
{
    restoreReadOnly();
    QDialog::done(result);
}

void CleanDialog::restoreReadOnly()
{
    if (m_remountedRw.isEmpty()) return;

    qCInfo(lcClean) << "Restoring" << m_remountedRw.size()
                    << "mount points to ro";
    for (const QString &mp : m_remountedRw)
        remountRo(mp);
    m_remountedRw.clear();
}

// ── UI ────────────────────────────────────────────────────────────────────────

void CleanDialog::buildUi()
{
    auto *root = new QVBoxLayout(this);

    // Header.
    auto *header = new QLabel(
        i18n("<b>Select files to rename.</b>  "
             "The suffix \"_desinfected\" will be appended to the filename. "
             "Hard links to the same file are renamed as well."),
        this);
    header->setWordWrap(true);
    root->addWidget(header);

    // Search field.
    auto *searchLayout = new QHBoxLayout;
    auto *searchLabel = new QLabel(i18n("Filter:"), this);
    m_searchField = new QLineEdit(this);
    m_searchField->setPlaceholderText(i18n("Type to filter by filename…"));
    m_searchField->setClearButtonEnabled(true);
    searchLayout->addWidget(searchLabel);
    searchLayout->addWidget(m_searchField, 1);
    root->addLayout(searchLayout);

    // Table.
    m_tableModel = new CleanTableModel(m_entries, m_volumeLabel, this);

    m_proxyModel = new QSortFilterProxyModel(this);
    m_proxyModel->setSourceModel(m_tableModel);
    m_proxyModel->setFilterCaseSensitivity(Qt::CaseInsensitive);
    m_proxyModel->setFilterKeyColumn(CleanTableModel::ColFile);

    connect(m_searchField, &QLineEdit::textChanged,
            m_proxyModel, &QSortFilterProxyModel::setFilterFixedString);

    m_tableView = new QTableView(this);
    m_tableView->setModel(m_proxyModel);
    m_tableView->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_tableView->setAlternatingRowColors(true);
    m_tableView->setTextElideMode(Qt::ElideMiddle);
    m_tableView->setItemDelegateForColumn(
        CleanTableModel::ColFile, new PathElideDelegate(m_tableView));
    m_tableView->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_tableView->verticalHeader()->setVisible(false);
    m_tableView->setSortingEnabled(true);
    m_tableView->sortByColumn(CleanTableModel::ColFile, Qt::AscendingOrder);

    auto *hdr = m_tableView->horizontalHeader();
    hdr->setStretchLastSection(false);
    // Column widths follow content / font instead of fixed pixels so they
    // scale when the UI font grows.  The File column takes up the slack.
    hdr->setSectionResizeMode(CleanTableModel::ColCheck, QHeaderView::ResizeToContents);
    hdr->setSectionResizeMode(CleanTableModel::ColFile, QHeaderView::Stretch);
    hdr->setSectionResizeMode(CleanTableModel::ColSignatures, QHeaderView::Interactive);
    hdr->resizeSection(CleanTableModel::ColSignatures, UiMetrics::chars(this, 22));
    hdr->setSectionResizeMode(CleanTableModel::ColScanners, QHeaderView::ResizeToContents);
    hdr->setSectionResizeMode(CleanTableModel::ColSize, QHeaderView::ResizeToContents);
    hdr->setSectionResizeMode(CleanTableModel::ColLinks, QHeaderView::ResizeToContents);
    root->addWidget(m_tableView, 1);

    // Progress.
    m_progressBar = new QProgressBar(this);
    m_progressBar->setVisible(false);
    root->addWidget(m_progressBar);

    // Status.
    m_statusLabel = new QLabel(this);
    root->addWidget(m_statusLabel);

    // Buttons.
    auto *btnRow = new QHBoxLayout;

    m_selectAllBtn = new QPushButton(i18n("Select All"), this);
    m_selectNoneBtn = new QPushButton(i18n("Select None"), this);
    btnRow->addWidget(m_selectAllBtn);
    btnRow->addWidget(m_selectNoneBtn);

    btnRow->addStretch();

    m_quarantineBtn = new QPushButton(
        QIcon::fromTheme(QStringLiteral("package-x-generic")),
        i18n("Quarantine Archive"), this);
    m_quarantineBtn->setEnabled(false);
    m_quarantineBtn->setToolTip(i18n("Archive selected files in a password-protected ZIP (not yet implemented)"));
    btnRow->addWidget(m_quarantineBtn);

    m_renameBtn = new QPushButton(
        QIcon::fromTheme(QStringLiteral("edit-rename")),
        i18n("Rename Selected"), this);
    btnRow->addWidget(m_renameBtn);

    m_closeBtn = new QPushButton(
        QIcon::fromTheme(QStringLiteral("dialog-close")),
        i18n("Close"), this);
    btnRow->addWidget(m_closeBtn);

    root->addLayout(btnRow);

    // Connections.
    connect(m_selectAllBtn,  &QPushButton::clicked, this, &CleanDialog::onSelectAll);
    connect(m_selectNoneBtn, &QPushButton::clicked, this, &CleanDialog::onSelectNone);
    connect(m_renameBtn,     &QPushButton::clicked, this, &CleanDialog::onRename);
    connect(m_closeBtn,      &QPushButton::clicked, this, &QDialog::accept);

    m_statusLabel->setText(i18n("%1 files found.", m_entries.size()));
}

void CleanDialog::populateFromModel(const ConsolidatedModel *model)
{
    m_entries.clear();
    for (int row = 0; row < model->findingCount(); ++row) {
        FileEntry e;
        e.filePath   = model->filePathAt(row);
        e.sha256     = model->sha256At(row);
        e.fileSize   = model->fileSizeAt(row);

        // Get signatures and scanners via display data.
        const QModelIndex sigIdx  = model->index(row, ConsolidatedModel::ColSignatures);
        const QModelIndex scanIdx = model->index(row, ConsolidatedModel::ColScanners);
        e.signatures = sigIdx.data(Qt::DisplayRole).toString();
        e.scanners   = scanIdx.data(Qt::DisplayRole).toString();

        // Files that already carry the _desinfected suffix are
        // pre-unchecked and excluded from renaming.
        if (e.filePath.endsWith(QLatin1String("_desinfected"))) {
            e.checked = false;
            e.renamed = true;   // prevents re-checking in the UI
        }

        m_entries.append(std::move(e));
    }
}

// ── Hardlink scanning ─────────────────────────────────────────────────────────

void CleanDialog::populateHardlinkCounts()
{
    if (m_entries.isEmpty()) return;

    // Read st_nlink directly via libc stat() for every entry.  This
    // replaces what used to be N parallel `stat(1)` subprocesses
    // (process-spawn storm on dialogs with many findings) — a single
    // syscall per file, blocking but fast enough to be unnoticed for
    // any realistic finding count.  Finding the actual alternative
    // hard-link *paths* is left to onRenameClicked, where it only
    // runs for the entries the user actually rename.
    int totalLinks = 0;
    for (auto &e : m_entries) {
        struct ::stat st {};
        if (::stat(e.filePath.toLocal8Bit().constData(), &st) == 0) {
            e.hardlinkCount = static_cast<int>(st.st_nlink);
            if (e.hardlinkCount > 1)
                ++totalLinks;
        } else {
            // File no longer reachable — leave count at default (1)
            // and move on.  This is best-effort metadata; the
            // subsequent rename will report a clean error if the
            // file is really gone.
            e.hardlinkCount = 1;
        }
    }

    auto *model = static_cast<CleanTableModel *>(m_tableModel);
    model->refreshAll();

    if (totalLinks > 0)
        m_statusLabel->setText(
            i18n("%1 files found. %2 files have hard links.",
                 m_entries.size(), totalLinks));
    else
        m_statusLabel->setText(i18n("%1 files found.", m_entries.size()));
}

QStringList CleanDialog::findHardlinksFor(const QString &filePath) const
{
    // Synchronous, lazy: only called from onRenameClicked when a
    // selected entry's hardlinkCount > 1.  Uses `find -samefile`,
    // which walks the file's parent directory looking for entries
    // pointing at the same inode.  This is the same approach the
    // old eager scan used, but invoked only for the few files the
    // user actually renames instead of for every entry up front.
    QFileInfo fi(filePath);
    const QString searchRoot = fi.absolutePath();

    QProcess proc;
    proc.start(QStringLiteral("find"),
               {searchRoot, QStringLiteral("-samefile"), filePath});
    proc.waitForFinished(10000);

    QStringList foundLinks;
    if (proc.exitCode() == 0) {
        const QStringList lines = QString::fromUtf8(
            proc.readAllStandardOutput()).split(QLatin1Char('\n'),
            Qt::SkipEmptyParts);
        for (const QString &l : lines) {
            const QString trimmed = l.trimmed();
            if (trimmed != filePath)
                foundLinks.append(trimmed);
        }
    }
    return foundLinks;
}

// ── Selection ─────────────────────────────────────────────────────────────────

void CleanDialog::onSelectAll()
{
    for (auto &e : m_entries)
        if (!e.renamed) e.checked = true;
    static_cast<CleanTableModel *>(m_tableModel)->refreshAll();
}

void CleanDialog::onSelectNone()
{
    for (auto &e : m_entries)
        e.checked = false;
    static_cast<CleanTableModel *>(m_tableModel)->refreshAll();
}

// ── Rename ────────────────────────────────────────────────────────────────────

QStringList CleanDialog::remountableMountPointsForSelection() const
{
    QSet<QString> mountPoints;

    for (const auto &e : m_entries) {
        if (!e.checked || e.renamed) continue;

        // Ask findmnt for the mount point that contains this file.
        // Use --raw so fields are separated by a single space with no padding.
        QProcess findmnt;
        findmnt.start(QStringLiteral("findmnt"),
            {QStringLiteral("-n"), QStringLiteral("--raw"),
             QStringLiteral("-o"), QStringLiteral("TARGET,FSTYPE"),
             QStringLiteral("--target"), e.filePath});
        findmnt.waitForFinished(5000);
        if (findmnt.exitCode() != 0) continue;

        const QString line = QString::fromUtf8(findmnt.readAllStandardOutput()).trimmed();
        // --raw output: "/path/to/mount ntfs" (single space separator)
        const int lastSpace = line.lastIndexOf(QLatin1Char(' '));
        if (lastSpace < 0) continue;

        const QString target = line.left(lastSpace);
        const QString fsType = line.mid(lastSpace + 1);

        // Remount every filesystem type AVRunner mounts read-only by
        // default — NTFS variants and FAT-family alike.  All of them
        // need the rw flip before rename can write the desinfected
        // suffix.  ext4/btrfs/etc. are not in this list because
        // AVRunner mounts those read-write to begin with (they belong
        // to the user, not to a forensic snapshot) — findmnt would
        // report 'rw' already and no remount is needed.
        if (fsType == QLatin1String("ntfs")
            || fsType == QLatin1String("ntfs3")
            || fsType == QLatin1String("fuseblk")
            || fsType == QLatin1String("exfat")
            || fsType == QLatin1String("vfat")) {
            qCInfo(lcClean) << "File" << e.filePath
                            << "-> mount point" << target
                            << "fstype" << fsType;
            mountPoints.insert(target);
        }
    }
    return mountPoints.values();
}

bool CleanDialog::remountRw(const QString &mountPoint)
{
    // Normal remount via the shared privileged helper.
    const MountManager::RemountOutcome r =
        MountManager::remount(mountPoint, /*writable=*/true);
    if (r.ok) {
        m_remountedRw.append(mountPoint);
        return true;
    }

    const QString mountErr = r.error;

    // Exit code 3 = busy.
    if (r.exitCode == 3
        || mountErr.contains(QLatin1String("busy"), Qt::CaseInsensitive)) {
        QString busyDetails;
        QProcess fuser;
        fuser.start(QStringLiteral("fuser"),
            {QStringLiteral("-vm"), mountPoint});
        fuser.waitForFinished(5000);
        const QString fuserOut =
            QString::fromUtf8(fuser.readAllStandardError()).trimmed();
        if (!fuserOut.isEmpty())
            busyDetails = fuserOut;

        const auto btn = KMessageBox::warningTwoActions(this,
            i18n("The partition %1 cannot be remounted because files or "
                 "directories on it are still in use.\n\n"
                 "Please close all programs and terminal windows that are "
                 "accessing this partition, then try again.\n\n%2",
                 mountPoint,
                 busyDetails.isEmpty()
                     ? i18n("(Could not determine which processes are using it.)")
                     : i18n("Processes using this partition:\n%1", busyDetails)),
            i18n("Partition Busy"),
            KGuiItem(i18n("Retry"), QStringLiteral("view-refresh")),
            KStandardGuiItem::cancel());

        if (btn == KMessageBox::PrimaryAction)
            return remountRw(mountPoint);
        return false;
    }

    // Determine the filesystem type to decide if force is available.
    QProcess findmnt;
    findmnt.start(QStringLiteral("findmnt"),
        {QStringLiteral("-n"), QStringLiteral("--raw"),
         QStringLiteral("-o"), QStringLiteral("FSTYPE"),
         mountPoint});
    findmnt.waitForFinished(5000);
    const QString fsType = QString::fromUtf8(findmnt.readAllStandardOutput()).trimmed();

    // The ntfs3 kernel driver registers as "ntfs3" when mounted with
    // -t ntfs3, but as "ntfs" when mounted with -t ntfs (depending on
    // kernel version and mount helper).  ntfs-3g (FUSE) shows as "fuseblk".
    // The force option is only safe (and only meaningful) with the
    // kernel NTFS driver.
    const bool isKernelNtfs = (fsType == QLatin1String("ntfs3")
                               || fsType == QLatin1String("ntfs"));
    const bool isFuse = (fsType == QLatin1String("fuseblk"));
    const bool isFatFamily = (fsType == QLatin1String("exfat")
                              || fsType == QLatin1String("vfat"));

    if (isFatFamily) {
        // exFAT / VFAT: the fast remount path is filesystem-agnostic
        // and works for these drivers, so reaching this point means
        // something more fundamental went wrong (corruption, hardware
        // issue, kernel module problem) — force remount has no NTFS-
        // style "ignore dirty bit" semantics here, so we don't offer it.
        QMessageBox::warning(this,
            i18n("Cannot Remount Read-Write"),
            i18n("The partition %1 (filesystem: %2) could not be remounted "
                 "read-write.\n\n"
                 "FAT-family filesystems normally remount cleanly — if this "
                 "step fails, the partition is likely damaged or the device "
                 "is failing.  Check the system journal for kernel errors "
                 "about this device before retrying.",
                 mountPoint, fsType));
        return false;
    }

    if (!isKernelNtfs && !isFuse) {
        // Unknown filesystem — don't offer force.
        QMessageBox::warning(this,
            i18n("Cannot Remount Read-Write"),
            i18n("The partition %1 (filesystem: %2) could not be remounted "
                 "read-write.\n\n"
                 "Force remount is not supported for this filesystem type.",
                 mountPoint, fsType));
        return false;
    }

    // Kernel NTFS (ntfs3/ntfs) or ntfs-3g (fuseblk): offer a force-remount
    // with warning.  The shared helper applies the driver-appropriate
    // override when called with --force (ntfs3: force; ntfs-3g:
    // remove_hiberfile), so the same consent dialog covers both.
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
             "Force remount anyway?", mountPoint),
        i18n("Dirty Filesystem"),
        KGuiItem(i18n("Force Remount")),
        KStandardGuiItem::cancel());

    if (btn != KMessageBox::PrimaryAction)
        return false;

    qCInfo(lcClean) << "Attempting force remount rw:" << mountPoint;
    QProcess forceProc;
    forceProc.start(QStringLiteral("pkexec"),
        {QStringLiteral("/usr/lib/avrunner/avrunner-ntfs-remount"),
         QStringLiteral("rw"), QStringLiteral("--force"), mountPoint});
    forceProc.waitForFinished(30000);
    if (forceProc.exitCode() == 0) {
        qCInfo(lcClean) << "Force remount rw succeeded:" << mountPoint;
        m_remountedRw.append(mountPoint);
        return true;
    }

    qCWarning(lcClean) << "Force remount rw failed:"
                       << QString::fromUtf8(forceProc.readAllStandardError());
    QMessageBox::critical(this, i18n("Remount Failed"),
        i18n("Could not remount %1 read-write even with force.\n\n%2",
             mountPoint,
             QString::fromUtf8(forceProc.readAllStandardError())));
    return false;
}

void CleanDialog::remountRo(const QString &mountPoint)
{
    const MountManager::RemountOutcome r =
        MountManager::remount(mountPoint, /*writable=*/false);
    if (!r.ok) {
        const QString err = r.error;
        if (r.exitCode == 3
            || err.contains(QLatin1String("busy"), Qt::CaseInsensitive)) {
            QString busyDetails;
            QProcess fuser;
            fuser.start(QStringLiteral("fuser"),
                {QStringLiteral("-vm"), mountPoint});
            fuser.waitForFinished(5000);
            const QString fuserOut =
                QString::fromUtf8(fuser.readAllStandardError()).trimmed();
            if (!fuserOut.isEmpty())
                busyDetails = fuserOut;

            const auto btn = KMessageBox::warningTwoActions(this,
                i18n("The partition %1 cannot be remounted read-only because "
                     "files or directories are still in use.\n\n"
                     "Please close all programs accessing this partition, "
                     "then click Retry.\n\n%2",
                     mountPoint,
                     busyDetails.isEmpty()
                         ? i18n("(Could not determine which processes are using it.)")
                         : i18n("Processes using this partition:\n%1", busyDetails)),
                i18n("Cannot Restore Read-Only"),
                KGuiItem(i18n("Retry"), QStringLiteral("view-refresh")),
                KGuiItem(i18n("Ignore"), QStringLiteral("dialog-cancel")));

            if (btn == KMessageBox::PrimaryAction)
                remountRo(mountPoint);
        }
    }
}

QString CleanDialog::renameFile(const QString &filePath)
{
    // For ADS findings (e.g. "dokument.pdf:hidden.exe"), rename the
    // parent file instead of the stream — the stream is just an
    // attachment and renaming it alone may not prevent execution.
    const QString effectivePath = PipelineContext::isAdsPath(filePath)
        ? PipelineContext::adsParentPath(filePath)
        : filePath;

    QFileInfo fi(effectivePath);
    const QString newName = fi.fileName() + QStringLiteral("_desinfected");
    const QString newPath = fi.absolutePath() + QLatin1Char('/') + newName;

    // First try unprivileged rename.
    QFile file(effectivePath);
    if (file.rename(newPath)) {
        qCInfo(lcClean) << "Renamed (unprivileged):" << effectivePath << "->" << newPath;
        return newPath;
    }

    // If that fails (e.g. uid=0 owned files on NTFS), try via
    // privileged helper (validates paths are under /tmp/avrunner-*).
    qCInfo(lcClean) << "Unprivileged rename failed, trying pkexec:" << effectivePath;
    QProcess proc;
    proc.start(QStringLiteral("pkexec"),
        {QStringLiteral("/usr/lib/avrunner/avrunner-ntfs-rename"),
         effectivePath, newPath});
    proc.waitForFinished(10000);
    if (proc.exitCode() == 0) {
        qCInfo(lcClean) << "Renamed (privileged):" << effectivePath << "->" << newPath;
        return newPath;
    }

    m_lastRenameError = QString::fromUtf8(proc.readAllStandardError()).trimmed();
    if (m_lastRenameError.isEmpty())
        m_lastRenameError = file.errorString();
    qCWarning(lcClean) << "Rename failed:" << effectivePath << "->" << m_lastRenameError;
    return {};
}

void CleanDialog::onRename()
{
    // Count selected files.
    int selectedCount = 0;
    for (const auto &e : m_entries)
        if (e.checked && !e.renamed) ++selectedCount;

    if (selectedCount == 0) {
        QMessageBox::information(this, i18n("Nothing Selected"),
            i18n("No files are selected for renaming."));
        return;
    }

    // DESINFECT_D guard: the data-exchange volume holds files the user keeps
    // deliberately (secured malware samples, exchange files).  Cleaning would
    // rename them, so warn first.  Scanning DESINFECT_D is already discouraged
    // at scan start; this catches the case where it happened anyway.
    {
        const DesinfectDStatus dd = locateDesinfectD(/*mountIfNeeded=*/false);
        const QString ddMp = dd.mountPoint.isEmpty()
            ? QString()
            : QDir(dd.mountPoint).canonicalPath();
        if (!ddMp.isEmpty()) {
            const QString base = ddMp.endsWith(QLatin1Char('/'))
                                     ? ddMp : ddMp + QLatin1Char('/');
            bool onDesinfectD = false;
            for (const auto &e : m_entries) {
                if (!e.checked || e.renamed) continue;
                const QString canon = QFileInfo(e.filePath).canonicalFilePath();
                const QString p = canon.isEmpty() ? e.filePath : canon;
                if (p == ddMp || p.startsWith(base)) {
                    onDesinfectD = true;
                    break;
                }
            }
            if (onDesinfectD
                && KMessageBox::warningTwoActions(this,
                       i18n("Some selected files are on the data-exchange "
                            "volume (DESINFECT_D).\n\n"
                            "Cleaning renames files there — this can affect "
                            "malware you deliberately secured on it, or other "
                            "files you keep for exchange.\n\n"
                            "Clean these files anyway?"),
                       i18n("Files on DESINFECT_D"),
                       KGuiItem(i18n("Clean Anyway")),
                       KStandardGuiItem::cancel())
                   != KMessageBox::PrimaryAction)
                return;
        }
    }

    // Confirm.
    if (KMessageBox::questionTwoActions(this,
            i18n("Rename %1 selected files by appending \"_desinfected\"?\n\n"
                 "Hardlinks to the same files will be renamed as well.",
                 selectedCount),
            i18n("Confirm Rename"),
            KGuiItem(i18n("Rename"), QStringLiteral("edit-rename")),
            KStandardGuiItem::cancel()) != KMessageBox::PrimaryAction)
        return;

    // Remount partitions that contain selected files (NTFS, exFAT, VFAT).
    const QStringList mountPoints = remountableMountPointsForSelection();
    qCInfo(lcClean) << "NTFS mount points for selection:" << mountPoints;
    for (const QString &mp : mountPoints) {
        if (m_remountedRw.contains(mp)) continue;  // already rw
        if (!remountRw(mp)) {
            m_statusLabel->setText(i18n("Remount failed. Rename aborted."));
            return;
        }
    }

    // Perform renames.
    m_progressBar->setRange(0, selectedCount);
    m_progressBar->setValue(0);
    m_progressBar->setVisible(true);
    m_renameBtn->setEnabled(false);

    int successCount = 0;
    int failCount = 0;
    int progress = 0;

    for (int i = 0; i < m_entries.size(); ++i) {
        auto &e = m_entries[i];
        if (!e.checked || e.renamed) continue;

        const QString oldPath = e.filePath;
        const QString newPath = renameFile(oldPath);
        if (newPath.isEmpty()) {
            ++failCount;
        } else {
            // Rename hard links pointing at the same inode.  Only
            // bother running `find -samefile` if libc's st_nlink
            // told us there's more than one link to rename — the
            // overwhelming majority of finds carries hardlinkCount=1
            // and skips this branch entirely.
            if (e.hardlinkCount > 1) {
                for (const QString &link : findHardlinksFor(oldPath))
                    renameFile(link);
            }

            e.filePath = newPath;
            e.renamed = true;
            ++successCount;

            // Update the consolidated model so the new path shows
            // everywhere and re-opening the dialog sees _desinfected.
            if (m_consolidatedModel)
                m_consolidatedModel->updateFilePath(oldPath, newPath);
        }

        ++progress;
        m_progressBar->setValue(progress);
        static_cast<CleanTableModel *>(m_tableModel)->refreshRow(i);
    }

    m_progressBar->setVisible(false);
    m_renameBtn->setEnabled(true);

    if (failCount == 0) {
        m_statusLabel->setText(
            i18n("%1 files renamed successfully.", successCount));
    } else {
        QString msg = i18n("%1 files renamed, %2 failed.", successCount, failCount);
        if (!m_lastRenameError.isEmpty())
            msg += QStringLiteral("  ") + i18n("Last error: %1", m_lastRenameError);
        m_statusLabel->setText(msg);
    }
}

} // namespace AVRunner
