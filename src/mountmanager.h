// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QList>
#include <QMap>
#include <QObject>
#include <QString>

namespace AVRunner {

/**
 * @brief Represents a detected Windows/NTFS partition.
 */
struct WindowsPartition {
    QString devicePath;          ///< e.g. /dev/sda3
    QString label;               ///< Volume label (may be empty)
    QString uuid;                ///< Partition UUID from blkid
    QString fstype;              ///< Filesystem type: ntfs, exfat, vfat, BitLocker
    QString mountPoint;          ///< Non-empty if already mounted
    QString dislockerDir;        ///< Temp dir used by dislocker (BitLocker only)
    qint64  sizeBytes { 0 };     ///< Partition size in bytes (0 if unknown)
    bool    isBitLocker { false };
    bool    isMounted   { false };

    /// True when the device is mounted under an avrunner path that does NOT
    /// belong to this running instance — a leftover from a previous session
    /// that startup cleanup could not release (it was busy).  isMounted stays
    /// false (so no other mount-state logic is affected); the GUI uses this
    /// only to warn about it and to not offer it for mounting (a second mount
    /// of a non-journaling filesystem can corrupt it).
    bool    staleLeftover { false };

    /// True if the BitLocker volume carries a plaintext VMK ("clear key" —
    /// typical of Windows device encryption that has not yet escrowed a
    /// recovery key).  Such volumes mount with dislocker's clear-key method,
    /// no password / recovery key required.  Set by probeBitLockerMeta().
    bool    bitlockerClearKey { false };

    /// True while BitLocker conversion (encryption/decryption) is still running
    /// on this volume — it has an active Encrypt-On-Write region, so dislocker
    /// cannot yet present a valid NTFS filesystem and a mount will fail.  Set
    /// by probeBitLockerMeta().
    bool    bitlockerConverting { false };

    /// Set by mountPartition() when a key-protected BitLocker volume reached the
    /// mount path without a recovery key (e.g. after being re-routed from a
    /// misclassified-as-NTFS plain mount).  Signals onMountFinished() to prompt
    /// for the key instead of reporting a bare failure.
    bool    bitlockerNeedsKey { false };

    /// Recovery Password Key Protector Identifiers from dislocker-metadata.
    QStringList keyProtectorIds;

    /// GPT partition type GUID, e.g.
    /// "de94bba4-06d1-4d40-a16a-bfd50179d6ac" (WinRE).
    /// For MBR partitions this is the type byte, e.g. "0x7", "0x27".
    QString gptTypeGuid;

    /// Human-readable GPT type name from lsblk PARTTYPENAME.
    QString gptTypeName;

    /// Partition flags from lsblk PARTFLAGS (hex string).
    /// MBR: "0x80" = active/boot flag.
    QString partFlags;

    /// True if the GPT type identifies this as a recovery/system partition.
    [[nodiscard]] bool isSystemPartition() const;

    /// True if this partition is on the same physical disk as the running
    /// system's root filesystem (i.e. the boot USB stick).
    [[nodiscard]] bool isOnBootDevice() const;

    /// True if this partition is referenced in /etc/fstab (system mount).
    [[nodiscard]] bool isInFstab() const;

    // Parent disk metadata (filled during scan via lsblk)
    QString diskDevice;
    QString diskVendor;
    QString diskModel;
    qint64  diskSizeBytes { 0 };

    /// Human-readable display name: label if set, else devicePath.
    [[nodiscard]] QString displayName() const {
        if (!label.isEmpty())
            return label;
        // For partitions without a volume label (e.g. WinRE, EFI),
        // use the GPT type name if available.
        if (!gptTypeName.isEmpty())
            return gptTypeName;
        return devicePath;
    }

    /// Name for the KDE Places entry.  Like displayName(), but when there
    /// is no volume label it *leads* with the device path — which users
    /// can cross-reference against avrunner's own target list — instead of
    /// the generic GPT type name, and appends the type only as a hint when
    /// present.  So an unlabelled data partition reads
    /// "/dev/nvme0n1p3 (Microsoft basic data)" rather than just
    /// "Microsoft basic data" (which gives no mapping when several such
    /// partitions exist), while EFI/WinRE still carry their description.
    [[nodiscard]] QString placesName() const {
        if (!label.isEmpty())
            return label;
        if (!gptTypeName.isEmpty())
            return QStringLiteral("%1 (%2)").arg(devicePath, gptTypeName);
        return devicePath;
    }

    [[nodiscard]] QString richDescription() const;
    [[nodiscard]] QString sizeString() const;
    [[nodiscard]] QString diskSizeString() const;
};

class MountManager : public QObject
{
    Q_OBJECT

public:
    explicit MountManager(QObject *parent = nullptr);
    ~MountManager() override;

    /**
     * @brief Set the instance ID for this run.
     * Used to name the runtime directory: /run/avrunner- (or /tmp/avrunner-)<instanceId>/
     */
    static void setInstanceId(const QString &id);
    [[nodiscard]] static QString instanceId();

    /**
     * @brief Build the base runtime directory path for this instance.
     * Format: /run/avrunner-<instanceId> (or /tmp/avrunner-<instanceId>
     * if /run is not writable).
     */
    [[nodiscard]] static QString instanceTempDir();

    /**
     * @brief Runtime directory prefix for startsWith() checks.
     * Returns "/run/avrunner-" or "/tmp/avrunner-" depending on
     * which location is in use.
     */
    [[nodiscard]] static QString runtimePrefix();

    /// Set the preferred NTFS driver: "auto" (default), "ntfs3", "ntfs-3g".
    void setNtfsDriver(const QString &driver) { m_ntfsDriver = driver; }
    [[nodiscard]] QString ntfsDriver() const { return m_ntfsDriver; }

    /**
     * @brief Check whether a scan target path is on an NTFS volume
     * mounted by avrunner.  Checks against the actual partition list,
     * not path heuristics.
     */
    [[nodiscard]] bool isNtfsPath(const QString &path) const;

    /**
     * @brief Build a partition-specific subdirectory name.
     * Format: avrunner-<sanitisedLabel>-<dev>
     */
    [[nodiscard]] static QString partitionDirName(const WindowsPartition &p);

    /// Scan for NTFS partitions.  Emits scanFinished() when done.
    void scanPartitions();

    /**
     * @brief Mount a single partition read-only.
     * For BitLocker partitions @p recoveryKey must be provided.
     * Emits mountFinished() on completion.
     */
    void mountPartition(const WindowsPartition &partition,
                        const QString &recoveryKey = {});

    /**
     * @brief Unmount a single partition.
     * Emits unmountFinished() on completion.
     */
    void unmountPartition(const WindowsPartition &partition);

    /**
     * @brief Outcome of a synchronous remount via avrunner-ntfs-remount.
     */
    struct RemountOutcome {
        bool    ok       { false };  ///< true if the helper exited 0
        int     exitCode { -1 };     ///< helper exit code (3 = busy,
                                     ///< 4 = NTFS dirty, rw needs --force)
        QString error;               ///< helper stderr
    };

    /**
     * @brief Synchronously remount a mount point read-write or read-only.
     *
     * Runs the privileged avrunner-ntfs-remount helper (the same one used by
     * the clean dialog and by "Quit, leave drives writable") and blocks until
     * it finishes.  This is a plain helper invocation with no UI — callers
     * handle any error reporting/retry themselves.
     *
     * @param force  when remounting writable, pass --force to override the
     *               NTFS dirty bit (Windows fast startup / hibernation).  Only
     *               use after the user has consented: forcing can corrupt
     *               pending Windows writes.  A writable remount without force
     *               returns exitCode 4 for a dirty kernel-NTFS volume.
     */
    [[nodiscard]] static RemountOutcome remount(const QString &mountPoint,
                                                bool writable,
                                                bool force = false);

    /**
     * @brief Check whether /proc/mounts contains any leftover avrunner
     * mount points under /tmp/avrunner-*.
     */
    [[nodiscard]] static bool hasLeftoverMounts();

    /**
     * @brief Clean up all leftover avrunner mounts via a single pkexec call
     * to avrunner-cleanup.  Returns true if the script exited with 0.
     */
    static bool cleanupLeftoverMounts();

    /**
     * @brief Remove empty avrunner-* temp directories from /tmp.
     * Must be called AFTER cleanupLeftoverMounts() so that mount points
     * have been released first.  Skips the current instance's directory.
     */
    static void cleanupStaleTempDirs();

    /// Combined BitLocker metadata read from a volume in one probe.
    struct BitLockerMeta {
        QStringList keyProtectorIds;   ///< Recovery Password protector GUIDs
        bool        clearKey { false };///< volume carries a plaintext VMK
        bool        converting { false };///< conversion (EOW) still in progress
        bool        isBitLocker { false };///< dislocker-metadata found FVE metadata
                                          ///< (true even with no recovery protector)
    };

    /// Probe a BitLocker volume's metadata (clear-key state + recovery-password
    /// protector GUIDs) via the privileged dislocker-metadata helper.
    [[nodiscard]] static BitLockerMeta probeBitLockerMeta(
        const WindowsPartition &partition);

    [[nodiscard]] static QStringList fetchKeyProtectorIds(
        const WindowsPartition &partition);

    [[nodiscard]] QList<WindowsPartition> partitions() const { return m_partitions; }
    [[nodiscard]] QString cachedRecoveryKey(const QString &uuid) const;
    void clearCachedRecoveryKey(const QString &uuid);

Q_SIGNALS:
    void scanFinished(const QList<AVRunner::WindowsPartition> &found);
    void mountFinished(const AVRunner::WindowsPartition &partition,
                       bool success, const QString &message);
    void unmountFinished(const AVRunner::WindowsPartition &partition,
                         bool success, const QString &message);
    void unmountBusy(const AVRunner::WindowsPartition &partition,
                     const QString &mountPoint,
                     const QString &fuserOutput,
                     const QList<qint64> &pids);
    void statusMessage(const QString &message);

private:
    void mountBitLockerWithDislocker(const WindowsPartition &partition,
                                     const QString &recoveryKey);
    void unmountBitLocker(const WindowsPartition &partition);
    void lockBitLockerDevice(const WindowsPartition &partition);
    QString runFuser(const QString &mountPoint) const;
    QList<qint64> runFuserPids(const QString &mountPoint) const;

    QList<WindowsPartition> m_partitions;
    QMap<QString, QString>  m_keyCache;
    QString                 m_ntfsDriver { QStringLiteral("auto") };

    static QString s_instanceId;
};

} // namespace AVRunner
