// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "mountmanager.h"
#include "lifecycle_debug.h"

#include <KLocalizedString>

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFileSystemWatcher>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>
#include <QProcess>
#include <QStandardPaths>
#include <QRegularExpression>
#include <QSet>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QThread>

#include <memory>

namespace AVRunner {

// Logging category: enable with QT_LOGGING_RULES="avrunner.mount.debug=true"
Q_LOGGING_CATEGORY(lcMount, "avrunner.mount")

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Returns a process environment with LC_ALL=C so that tool output is always
/// in English regardless of the user's system locale.  Must be applied to
/// every QProcess whose stdout/stderr we parse programmatically.
static QProcessEnvironment lcAllEnv()
{
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert(QStringLiteral("LC_ALL"),      QStringLiteral("C"));
    env.insert(QStringLiteral("LANGUAGE"),    QStringLiteral("C"));
    env.insert(QStringLiteral("LC_MESSAGES"), QStringLiteral("C"));
    return env;
}

/// Start @p proc and log its command line, then wire readyRead signals so
/// every line it writes to stdout/stderr is forwarded to lcMount at Debug
/// level.  This makes the output visible in the console without any filter
/// changes, because avrunner.mount is not in the noisy-category suppression
/// list in main.cpp.
static void startAndLog(QProcess *proc,
                        const QString &program,
                        const QStringList &args)
{
    qCInfo(lcMount).noquote() << "Running:" << program << args.join(QLatin1Char(' '));
    proc->setProcessEnvironment(lcAllEnv());
    proc->start(program, args);

    // Forward stdout lines
    QObject::connect(proc, &QProcess::readyReadStandardOutput,
                     proc, [proc]{
        for (const QByteArray &line :
                proc->readAllStandardOutput().split('\n')) {
            const QByteArray trimmed = line.trimmed();
            if (!trimmed.isEmpty())
                qCInfo(lcMount) << "[out]" << trimmed.constData();
        }
    });

    // Forward stderr lines (only when not using MergedChannels)
    QObject::connect(proc, &QProcess::readyReadStandardError,
                     proc, [proc]{
        for (const QByteArray &line :
                proc->readAllStandardError().split('\n')) {
            const QByteArray trimmed = line.trimmed();
            if (!trimmed.isEmpty())
                qCInfo(lcMount) << "[err]" << trimmed.constData();
        }
    });
}

// ── WindowsPartition ──────────────────────────────────────────────────────────

static QString formatBytes(qint64 bytes)
{
    if (bytes <= 0) return QStringLiteral("?");
    constexpr qint64 KiB = 1024;
    constexpr qint64 MiB = 1024 * KiB;
    constexpr qint64 GiB = 1024 * MiB;
    constexpr qint64 TiB = 1024 * GiB;
    if (bytes >= TiB)
        return QStringLiteral("%1 TiB").arg(double(bytes) / TiB, 0, 'f', 1);
    if (bytes >= GiB)
        return QStringLiteral("%1 GiB").arg(double(bytes) / GiB, 0, 'f', 1);
    if (bytes >= MiB)
        return QStringLiteral("%1 MiB").arg(double(bytes) / MiB, 0, 'f', 0);
    return QStringLiteral("%1 KiB").arg(double(bytes) / KiB, 0, 'f', 0);
}

QString WindowsPartition::sizeString()     const { return formatBytes(sizeBytes);     }
QString WindowsPartition::diskSizeString() const { return formatBytes(diskSizeBytes); }

bool WindowsPartition::isSystemPartition() const
{
    // ── GPT type GUIDs ───────────────────────────────────────────────────
    static const QLatin1String k_efi    ("c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
    static const QLatin1String k_winRE  ("de94bba4-06d1-4d40-a16a-bfd50179d6ac");
    static const QLatin1String k_msr    ("e3c9e316-0b5c-4db8-817d-f92df00215ae");
    static const QLatin1String k_ldmMeta("5808c8aa-7e8f-42e0-85d2-e1e90434cfb3");
    static const QLatin1String k_ldmData("af9b60a0-1431-4f62-bc68-3311714a69ad");
    static const QLatin1String k_winDiag("984fec7c-aa8c-4943-b2f2-d8f4e7f99706");

    const QString guid = gptTypeGuid.toLower();
    if (guid == k_efi || guid == k_winRE || guid == k_msr ||
        guid == k_ldmMeta || guid == k_ldmData || guid == k_winDiag)
        return true;

    // ── MBR partition type bytes ─────────────────────────────────────────
    // 0x17 = Hidden NTFS, 0x27 = Hidden NTFS WinRE, 0x12 = OEM/Diagnostics
    // 0xef = EFI System Partition (MBR)
    if (guid == QLatin1String("0x17") || guid == QLatin1String("0x27")
        || guid == QLatin1String("0x12") || guid == QLatin1String("0xef"))
        return true;

    // MBR active/boot flag (0x80) — typically the small System Reserved
    // or boot partition that Windows creates at install time.
    if (partFlags.contains(QLatin1String("0x80")) && sizeBytes > 0
        && sizeBytes < 2LL * 1024 * 1024 * 1024)  // < 2 GiB
        return true;

    // ── Label heuristic ──────────────────────────────────────────────────
    const QString lbl = label.toLower();

    // Labels that always indicate a system partition (regardless of size).
    if (lbl.contains(QLatin1String("reserved"))  ||
        lbl.contains(QLatin1String("winre"))     ||
        lbl.contains(QLatin1String("desinfect_d")) ||
        lbl == QLatin1String("efi") ||
        lbl == QLatin1String("esp"))
        return true;

    // Labels that indicate a system partition only if the partition is
    // small (< 2 GiB).  Some OEMs (e.g. Medion) label their main
    // Windows partition "Boot" or their data partition "Recover".
    if (sizeBytes > 0 && sizeBytes < 2LL * 1024 * 1024 * 1024) {
        if (lbl == QLatin1String("boot") ||
            lbl.contains(QLatin1String("recovery")) ||
            lbl.contains(QLatin1String("recover")))
            return true;
    }

    return false;
}

bool WindowsPartition::isOnBootDevice() const
{
    if (diskDevice.isEmpty())
        return false;

    // Resolve the root filesystem's backing device via /proc/mounts.
    // On a live USB system this will be something like /dev/sda or /dev/loop0.
    static const QString rootDisk = []() -> QString {
        QFile mounts(QStringLiteral("/proc/mounts"));
        if (!mounts.open(QIODevice::ReadOnly | QIODevice::Text))
            return {};
        // QFile::atEnd() returns true before the first read on /proc
        // files (st_size == 0), so we must drive the loop off
        // readLine()'s own EOF signal — an empty buffer.  Using
        // atEnd() here would silently leave rootDisk empty and
        // isOnBootDevice() would never return true.
        for (;;) {
            const QByteArray raw = mounts.readLine();
            if (raw.isEmpty())
                break;
            const QString line = QString::fromLocal8Bit(raw);
            const QStringList fields = line.split(QLatin1Char(' '));
            if (fields.size() >= 2 && fields.at(1) == QLatin1String("/")) {
                QString dev = fields.at(0);
                // Handle overlay/tmpfs root (live systems with casper/squashfs).
                if (!dev.startsWith(QLatin1String("/dev/")))
                    return {};
                // Strip partition number: /dev/sda3 → /dev/sda
                while (!dev.isEmpty() && dev.back().isDigit())
                    dev.chop(1);
                // Remove trailing 'p' for nvme/mmcblk (nvme0n1p3 → nvme0n1).
                if (dev.endsWith(QLatin1Char('p'))
                    && (dev.contains(QLatin1String("nvme"))
                        || dev.contains(QLatin1String("mmcblk"))))
                    dev.chop(1);
                return dev;
            }
        }
        return {};
    }();

    return !rootDisk.isEmpty() && diskDevice == rootDisk;
}

bool WindowsPartition::isInFstab() const
{
    // Parse /etc/fstab once and cache the device paths and UUIDs.
    static const QSet<QString> fstabEntries = []() {
        QSet<QString> entries;
        QFile fstab(QStringLiteral("/etc/fstab"));
        if (!fstab.open(QIODevice::ReadOnly | QIODevice::Text))
            return entries;
        while (!fstab.atEnd()) {
            const QString line =
                QString::fromLocal8Bit(fstab.readLine()).trimmed();
            if (line.isEmpty() || line.startsWith(QLatin1Char('#')))
                continue;
            const QString src = line.section(QRegularExpression(QStringLiteral("\\s+")), 0, 0);
            if (src.startsWith(QLatin1String("/dev/"))) {
                entries.insert(src);
            } else if (src.startsWith(QLatin1String("UUID="), Qt::CaseInsensitive)) {
                entries.insert(src.mid(5).toLower());
            } else if (src.startsWith(QLatin1String("LABEL="), Qt::CaseInsensitive)) {
                entries.insert(QStringLiteral("LABEL=") + src.mid(6));
            }
        }
        return entries;
    }();

    if (fstabEntries.contains(devicePath))
        return true;
    if (!uuid.isEmpty() && fstabEntries.contains(uuid.toLower()))
        return true;
    if (!label.isEmpty() && fstabEntries.contains(QStringLiteral("LABEL=") + label))
        return true;
    return false;
}

QString WindowsPartition::richDescription() const
{
    // Build: "Label (Vendor Model · /dev/sdX3 · 238 GiB partition on 1.0 TiB disk)"
    // Any component that is empty or unknown is omitted gracefully.
    QString name = label.isEmpty() ? devicePath : label;

    QStringList details;

    // Vendor + model of the parent disk
    QString hw;
    if (!diskVendor.isEmpty()) hw = diskVendor;
    if (!diskModel.isEmpty())  hw += (hw.isEmpty() ? QString() : QLatin1String(" ")) + diskModel;
    if (!hw.isEmpty()) details << hw;

    // Device path of the partition itself
    if (!devicePath.isEmpty()) details << devicePath;

    // Size info
    QString sizes;
    if (sizeBytes > 0) sizes = sizeString();
    if (diskSizeBytes > 0 && diskSizeBytes != sizeBytes) {
        const QString dsk = diskSizeString();
        if (sizes.isEmpty())
            sizes += QStringLiteral("on ") + dsk;
        else
            sizes += QStringLiteral(" on ") + dsk + QStringLiteral(" disk");
    }
    if (!sizes.isEmpty()) details << sizes;

    if (details.isEmpty()) return name;
    return name + QStringLiteral(" (") + details.join(QStringLiteral(" · ")) + QLatin1Char(')');
}

// ── Helpers ───────────────────────────────────────────────────────────────────

static QString blkidField(const QString &device, const QString &field)
{
    QProcess p;
    p.setProcessEnvironment(lcAllEnv());
    p.start(QStringLiteral("blkid"),
            {QStringLiteral("-p"), QStringLiteral("-o"), QStringLiteral("value"),
             QStringLiteral("-s"), field, device});
    p.waitForFinished(3000);
    return QString::fromLocal8Bit(p.readAllStandardOutput()).trimmed();
}

static bool looksLikeBitLocker(const QString &devicePath)
{
    const QString type = blkidField(devicePath, QStringLiteral("TYPE"));
    if (type.isEmpty()) {
        // `blkid -p` probes the raw device, which needs root (or the disk
        // group).  Unprivileged it returns nothing, so this fallback cannot
        // correct a udev misclassification — detection then rests solely on
        // lsblk's udev-provided FSTYPE.  Log it once so a later mount failure
        // can be traced back to here.
        static bool warned = false;
        if (!warned) {
            warned = true;
            qCWarning(lcMount)
                << "Unprivileged blkid probe returned nothing for" << devicePath
                << "- BitLocker detection relies on udev/lsblk alone";
        }
        return false;
    }
    return type == QLatin1String("BitLocker");
}

// ── PartitionScanWorker ───────────────────────────────────────────────────────
// Discovers NTFS/BitLocker partitions using lsblk (sysfs-based, no D-Bus
// dependency).  This is more robust than Solid on live systems where
// D-Bus services may not be fully initialised at startup.

class PartitionScanWorker : public QObject
{
    Q_OBJECT
public:
    void scan()
    {
        QList<WindowsPartition> result;

        // ── Primary: lsblk -J with all needed fields ─────────────────────
        // Uses JSON output for robust parsing.  No Solid/D-Bus dependency.
        QProcess lsblk;
        lsblk.setProcessEnvironment(lcAllEnv());
        lsblk.start(QStringLiteral("lsblk"),
                     {QStringLiteral("-Jbno"),
                      QStringLiteral("NAME,FSTYPE,SIZE,LABEL,UUID,PARTTYPE,PARTTYPENAME,PARTFLAGS,MOUNTPOINT")});
        lsblk.waitForFinished(5000);

        const QByteArray jsonData = lsblk.readAllStandardOutput();
        const QJsonDocument doc = QJsonDocument::fromJson(jsonData);
        const QJsonArray topDevices = doc.object()
            .value(QLatin1String("blockdevices")).toArray();

        // Process one partition JSON object; parentDisk is the top-level
        // device object that holds VENDOR, MODEL and disk SIZE.
        auto processPartition = [&](const QJsonObject &dev,
                                    const QJsonObject &parentDisk) {
            const QString fstype = dev.value(QLatin1String("fstype")).toString();
            if (fstype != QLatin1String("ntfs") &&
                fstype != QLatin1String("ntfs-3g") &&
                fstype != QLatin1String("exfat") &&
                fstype != QLatin1String("vfat") &&
                fstype != QLatin1String("BitLocker"))
                return;

            const QString name = dev.value(QLatin1String("name")).toString();
            if (name.isEmpty()) return;

            // Skip loop devices (dislocker virtual block devices).
            if (name.startsWith(QLatin1String("loop")))
                return;

            WindowsPartition p;
            p.devicePath = QStringLiteral("/dev/") + name;
            p.label      = dev.value(QLatin1String("label")).toString();
            p.uuid       = dev.value(QLatin1String("uuid")).toString();
            p.fstype     = fstype;

            p.isBitLocker = (fstype == QLatin1String("BitLocker"))
                         || looksLikeBitLocker(p.devicePath);

            // Mount status (non-empty mountpoint = mounted).
            const QString mountpoint = dev.value(QLatin1String("mountpoint")).toString();
            if (!mountpoint.isEmpty()) {
                const QString ownPrefix =
                    MountManager::instanceTempDir() + QLatin1Char('/');
                if (mountpoint.startsWith(ownPrefix)) {
                    // Mounted by THIS instance — represented via our own mount
                    // state (restored by the known-merge after the scan), so
                    // not treated as an external mount here.
                    p.isMounted = false;
                } else if (mountpoint.startsWith(MountManager::runtimePrefix())) {
                    // Mounted under an avrunner path but NOT by this instance:
                    // a leftover from a previous session that startup cleanup
                    // could not release (busy).  Flag it so the GUI warns and
                    // does not offer it for mounting; keep isMounted false so no
                    // other mount-state logic changes.
                    p.staleLeftover = true;
                } else {
                    p.isMounted  = true;
                    p.mountPoint = mountpoint;
                }
            }

            // Size
            {
                bool ok = false;
                const qint64 sz = dev.value(QLatin1String("size"))
                    .toVariant().toLongLong(&ok);
                if (ok) p.sizeBytes = sz;
            }

            // Partition type
            p.gptTypeGuid = dev.value(QLatin1String("parttype")).toString().toLower();
            p.gptTypeName = dev.value(QLatin1String("parttypename")).toString();
            p.partFlags   = dev.value(QLatin1String("partflags")).toString();

            // Parent disk metadata from the top-level device object.
            if (!parentDisk.isEmpty()) {
                const QString diskName = parentDisk.value(QLatin1String("name")).toString();
                if (!diskName.isEmpty())
                    p.diskDevice = QStringLiteral("/dev/") + diskName;

                bool ok = false;
                const qint64 dsz = parentDisk.value(QLatin1String("size"))
                    .toVariant().toLongLong(&ok);
                if (ok) p.diskSizeBytes = dsz;
            }

            // Vendor/Model require a separate lsblk call (not in -n output
            // for partitions).  Only call if we have a parent disk device.
            if (!p.diskDevice.isEmpty()) {
                QProcess lsblkDisk;
                lsblkDisk.setProcessEnvironment(lcAllEnv());
                lsblkDisk.start(QStringLiteral("lsblk"),
                                {QStringLiteral("-dno"),
                                 QStringLiteral("VENDOR,MODEL"),
                                 p.diskDevice});
                lsblkDisk.waitForFinished(3000);
                const QString dout =
                    QString::fromLocal8Bit(
                        lsblkDisk.readAllStandardOutput()).trimmed();
                const QStringList dc = dout.split(QLatin1Char(' '), Qt::SkipEmptyParts);
                if (dc.size() >= 1) p.diskVendor = dc.at(0).trimmed();
                if (dc.size() >= 2)
                    p.diskModel = QStringList(dc.mid(1)).join(QLatin1Char(' ')).trimmed();
            }

            result.append(p);
        };

        // Walk top-level devices and their children (partitions).
        for (const QJsonValue &topVal : topDevices) {
            const QJsonObject topDev = topVal.toObject();
            // A top-level device could itself be NTFS (e.g. USB stick).
            processPartition(topDev, {});
            // Children are partitions of this disk.
            const QJsonArray children = topDev.value(QLatin1String("children")).toArray();
            for (const QJsonValue &childVal : children)
                processPartition(childVal.toObject(), topDev);
        }

        Q_EMIT done(result);
    }

Q_SIGNALS:
    void done(const QList<AVRunner::WindowsPartition> &partitions);
};

// ── MountManager ──────────────────────────────────────────────────────────────

MountManager::MountManager(QObject *parent) : QObject(parent)
{
    LIFECYCLE_CTOR("MountManager");
}

MountManager::~MountManager()
{
    LIFECYCLE_DTOR("MountManager");
    // Warn about any QProcess children still running — these cause the
    // "Destroyed while process still running" message and can indicate
    // that we are being torn down too early (race condition at quit).
    const auto procs = findChildren<QProcess *>();
    for (QProcess *p : procs) {
        if (p->state() != QProcess::NotRunning) {
            LIFECYCLE_MSG("MountManager",
                qPrintable(QStringLiteral("WARNING: child QProcess still running: ")
                           + p->program()));
        }
    }
}

void MountManager::scanPartitions()
{
    // Snapshot current list *before* clearing — the worker's done-lambda
    // needs it to restore runtime mount state (mountPoint, dislockerDir)
    // that Solid/blkid do not know about.
    const QList<WindowsPartition> previousPartitions = m_partitions;
    m_partitions.clear();
    Q_EMIT statusMessage(i18n("Scanning for Windows drives…"));

    auto *thread = new QThread(this);
    auto *worker = new PartitionScanWorker;
    worker->moveToThread(thread);

    connect(thread, &QThread::started,  worker, &PartitionScanWorker::scan);
    connect(worker, &PartitionScanWorker::done,
            this,   [this, thread, worker, previousPartitions](const QList<WindowsPartition> &found) {
                // Preserve runtime state (mountPoint, dislockerDir, loopDev)
                // that was set during mount and is not known to blkid/Solid.
                // Match by devicePath (stable across scans).
                QList<WindowsPartition> merged = found;
                for (WindowsPartition &p : merged) {
                    for (const WindowsPartition &known : previousPartitions) {
                        if (known.devicePath == p.devicePath && known.isMounted) {
                            p.isMounted       = true;
                            p.mountPoint      = known.mountPoint;
                            p.dislockerDir    = known.dislockerDir;
                            // Preserve metadata fetched on first scan
                            if (p.keyProtectorIds.isEmpty())
                                p.keyProtectorIds = known.keyProtectorIds;
                            break;
                        }
                    }
                }
                m_partitions = merged;
                thread->quit();
                worker->deleteLater();
                thread->deleteLater();
                Q_EMIT statusMessage(
                    i18np("Found %n partition.",
                          "Found %n partitions.",
                          m_partitions.size()));
                Q_EMIT scanFinished(m_partitions);
            });

    thread->start();
}

// Return the first current mountpoint of a block device per /proc/mounts, or
// empty if it is not mounted anywhere.  Used to refuse a second mount of a
// device (see mountPartition) — a non-journaling fs (exFAT/VFAT) mounted twice
// can be corrupted.
static QString deviceMountPoint(const QString &devicePath)
{
    QFile mounts(QStringLiteral("/proc/mounts"));
    if (!mounts.open(QIODevice::ReadOnly))
        return {};
    const QList<QByteArray> lines = mounts.readAll().split('\n');
    for (const QByteArray &line : lines) {
        const int sp1 = line.indexOf(' ');
        if (sp1 < 0)
            continue;
        if (QString::fromLocal8Bit(line.left(sp1)) != devicePath)
            continue;
        const int sp2 = line.indexOf(' ', sp1 + 1);
        if (sp2 < 0)
            continue;
        return QString::fromLocal8Bit(line.mid(sp1 + 1, sp2 - sp1 - 1));
    }
    return {};
}

void MountManager::mountPartition(const WindowsPartition &partition,
                                  const QString &recoveryKey)
{
    if (partition.isMounted) {
        Q_EMIT mountFinished(partition, true,
            i18n("%1 is already mounted at %2.", partition.devicePath, partition.mountPoint));
        return;
    }

    // Guard against a double mount: if the block device is already mounted
    // somewhere this instance does not track — typically a leftover from a
    // previous session that could not be released — do NOT mount it again.  A
    // second mount of a non-journaling filesystem (exFAT/VFAT) can corrupt it.
    // Devices avrunner itself mounted, or mounted externally, are already caught
    // by the isMounted check above; BitLocker exposes the raw device (not a
    // mount) and is unaffected.
    const QString existingMp = deviceMountPoint(partition.devicePath);
    if (!existingMp.isEmpty()) {
        if (existingMp.startsWith(instanceTempDir() + QLatin1Char('/'))) {
            // Already mounted by this instance (the passed state was just out of
            // sync) — report success rather than a spurious leftover error.
            Q_EMIT mountFinished(partition, true,
                i18n("%1 is already mounted at %2.",
                     partition.devicePath, existingMp));
        } else {
            Q_EMIT mountFinished(partition, false,
                i18n("%1 is still mounted (at %2), left over from a previous "
                     "session. Close any programs using it, then restart "
                     "AVRunner to release it.", partition.devicePath, existingMp));
        }
        return;
    }

    if (partition.isBitLocker) {
        if (partition.bitlockerClearKey) {
            // Device encryption with a clear key: dislocker reads the
            // plaintext VMK from the volume itself — no password / recovery
            // key needed.  An empty key tells the mount helper to use
            // dislocker's clear-key method.
            mountBitLockerWithDislocker(partition, QString());
            return;
        }
        if (recoveryKey.trimmed().isEmpty()) {
            // Key-protected volume with no key yet.  This happens for volumes
            // re-routed here after a misclassified plain mount (the key dialog
            // was never shown).  Don't fail outright — flag it so the GUI
            // prompts for the recovery key, exactly like the clear-key fallback.
            WindowsPartition needsKey = partition;
            needsKey.bitlockerNeedsKey = true;
            Q_EMIT mountFinished(needsKey, false,
                i18n("%1 needs a BitLocker recovery key.",
                     partition.displayName()));
            return;
        }
        // Cache the key immediately so the dialog can pre-fill it on retry,
        // regardless of whether the mount succeeds.
        if (!partition.uuid.isEmpty())
            m_keyCache[partition.uuid] = recoveryKey.trimmed();

        mountBitLockerWithDislocker(partition, recoveryKey.trimmed());
        return;
    }

    // ── Plain NTFS – mount read-only via pkexec avrunner-ntfs-mount ──────
    const QString base    = instanceTempDir()
                            + QLatin1Char('/')
                            + partitionDirName(partition);
    const QString mountDir = base + QLatin1Char('/')
        + (partition.fstype.isEmpty() ? QStringLiteral("fs") : partition.fstype);
    QDir().mkpath(mountDir);

    const bool isNtfs = partition.fstype == QLatin1String("ntfs")
                     || partition.fstype == QLatin1String("ntfs-3g");

    auto *proc = new QProcess(this);
    if (isNtfs) {
        QStringList args = {
            QStringLiteral("/usr/lib/avrunner/avrunner-ntfs-mount"),
            partition.devicePath,
            mountDir,
        };
        if (m_ntfsDriver != QLatin1String("auto"))
            args << QStringLiteral("--driver") << m_ntfsDriver;
        startAndLog(proc, QStringLiteral("pkexec"), args);
    } else {
        // exFAT / VFAT / FAT32 — read-only mount via avrunner-run-as-root.
        //
        // Charset matters here: FAT long names and exFAT names are stored
        // as UTF-16 on disk, but without an explicit option the kernel
        // converts them to its default NLS charset (often iso8859-1 or
        // ascii), so non-ASCII names — German umlauts, etc. — get mangled
        // to '?'.  The two drivers take *different* options:
        //   - vfat wants utf8=1 to present names as UTF-8.  iocharset=utf8
        //     is explicitly discouraged for FAT (the kernel warns and turns
        //     the fs case-sensitive), so we must NOT use it here.
        //   - exfat uses iocharset=utf8 (its default already, but explicit
        //     is safe) and does not understand utf8=1.
        // (utf8=1 needs CONFIG_NLS_UTF8, which is standard on c't Desinfect.)
        QString opts = QStringLiteral("ro,noatime");
        if (partition.fstype == QLatin1String("exfat"))
            opts += QStringLiteral(",iocharset=utf8");
        else  // vfat / fat / msdos
            opts += QStringLiteral(",utf8=1");

        startAndLog(proc, QStringLiteral("pkexec"), {
            QStringLiteral("/usr/lib/avrunner/avrunner-run-as-root"),
            QStringLiteral("/bin/mount"),
            QStringLiteral("-t"), partition.fstype,
            QStringLiteral("-o"), opts,
            partition.devicePath,
            mountDir,
        });
    }

    connect(proc,
            QOverload<int,QProcess::ExitStatus>::of(&QProcess::finished),
            this,
            [this, partition, proc, mountDir, base, isNtfs](int code, QProcess::ExitStatus)
    {
        const QString out =
            QString::fromLocal8Bit(proc->readAllStandardOutput()).trimmed();
        const QString err =
            QString::fromLocal8Bit(proc->readAllStandardError()).trimmed();
        proc->deleteLater();
        if (code == 0) {
            WindowsPartition mounted = partition;
            mounted.isMounted  = true;
            mounted.mountPoint = mountDir;
            for (WindowsPartition &known : m_partitions) {
                if (known.devicePath == mounted.devicePath) {
                    known = mounted;
                    break;
                }
            }
            QString msg = i18n("%1 mounted at %2.", partition.displayName(), mountDir);
            // Warn about FUSE only when the user is in "auto" mode and
            // the auto logic ended up on ntfs-3g.  When ntfs-3g is the
            // explicit choice (current default), the user already knows
            // and a warning at every mount would be noise.
            if (isNtfs
                && m_ntfsDriver == QLatin1String("auto")
                && (out.contains(QLatin1String("driver=ntfs-3g"))
                    || out.contains(QLatin1String("driver=ntfs")))
                && !out.contains(QLatin1String("driver=ntfs3"))) {
                msg += QLatin1Char('\n')
                    + i18n("Note: using FUSE-based NTFS driver (ntfs-3g). "
                           "Scanning may be slower than with the ntfs3 "
                           "kernel driver.");
            }
            Q_EMIT mountFinished(mounted, true, msg);
        } else {
            QDir(base).removeRecursively();
            // A plain NTFS mount can only fail like this if the volume is not
            // actually plain NTFS.  The most common cause is a BitLocker volume
            // that udev/lsblk (and even root blkid) classified as ntfs — a
            // suspended volume, a reconstructed "NTFS" BitLocker header, or a
            // To-Go discovery header; such a volume still shows a label, which a
            // correctly detected BitLocker volume never does.  Ask the
            // authoritative source (dislocker-metadata, privileged) whether this
            // is BitLocker, and if so re-route through dislocker instead of
            // reporting a misleading "all mount attempts failed".
            //
            // Only for the NTFS family: BitLocker is always NTFS-based, so an
            // exFAT/VFAT mount failure is never BitLocker.  Probing it is not
            // just pointless — a corrupt/dirty exFAT can make dislocker-metadata
            // misfire (exit 0/4) and get the stick mislabelled "BitLocker".
            const BitLockerMeta meta =
                isNtfs ? probeBitLockerMeta(partition) : BitLockerMeta{};
            if (meta.isBitLocker) {
                qCWarning(lcMount)
                    << "Plain mount failed but dislocker-metadata confirms"
                    << partition.devicePath << "is BitLocker (udev reported"
                    << partition.fstype << ")- re-routing to dislocker";
                WindowsPartition fixed = partition;
                fixed.isBitLocker         = true;
                fixed.bitlockerClearKey   = meta.clearKey;
                fixed.bitlockerConverting = meta.converting;
                if (fixed.keyProtectorIds.isEmpty())
                    fixed.keyProtectorIds = meta.keyProtectorIds;
                for (WindowsPartition &known : m_partitions) {
                    if (known.devicePath == fixed.devicePath) {
                        known = fixed;
                        break;
                    }
                }
                mountPartition(fixed, cachedRecoveryKey(fixed.uuid));
                return;
            }
            Q_EMIT mountFinished(partition, false, err.isEmpty() ? out : err);
        }
    });
}

// ── Key cache ─────────────────────────────────────────────────────────────────

QString MountManager::cachedRecoveryKey(const QString &uuid) const
{
    return m_keyCache.value(uuid);
}

void MountManager::clearCachedRecoveryKey(const QString &uuid)
{
    m_keyCache.remove(uuid);
}

// ── Instance identity ─────────────────────────────────────────────────────────

QString MountManager::s_instanceId;

void MountManager::setInstanceId(const QString &id) { s_instanceId = id; }
QString MountManager::instanceId() { return s_instanceId; }

QString MountManager::instanceTempDir()
{
    return runtimePrefix() + s_instanceId;
}

QString MountManager::runtimePrefix()
{
    // Prefer /run/avrunner/ (created by tmpfiles.d with mode 0755,
    // traversable by scanner daemons).  Fall back to /tmp/ if the
    // directory doesn't exist (tmpfiles.d not installed).
    static const QString prefix = []() -> QString {
        const QString runDir = QStringLiteral("/run/avrunner");
        if (QFileInfo(runDir).isDir() && QFileInfo(runDir).isWritable())
            return runDir + QStringLiteral("/");
        return QDir::tempPath() + QStringLiteral("/avrunner-");
    }();
    return prefix;
}

bool MountManager::isNtfsPath(const QString &path) const
{
    // First check: does the path match any known mounted partition?
    for (const WindowsPartition &p : m_partitions) {
        if (!p.mountPoint.isEmpty()
            && (path == p.mountPoint
                || path.startsWith(p.mountPoint + QLatin1Char('/')))) {
            return p.fstype == QLatin1String("ntfs")
                || p.fstype == QLatin1String("ntfs3")
                || p.fstype == QLatin1String("ntfs-3g")
                || p.fstype == QLatin1String("fuseblk");
        }
    }

    // Second check: for avrunner-mounted partitions whose mountPoint
    // was cleared by the lsblk scan, reconstruct the expected path
    // and check if it matches.
    const QString instDir = instanceTempDir();
    if (path.startsWith(instDir)) {
        for (const WindowsPartition &p : m_partitions) {
            const QString expected = instDir
                + QStringLiteral("/") + partitionDirName(p)
                + QStringLiteral("/ntfs");
            if (path == expected
                || path.startsWith(expected + QLatin1Char('/'))) {
                return true;  // avrunner only mounts NTFS volumes here
            }
        }
    }
    return false;
}

QString MountManager::partitionDirName(const WindowsPartition &p)
{
    // Build a filesystem-safe label from the partition's display name.
    // Replace anything that isn't alphanumeric or a hyphen with '_',
    // then combine with the bare device name (sda3, nvme0n1p2, …).
    const QString raw = p.label.isEmpty()
        ? QStringLiteral("disk")
        : p.label;
    QString safe;
    safe.reserve(raw.size());
    for (const QChar c : raw)
        safe += (c.isLetterOrNumber() || c == QLatin1Char('-'))
                ? c : QLatin1Char('_');

    // Device basename: strip leading /dev/
    const QString dev = p.devicePath.section(QLatin1Char('/'), -1);

    return QStringLiteral("avrunner-") + safe + QLatin1Char('-') + dev;
}

// ── Orphan mount detection ────────────────────────────────────────────────────
//
// When avrunner exits without unmounting (user chose "leave mounted" or the
// process was killed) the temp directories under /tmp/avrunner-<instanceId>/
// remain.  On the next start we scan /tmp/ for any avrunner-* directories
// whose instance ID differs from ours — those belong to a dead instance and
// ── Leftover mount cleanup ────────────────────────────────────────────────────
//
// On startup we check /proc/mounts for any entries whose mount point is
// under /run/avrunner-* or /tmp/avrunner-*.  If found, a single pkexec
// call to avrunner-cleanup handles everything: umount NTFS layers,
// losetup -d loop devices, umount dislocker FUSE layers, remove
// leftover directories.

bool MountManager::hasLeftoverMounts()
{
    const QString prefix1 = QStringLiteral("/run/avrunner/");
    const QString prefix2 = QDir::tempPath() + QStringLiteral("/avrunner-");
    QFile mounts(QStringLiteral("/proc/mounts"));
    if (!mounts.open(QIODevice::ReadOnly))
        return false;
    const QList<QByteArray> lines = mounts.readAll().split('\n');
    for (const QByteArray &line : lines) {
        const int sp1 = line.indexOf(' ');
        if (sp1 < 0) continue;
        const int sp2 = line.indexOf(' ', sp1 + 1);
        if (sp2 < 0) continue;
        const QString mp = QString::fromLocal8Bit(line.mid(sp1 + 1, sp2 - sp1 - 1));
        if (mp.startsWith(prefix1) || mp.startsWith(prefix2)) {
            qCInfo(lcMount) << "hasLeftoverMounts: found" << mp;
            return true;
        }
    }
    return false;
}

MountManager::RemountOutcome
MountManager::remount(const QString &mountPoint, bool writable, bool force)
{
    RemountOutcome out;
    qCInfo(lcMount) << "Remounting" << (writable ? "rw:" : "ro:") << mountPoint
                    << (force && writable ? "(force)" : "");

    QStringList args = {QStringLiteral("/usr/lib/avrunner/avrunner-ntfs-remount"),
                        writable ? QStringLiteral("rw") : QStringLiteral("ro")};
    if (writable && force)
        args << QStringLiteral("--force");
    args << mountPoint;

    QProcess proc;
    proc.start(QStringLiteral("pkexec"), args);
    proc.waitForFinished(30000);

    out.exitCode = proc.exitCode();
    out.error    = QString::fromUtf8(proc.readAllStandardError());
    out.ok       = (proc.exitStatus() == QProcess::NormalExit && out.exitCode == 0);

    if (out.ok)
        qCInfo(lcMount) << "Remount" << (writable ? "rw" : "ro")
                        << "succeeded:" << mountPoint;
    else
        qCWarning(lcMount) << "Remount" << (writable ? "rw" : "ro")
                           << "failed (exit" << out.exitCode << "):" << out.error;
    return out;
}

bool MountManager::cleanupLeftoverMounts()
{
    static const QStringList k_pkexecCandidates = {
        QStringLiteral("/usr/bin/pkexec"),
        QStringLiteral("/usr/sbin/pkexec"),
        QStringLiteral("/bin/pkexec"),
    };
    QString pkexecBin;
    for (const QString &c : k_pkexecCandidates)
        if (QFileInfo::exists(c)) { pkexecBin = c; break; }
    if (pkexecBin.isEmpty()) {
        qCWarning(lcMount) << "cleanupLeftoverMounts: pkexec not found";
        return false;
    }

    qCInfo(lcMount) << "cleanupLeftoverMounts: running avrunner-cleanup via pkexec";
    QProcess proc;
    proc.start(pkexecBin, {
        QStringLiteral("/usr/lib/avrunner/avrunner-cleanup"),
        QStringLiteral("--skip"),
        s_instanceId,
    });
    proc.waitForFinished(20000);
    const int exitCode = proc.exitCode();
    if (exitCode != 0) {
        qCWarning(lcMount) << "cleanupLeftoverMounts: exit" << exitCode
                           << QString::fromLocal8Bit(proc.readAllStandardError()).trimmed();
    }
    return exitCode == 0;
}

// ── Stale temp directory cleanup ─────────────────────────────────────────────
//
// After mounts have been cleaned up, empty avrunner-* directories may remain
// in /tmp.  Their ntfs/ sub-directory is typically root-owned (created by
// the mount helper), so unprivileged removal fails.  In that case we fall
// back to the avrunner-cleanup script which runs as root via pkexec and
// does rm -rf on all foreign avrunner-* directories.

// True if @p dir itself, or anything under it, is still a mount point.  Guards
// the recursive directory removal below from ever descending into a
// still-mounted volume and deleting the user's files (e.g. a leftover exFAT
// stick) — the same data-loss class as the /boot/efi incident.  The privileged
// avrunner-cleanup script carries an equivalent guard.
static bool pathHasMountUnder(const QString &dir)
{
    QFile mounts(QStringLiteral("/proc/mounts"));
    if (!mounts.open(QIODevice::ReadOnly))
        return false;
    const QString prefix = dir + QLatin1Char('/');
    const QList<QByteArray> lines = mounts.readAll().split('\n');
    for (const QByteArray &line : lines) {
        const int sp1 = line.indexOf(' ');
        if (sp1 < 0) continue;
        const int sp2 = line.indexOf(' ', sp1 + 1);
        if (sp2 < 0) continue;
        const QString mp = QString::fromLocal8Bit(line.mid(sp1 + 1, sp2 - sp1 - 1));
        if (mp == dir || mp.startsWith(prefix))
            return true;
    }
    return false;
}

void MountManager::cleanupStaleTempDirs()
{
    const QString ownId = s_instanceId;
    bool needElevation = false;

    // Search both locations — /run/avrunner/ (new layout: instance dirs
    // as subdirectories) and /tmp/ (old layout: avrunner-<id> at top level).
    struct SearchSpec {
        QString dir;
        QString pattern;
    };
    const QList<SearchSpec> specs = {
        { QStringLiteral("/run/avrunner"), QStringLiteral("*") },
        { QDir::tempPath(),               QStringLiteral("avrunner-*") },
    };

    for (const SearchSpec &spec : specs) {
        const QDir dir(spec.dir);
        if (!dir.exists()) continue;

        const QStringList entries = dir.entryList(
            { spec.pattern }, QDir::Dirs | QDir::NoDotAndDotDot);

        for (const QString &name : entries) {
            // Skip our own instance (name may or may not have "avrunner-" prefix).
            if (name == ownId || name == (QStringLiteral("avrunner-") + ownId))
                continue;

            const QString fullPath = dir.absoluteFilePath(name);

            // Never recurse-delete a leftover dir that still has a filesystem
            // mounted under it — removeRecursively() would descend into the
            // mounted volume and delete the user's files (a leftover exFAT
            // stick is world-writable, so even this unprivileged path could do
            // it).  Defer to avrunner-cleanup, which unmounts first.
            if (pathHasMountUnder(fullPath)) {
                qCWarning(lcMount) << "cleanupStaleTempDirs:" << fullPath
                                   << "still has a mount under it — not removing"
                                      " (deferring to avrunner-cleanup)";
                needElevation = true;
                continue;
            }

            // Try unprivileged removal first.
            QDir d(fullPath);
            if (d.removeRecursively()) {
                qCInfo(lcMount) << "cleanupStaleTempDirs: removed" << fullPath;
            } else {
                qCInfo(lcMount) << "cleanupStaleTempDirs: cannot remove"
                                << fullPath << "as user — will retry elevated";
                needElevation = true;
            }
        }
    }

    if (needElevation) {
        // The avrunner-cleanup script does rm -rf /tmp/avrunner-* as root.
        // --skip protects the running instance's directory.
        qCInfo(lcMount) << "cleanupStaleTempDirs: invoking avrunner-cleanup"
                           " for root-owned leftovers";
        cleanupLeftoverMounts();
    }

    // Remove leftover avrunner-meta-* files (BitLocker key protector IDs).
    // These are user-owned and can always be removed without elevation.
    for (const SearchSpec &spec : specs) {
        const QDir metaDir(spec.dir);
        if (!metaDir.exists()) continue;
        const QStringList metaFiles = metaDir.entryList(
            { QStringLiteral("avrunner-meta-*") }, QDir::Files);
        for (const QString &name : metaFiles) {
            const QString path = metaDir.absoluteFilePath(name);
            if (QFile::remove(path))
                qCInfo(lcMount) << "cleanupStaleTempDirs: removed meta file" << path;
        }
    }
}

MountManager::BitLockerMeta
MountManager::probeBitLockerMeta(const WindowsPartition &partition)
{
    BitLockerMeta meta;

    // Locate pkexec
    static const QStringList k_pkexecCandidates = {
        QStringLiteral("/usr/bin/pkexec"),
        QStringLiteral("/usr/sbin/pkexec"),
        QStringLiteral("/bin/pkexec"),
    };
    QString pkexecBin;
    for (const QString &c : k_pkexecCandidates)
        if (QFileInfo::exists(c)) { pkexecBin = c; break; }
    if (pkexecBin.isEmpty()) return meta;

    // Write output to a temp file (pkexec does not forward stdout)
    const QString outFile = QDir::tempPath()
        + QStringLiteral("/avrunner-meta-")
        + QString(partition.uuid)
              .remove(QLatin1Char('{'))
              .remove(QLatin1Char('}'))
              .left(8);

    QProcess proc;
    proc.start(pkexecBin, {
        QStringLiteral("/usr/lib/avrunner/avrunner-bitlocker-metadata"),
        partition.devicePath,
        outFile,
    });
    if (!proc.waitForFinished(10000)) {
        qCWarning(lcMount) << "avrunner-bitlocker-metadata timed out for"
                           << partition.devicePath;
        proc.kill();
        QFile::remove(outFile);
        return meta;
    }

    const int exitCode = proc.exitCode();
    // dislocker-metadata succeeds (0) or reports "no recovery protector" (4)
    // only on a real BitLocker volume; it fails (3) on plain NTFS because there
    // are no FVE metadata to read.  This is the authoritative discriminator —
    // more reliable than any blkid signature, which BitLocker deliberately
    // reconstructs as "NTFS" and which reads as ntfs once the volume is
    // suspended/decrypted.
    meta.isBitLocker = (exitCode == 0 || exitCode == 4);
    const QString errOut =
        QString::fromLocal8Bit(proc.readAllStandardError()).trimmed();
    qCInfo(lcMount) << "avrunner-bitlocker-metadata exit" << exitCode
                    << "device:" << partition.devicePath;
    if (!errOut.isEmpty())
        qCWarning(lcMount) << "avrunner-bitlocker-metadata stderr:" << errOut;

    QFile f(outFile);
    if (f.open(QIODevice::ReadOnly)) {
        for (const QString &line :
             QString::fromLocal8Bit(f.readAll()).split(QLatin1Char('\n'),
                                                       Qt::SkipEmptyParts)) {
            const QString t = line.trimmed();
            if (t.startsWith(QLatin1String("CLEARKEY:")))
                meta.clearKey = (t.mid(9).trimmed() == QLatin1String("yes"));
            else if (t.startsWith(QLatin1String("CONVERTING:")))
                meta.converting = (t.mid(11).trimmed() == QLatin1String("yes"));
            else if (!t.isEmpty())
                meta.keyProtectorIds.append(t);
        }
        f.close();
    }
    // Always remove the temp file — it contains sensitive metadata.
    QFile::remove(outFile);

    qCInfo(lcMount) << "BitLocker meta for" << partition.devicePath
                    << "- clearKey:" << meta.clearKey
                    << "converting:" << meta.converting
                    << "protectors:" << meta.keyProtectorIds.size()
                    << "(exit" << exitCode << ")";
    return meta;
}

QStringList MountManager::fetchKeyProtectorIds(const WindowsPartition &partition)
{
    return probeBitLockerMeta(partition).keyProtectorIds;
}

// ── BitLocker via dislocker ───────────────────────────────────────────────────
//
// Flow:
//   1. Create temp directories for the FUSE and NTFS mountpoints.
//   2. Create /tmp/avrunner-<instanceId>/avrunner-<label>-<dev>/dislocker
//      and /tmp/avrunner-<instanceId>/avrunner-<label>-<dev>/ntfs
//   3. Run: dislocker -V <dev> -f <keyfile> -- <dislocker-dir>
//   4. On success: mount -o loop,ro <dislocker-dir>/dislocker-file <ntfs-dir>
//   5. Store dislockerDir (plain path) in partition.dislockerDir.
//      The loop device is discovered at unmount time via losetup --list.
//
// Requires: dislocker (apt: dislocker), ntfs-3g (for the loop mount).
// Alternative: cryptsetup >= 2.3 supports "cryptsetup bitlkOpen".
//
// The recovery key is NEVER passed on the command line to avoid leaking it
// via /proc/<pid>/cmdline.

void MountManager::mountBitLockerWithDislocker(const WindowsPartition &partition,
                                               const QString &recoveryKey)
{
    Q_EMIT statusMessage(i18n("Unlocking %1 with dislocker…", partition.displayName()));

    // ── Step 1: create temp directories ──────────────────────────────────
    // /tmp/avrunner-<instanceId>/avrunner-<label>-<dev>/dislocker
    // /tmp/avrunner-<instanceId>/avrunner-<label>-<dev>/ntfs
    const QString base = instanceTempDir()
        + QStringLiteral("/") + partitionDirName(partition);

    const QString dislockerDir = base + QStringLiteral("/dislocker");
    const QString ntfsDir      = base + QStringLiteral("/ntfs");

    QDir().mkpath(dislockerDir);
    QDir().mkpath(ntfsDir);

    // ── Step 3: locate pkexec ─────────────────────────────────────────────
    static const QStringList k_pkexecCandidates = {
        QStringLiteral("/usr/bin/pkexec"),
        QStringLiteral("/usr/sbin/pkexec"),
        QStringLiteral("/bin/pkexec"),
    };
    QString pkexecBin;
    for (const QString &c : k_pkexecCandidates) {
        if (QFileInfo::exists(c)) { pkexecBin = c; break; }
    }
    if (pkexecBin.isEmpty()) {
        QDir(dislockerDir).removeRecursively();
        QDir(ntfsDir).removeRecursively();
        Q_EMIT mountFinished(partition, false,
            i18n("pkexec not found. Install the 'pkexec' package "
               "and copy packaging/de.ct.avrunner.policy to "
               "/usr/share/polkit-1/actions/."));
        return;
    }

    // ── Step 4: locate dislocker binary ──────────────────────────────────
    // pkexec requires an absolute path that matches one of the exec.path
    // annotations in the Polkit policy.  Try common install locations in
    // order; prefer dislocker-fuse (the FUSE front-end) over the legacy
    // dislocker binary.
    static const QStringList k_dislockerCandidates = {
        QStringLiteral("/usr/bin/dislocker-fuse"),
        QStringLiteral("/usr/sbin/dislocker-fuse"),
        QStringLiteral("/usr/bin/dislocker"),
        QStringLiteral("/usr/sbin/dislocker"),
    };

    QString dislockerBin;
    for (const QString &candidate : k_dislockerCandidates) {
        if (QFileInfo::exists(candidate)) {
            dislockerBin = candidate;
            break;
        }
    }

    if (dislockerBin.isEmpty()) {
        QDir(dislockerDir).removeRecursively();
        QDir(ntfsDir).removeRecursively();
        Q_EMIT mountFinished(partition, false,
            i18n("dislocker not found. Install the 'dislocker' package."));
        return;
    }

    qCInfo(lcMount) << "Using pkexec:" << pkexecBin
                    << "dislocker:" << dislockerBin;

    // ── Step 4: run dislocker via pkexec with log file ────────────────────
    // pkexec does not forward the child's stdout/stderr to the calling
    // process reliably (allow_gui is deprecated and ignored on many systems).
    // Workaround: pass a log file path to dislocker via -l; dislocker writes
    // its diagnostic output there.  We watch the file with QFileSystemWatcher
    // and forward new content to qCInfo(lcMount) and statusMessage in real
    // time.  The log file lives in the same temp directory as the mount
    // points and is cleaned up together with them.
    const QString logPath = base + QStringLiteral("/dislocker.log");

    // Pre-create the log file so QFileSystemWatcher can open it immediately.
    { QFile f(logPath); (void)f.open(QIODevice::WriteOnly); }

    auto *watcher = new QFileSystemWatcher(this);
    watcher->addPath(logPath);
    auto logPos = std::make_shared<qint64>(0);

    // Lambda: read new content from the log file since the last read.
    auto readLog = [logPath, logPos, this]() {
        QFile f(logPath);
        if (!f.open(QIODevice::ReadOnly)) return;
        f.seek(*logPos);
        const QByteArray data = f.readAll();
        *logPos = f.pos();
        for (const QByteArray &line : data.split('\n')) {
            const QByteArray t = line.trimmed();
            if (!t.isEmpty()) {
                qCInfo(lcMount) << "[dislocker]" << t.constData();
                Q_EMIT statusMessage(
                    i18n("dislocker: %1", QString::fromLocal8Bit(t)));
            }
        }
    };
    connect(watcher, &QFileSystemWatcher::fileChanged,
            this, [readLog](const QString &) { readLog(); });

    // ── Step 5: invoke the mount helper via a single pkexec ────────────
    // avrunner-bitlocker-mount runs dislocker, losetup and mount in one
    // root process — the user sees exactly ONE authentication dialog.
    //
    // The loop device is deliberately left for the root helper to allocate via
    // `losetup --find --show` (atomic find-and-attach).  We do NOT probe
    // `losetup -f` here: it is unprivileged (returns nothing without the disk
    // group), and — crucially — `-f` only reports the next free device without
    // reserving it.  With several drives mounted back to back, two calls could
    // hand out the same /dev/loopN before the first attach became visible, so
    // the second helper hit "device busy" (exit 4).  That produced the
    // order-dependent "one drive mounts, another fails" reports.  Passing an
    // empty loopDev makes the (root) helper pick and attach a free device in
    // one race-free step.
    const QString loopDev;   // empty -> helper allocates race-free under root

    auto *mountProc = new QProcess(this);
    QStringList blArgs = {
        QStringLiteral("/usr/lib/avrunner/avrunner-bitlocker-mount"),
        partition.devicePath,
        recoveryKey,
        dislockerDir,
        loopDev,
        ntfsDir,
        logPath,
    };
    if (m_ntfsDriver != QLatin1String("auto"))
        blArgs << QStringLiteral("--driver") << m_ntfsDriver;
    startAndLog(mountProc, pkexecBin, blArgs);

    connect(mountProc,
            QOverload<int,QProcess::ExitStatus>::of(&QProcess::finished),
            this,
            [this, partition, mountProc, watcher,
             dislockerDir, ntfsDir, base, logPath, readLog, loopDev]
            (int code, QProcess::ExitStatus)
    {
        // Drain any remaining log output written by the helper, then clean up.
        readLog();
        watcher->deleteLater();
        mountProc->deleteLater();

        if (code != 0) {
            // Read the log for a descriptive error
            const QString err = [&logPath]() -> QString {
                QFile f(logPath);
                if (!f.open(QIODevice::ReadOnly)) return {};
                return QString::fromLocal8Bit(f.readAll()).trimmed();
            }();
            QDir(base).removeRecursively();
            // Only dislocker's own clear-key step (exit 3) is a failure that
            // entering a recovery key could fix.  If a clear-key volume gets
            // past dislocker and fails later (losetup = 4, NTFS = 5), clear
            // the clear-key flag so MainWindow shows a normal error instead of
            // a misleading "enter your recovery key" prompt.
            WindowsPartition failed = partition;
            if (code != 3)
                failed.bitlockerClearKey = false;
            const QString detail =
                code == 6
                    ? i18n("the decrypted volume uses a filesystem avrunner "
                           "cannot mount")
                    : (err.isEmpty() ? i18n("exit code %1", code) : err);
            Q_EMIT mountFinished(failed, false,
                i18n("BitLocker mount failed for %1: %2",
                     partition.displayName(), detail));
            return;
        }

        // ── Success ──────────────────────────────────────────────────────
        WindowsPartition mounted = partition;
        mounted.isMounted    = true;
        mounted.mountPoint   = ntfsDir;
        mounted.dislockerDir = dislockerDir;  // plain path — loopDev discovered at unmount time

        // Update m_partitions so the next scan (for the Unmount dialog)
        // finds isMounted=true without needing to re-scan from scratch.
        for (WindowsPartition &known : m_partitions) {
            if (known.devicePath == mounted.devicePath) {
                known = mounted;
                break;
            }
        }

        Q_EMIT mountFinished(mounted, true,
            i18n("Mounted %1 (BitLocker) at %2.", partition.displayName(), ntfsDir));
    });
}

// ── Unmount ───────────────────────────────────────────────────────────────────

void MountManager::unmountPartition(const WindowsPartition &partition)
{
    if (!partition.isMounted || partition.mountPoint.isEmpty()) {
        Q_EMIT unmountFinished(partition, false,
            i18n("%1 is not mounted.", partition.displayName()));
        return;
    }

    // Safety check: never unmount partitions that avrunner didn't mount.
    if (!partition.mountPoint.startsWith(MountManager::runtimePrefix())) {
        Q_EMIT unmountFinished(partition, false,
            i18n("%1 is not an avrunner mount (mounted at %2).", partition.displayName(), partition.mountPoint));
        return;
    }

    Q_EMIT statusMessage(i18n("Unmounting %1…", partition.displayName()));

    if (partition.isBitLocker) {
        unmountBitLocker(partition);
        return;
    }

    // Privileged umount + temp-directory cleanup via partition-umount
    // helper (works for NTFS, exFAT and VFAT alike — umount(8) does
    // not need a filesystem-type argument).
    auto *proc = new QProcess(this);
    startAndLog(proc, QStringLiteral("pkexec"), {
        QStringLiteral("/usr/lib/avrunner/avrunner-partition-umount"),
        partition.mountPoint,
    });

    connect(proc,
            QOverload<int,QProcess::ExitStatus>::of(&QProcess::finished),
            this,
            [this, partition, proc](int code, QProcess::ExitStatus) {
        const QString err =
            QString::fromLocal8Bit(proc->readAllStandardError()).trimmed();
        const QString out =
            QString::fromLocal8Bit(proc->readAllStandardOutput()).trimmed();
        proc->deleteLater();

        // Exit code 3 = mountpoint is busy.
        if (code == 3) {
            qCWarning(lcMount) << "Unmount busy:" << partition.mountPoint;
            const QString fuserOut = runFuser(partition.mountPoint);
            const QList<qint64> pids = runFuserPids(partition.mountPoint);
            Q_EMIT unmountBusy(partition, partition.mountPoint, fuserOut, pids);
            return;
        }

        if (code == 0) {
            for (WindowsPartition &known : m_partitions) {
                if (known.devicePath == partition.devicePath) {
                    known.isMounted  = false;
                    known.mountPoint.clear();
                    break;
                }
            }
        }
        Q_EMIT unmountFinished(partition, code == 0,
            code == 0
                ? i18n("Unmounted %1.", partition.displayName())
                : (err.isEmpty() ? out : err));
    });
}

void MountManager::unmountBitLocker(const WindowsPartition &partition)
{
    // Locate pkexec
    static const QStringList k_pkexecCandidates = {
        QStringLiteral("/usr/bin/pkexec"),
        QStringLiteral("/usr/sbin/pkexec"),
        QStringLiteral("/bin/pkexec"),
    };
    QString pkexecBin;
    for (const QString &c : k_pkexecCandidates)
        if (QFileInfo::exists(c)) { pkexecBin = c; break; }
    if (pkexecBin.isEmpty()) pkexecBin = QStringLiteral("pkexec");

    // partition.dislockerDir is now the plain dislocker directory path.
    // loopDev is passed empty — the helper script discovers it via losetup.
    const QString dislockerDir = partition.dislockerDir;

    // Single pkexec call → one authentication dialog for the whole sequence.
    auto *proc = new QProcess(this);
    startAndLog(proc, pkexecBin, {
        QStringLiteral("/usr/lib/avrunner/avrunner-bitlocker-umount"),
        partition.mountPoint,
        QString(),       // loopDev — helper discovers it from mountPoint
        dislockerDir,
    });

    connect(proc,
            QOverload<int,QProcess::ExitStatus>::of(&QProcess::finished),
            this,
            [this, partition, proc, dislockerDir](int code, QProcess::ExitStatus)
    {
        proc->deleteLater();

        // Exit code 3 = NTFS mountpoint is busy.
        // Don't clean up directories — user needs to close blockers first.
        if (code == 3) {
            qCWarning(lcMount) << "BitLocker unmount busy:" << partition.mountPoint;
            const QString fuserOut = runFuser(partition.mountPoint);
            const QList<qint64> pids = runFuserPids(partition.mountPoint);
            Q_EMIT unmountBusy(partition, partition.mountPoint, fuserOut, pids);
            return;
        }

        // Remove the partition subdirectory tree regardless of exit code.
        // partitionDir = parent of dislockerDir
        const QString partitionDir = QFileInfo(dislockerDir).dir().absolutePath();
        QDir(partitionDir).removeRecursively();

        if (!partition.uuid.isEmpty())
            m_keyCache.remove(partition.uuid);

        if (code == 0) {
            for (WindowsPartition &known : m_partitions) {
                if (known.devicePath == partition.devicePath) {
                    known.isMounted    = false;
                    known.mountPoint.clear();
                    known.dislockerDir.clear();
                    break;
                }
            }
        }

        // The helper uses "|| true" for each step so exit code 0 is the
        // normal case even if individual umounts had minor errors.
        Q_EMIT unmountFinished(partition, code == 0,
            code == 0
                ? i18n("Unmounted %1 (BitLocker).", partition.displayName())
                : i18n("Unmount of %1 may be incomplete (exit code %2).", partition.displayName(), code));
    });
}

// Legacy stub kept for ABI compatibility – no longer called.
void MountManager::lockBitLockerDevice(const WindowsPartition &partition)
{
    Q_UNUSED(partition)
}

// ── fuser helper ─────────────────────────────────────────────────────────────

QString MountManager::runFuser(const QString &mountPoint) const
{
    QProcess fuser;
    fuser.start(QStringLiteral("fuser"), {QStringLiteral("-vm"), mountPoint});
    fuser.waitForFinished(5000);
    return QString::fromLocal8Bit(fuser.readAllStandardError()).trimmed();
}

QList<qint64> MountManager::runFuserPids(const QString &mountPoint) const
{
    // 'fuser -m <path>' writes a whitespace-separated list of PIDs to
    // stdout (no header, no decorations).  Without -v we don't need to
    // parse a table — just split on whitespace and toLongLong each.
    QProcess fuser;
    fuser.start(QStringLiteral("fuser"),
                {QStringLiteral("-m"), mountPoint});
    fuser.waitForFinished(5000);
    const QString out = QString::fromLocal8Bit(fuser.readAllStandardOutput())
                            .trimmed();

    QList<qint64> pids;
    const auto parts = out.split(QRegularExpression(QStringLiteral("\\s+")),
                                 Qt::SkipEmptyParts);
    for (const QString &part : parts) {
        bool ok = false;
        const qint64 pid = part.toLongLong(&ok);
        if (ok && pid > 0)
            pids.append(pid);
    }
    return pids;
}

} // namespace AVRunner

#include "mountmanager.moc"
