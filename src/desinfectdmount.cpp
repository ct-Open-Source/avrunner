// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "desinfectdmount.h"

#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>
#include <QProcess>

#include <functional>
#include <unistd.h>

namespace AVRunner {

Q_LOGGING_CATEGORY(lcDesinfectD, "avrunner.desinfectd")

DesinfectDStatus locateDesinfectD(bool mountIfNeeded)
{
    DesinfectDStatus status;

    QProcess lsblk;
    lsblk.start(QStringLiteral("lsblk"),
        {QStringLiteral("-J"), QStringLiteral("-o"),
         QStringLiteral("NAME,LABEL,MOUNTPOINT")});
    if (!lsblk.waitForFinished(5000)) {
        qCWarning(lcDesinfectD) << "lsblk timed out";
        return status;
    }

    const QJsonDocument doc =
        QJsonDocument::fromJson(lsblk.readAllStandardOutput());
    const QJsonArray devices =
        doc.object().value(QLatin1String("blockdevices")).toArray();

    // Recursive search — DESINFECT_D may appear at the top level or as
    // a child of a parent device (it's typically a partition under a
    // USB disk).  Returns as soon as the label is found; sets
    // status.partitionExists in any case.
    QString devNameToMount;
    std::function<void(const QJsonArray &)> walk = [&](const QJsonArray &arr) {
        for (const QJsonValue &v : arr) {
            if (status.partitionExists) return; // already found
            const QJsonObject dev = v.toObject();
            if (dev.value(QLatin1String("label")).toString()
                == QLatin1String("DESINFECT_D")) {
                status.partitionExists = true;
                status.mountPoint =
                    dev.value(QLatin1String("mountpoint")).toString();
                if (status.mountPoint.isEmpty()) {
                    devNameToMount = dev.value(QLatin1String("name")).toString();
                }
                return;
            }
            const QJsonArray children =
                dev.value(QLatin1String("children")).toArray();
            if (!children.isEmpty())
                walk(children);
        }
    };
    walk(devices);

    if (!status.partitionExists) {
        qCInfo(lcDesinfectD) << "DESINFECT_D partition not found";
        return status;
    }

    if (!status.mountPoint.isEmpty()) {
        qCInfo(lcDesinfectD) << "DESINFECT_D already mounted at"
                             << status.mountPoint;
        return status;
    }

    if (!mountIfNeeded) {
        qCInfo(lcDesinfectD)
            << "DESINFECT_D found but not mounted, mountIfNeeded=false";
        return status;
    }

    // Mount via pkexec + avrunner-run-as-root.  The avrunner Polkit
    // rule grants this without a user prompt for active sessions.
    const QString devPath = QStringLiteral("/dev/") + devNameToMount;
    const QString target = QDir::tempPath() + QStringLiteral("/avrunner-desinfect-d");
    if (!QDir().mkpath(target)) {
        qCWarning(lcDesinfectD) << "could not create mount point" << target;
        return status;
    }

    const QString mountOpts = QStringLiteral("noatime,uid=%1,gid=%2")
        .arg(getuid()).arg(getgid());

    qCInfo(lcDesinfectD) << "mounting" << devPath << "at" << target;
    QProcess mount;
    mount.start(QStringLiteral("pkexec"), {
        QStringLiteral("/usr/lib/avrunner/avrunner-run-as-root"),
        QStringLiteral("/bin/mount"),
        QStringLiteral("-t"), QStringLiteral("vfat"),
        QStringLiteral("-o"), mountOpts,
        devPath, target});
    if (!mount.waitForFinished(15000)) {
        qCWarning(lcDesinfectD) << "mount timed out, killing process";
        mount.kill();
        mount.waitForFinished(3000);
        return status;
    }
    if (mount.exitCode() != 0) {
        qCWarning(lcDesinfectD) << "mount failed:"
            << QString::fromLocal8Bit(mount.readAllStandardError()).trimmed();
        return status;
    }

    status.mountPoint = target;
    qCInfo(lcDesinfectD) << "DESINFECT_D mounted at" << status.mountPoint;
    return status;
}

} // namespace AVRunner
