// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "filemanagerlaunch.h"

#include "adsutils.h"

#include <QDesktopServices>
#include <QFileInfo>
#include <QLoggingCategory>
#include <QProcess>
#include <QStandardPaths>
#include <QUrl>

namespace AVRunner {

Q_LOGGING_CATEGORY(lcFmLaunch, "avrunner.fmlaunch")

void showInFileManager(const QString &absolutePath)
{
    if (absolutePath.isEmpty())
        return;

    // ADS and archive-member paths (carrier:stream / carrier:member) are
    // not real selectable entries on disk.  Reduce to the carrier file,
    // which is the actual object the file manager can show and select.
    QString target = absolutePath;
    QString base, stream;
    if (splitStreamPath(absolutePath, &base, &stream))
        target = base;

    // 1. Try Dolphin with --select.  This is the strongest variant —
    //    opens the containing directory and highlights the file.
    //    QProcess::startDetached returns true if the process was
    //    launched, so even if Dolphin later fails to display the
    //    path we've passed the duty to it.
    const QString dolphin = QStandardPaths::findExecutable(
        QStringLiteral("dolphin"));
    if (!dolphin.isEmpty()) {
        const bool started = QProcess::startDetached(
            dolphin,
            {QStringLiteral("--select"), target});
        if (started) {
            qCDebug(lcFmLaunch) << "Opened in Dolphin:" << target;
            return;
        }
        qCWarning(lcFmLaunch) << "dolphin --select failed for" << target;
    }

    // 2. Fallback: hand the *containing directory* to xdg-open via
    //    QDesktopServices.  We can't pass the file itself because that
    //    would launch the file's default application (a text editor, an
    //    image viewer, etc.) — which is not what the user asked for.
    const QString containing = QFileInfo(target).absolutePath();
    if (containing.isEmpty()) {
        qCWarning(lcFmLaunch) << "Cannot derive parent directory of"
                              << target;
        return;
    }
    const QUrl url = QUrl::fromLocalFile(containing);
    if (!QDesktopServices::openUrl(url)) {
        qCWarning(lcFmLaunch) << "QDesktopServices::openUrl failed for" << url;
    }
}

} // namespace AVRunner
