// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "fileactions.h"

#include "adsutils.h"

#include <QAction>
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QIcon>
#include <QLocale>
#include <QMenu>
#include <QPointer>
#include <QTemporaryDir>
#include <QTimer>
#include <QUrl>

#include <KApplicationTrader>
#include <KConfigGroup>
#include <KLocalizedString>
#include <KMessageBox>
#include <KService>
#include <KSharedConfig>

#include <KIO/ApplicationLauncherJob>

namespace AVRunner {

namespace {

// Conservative default: inspection-oriented tools that do not render or
// execute the file.  AVCompanion (de.ct.AVCompanion) is a guided
// terminal positioned at the file/directory; Okteta is a hex editor;
// Kate a plain-text editor.  Deliberately no MIME default handler —
// the files in these tables are suspected malware.
QStringList configuredApplications()
{
    KConfigGroup grp =
        KSharedConfig::openConfig()->group(QStringLiteral("FileActions"));
    return grp.readEntry("Applications", QStringList{
        QStringLiteral("de.ct.AVCompanion"),
        QStringLiteral("io.github.horsicq.detect-it-easy"),
        QStringLiteral("org.kde.ark"),
        QStringLiteral("org.kde.okteta"),
        QStringLiteral("org.kde.kate"),
        QStringLiteral("org.kde.krusader"),
    });
}

// Resolve a configured desktop ID to an installed service, or null.
// Tries the bare desktop name first and the full storage id as a
// fallback, which covers reverse-DNS ids such as "de.ct.AVCompanion".
KService::Ptr resolveService(const QString &id)
{
    KService::Ptr service = KService::serviceByDesktopName(id);
    if (!service) {
        const QString storageId = id + QStringLiteral(".desktop");
        service = KService::serviceByStorageId(storageId);
    }
    return service;
}

// Make a stream name safe to use as a filename component.
QString sanitiseComponent(const QString &s)
{
    QString out = s;
    for (QChar &c : out) {
        if (!(c.isLetterOrNumber() || c == QLatin1Char('.')
              || c == QLatin1Char('-') || c == QLatin1Char('_')))
            c = QLatin1Char('_');
    }
    return out;
}

// Resolve the path an "open with" action should actually operate on.
//
// * Plain file            → returned unchanged.
// * NTFS ADS              → its bytes are written to a per-session scratch
//                           file (0600, never executable) and that path is
//                           returned, because the carrier:stream path is
//                           not a real openable file (streams_interface=xattr).
// * Archive member / etc. → empty string (cannot be materialised).
//
// When the result is empty for a reason worth telling the user about (an
// ADS that exceeds the size cap, or a read/write failure), *errorOut is
// set to a localized message; for silent cases it is left empty.
//
// The scratch directory is removed when avrunner exits.
QString materialiseForOpen(const QString &path, QString *errorOut)
{
    if (errorOut)
        errorOut->clear();

    QString base, stream;
    if (!splitStreamPath(path, &base, &stream))
        return path;

    const qint64 size = adsStreamSize(base, stream);
    if (size < 0) {
        // Not an xattr-backed ADS.  The colon may be part of a real
        // filename (rare on Linux, impossible on NTFS) — open it directly
        // if it exists; otherwise it is an archive member / unreachable
        // (no message: the menu entry was not offered for those anyway).
        if (QFileInfo::exists(path))
            return path;
        return {};
    }

    // Suspected malware: the xattr read goes entirely through memory, so
    // cap it.  Tell the user rather than failing silently.
    constexpr qint64 kMaxAdsBytes = 256LL * 1024 * 1024;
    if (size > kMaxAdsBytes) {
        if (errorOut) {
            *errorOut = i18n(
                "This alternate data stream is too large to open here "
                "(%1; the limit is %2).",
                QLocale().formattedDataSize(size),
                QLocale().formattedDataSize(kMaxAdsBytes));
        }
        return {};
    }

    const auto data = readAdsStream(base, stream, kMaxAdsBytes);
    if (!data) {
        if (errorOut)
            *errorOut = i18n("This alternate data stream could not be read.");
        return {};
    }

    static QTemporaryDir scratch(
        QDir::tempPath() + QStringLiteral("/avrunner-ads-XXXXXX"));
    if (!scratch.isValid()) {
        if (errorOut)
            *errorOut = i18n("A temporary file for the data stream could "
                             "not be created.");
        return {};
    }

    static int seq = 0;
    const QString name = QStringLiteral("%1-%2_%3")
        .arg(++seq)
        .arg(QFileInfo(base).fileName())
        .arg(sanitiseComponent(stream));
    const QString outPath = scratch.filePath(name);

    QFile out(outPath);
    if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (errorOut)
            *errorOut = i18n("A temporary file for the data stream could "
                             "not be created.");
        return {};
    }
    out.write(*data);
    out.close();
    // Owner read/write only, never executable — this is suspected-malware
    // content extracted from a stream.
    out.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    return outPath;
}

} // namespace

void addFileActions(QMenu *menu, const QString &absolutePath, QWidget *parent)
{
    if (!menu || absolutePath.isEmpty())
        return;

    // A carrier:stream / carrier:member path only opens if it is a real,
    // xattr-backed ADS we can materialise.  An archive member (or stream
    // on a filesystem without the xattr mapping) cannot be extracted here,
    // so offer nothing rather than a dead action.
    QString base, stream;
    if (splitStreamPath(absolutePath, &base, &stream)
        && !adsStreamExists(base, stream)
        && !QFileInfo::exists(absolutePath))
        return;

    // The containing directory's default handler (usually Dolphin) is
    // already offered separately as "Show in File Manager"; skip it here
    // so it does not appear twice.
    KService::Ptr fileManager =
        KApplicationTrader::preferredService(QStringLiteral("inode/directory"));

    QMenu *sub = nullptr;
    const QStringList ids = configuredApplications();
    for (const QString &id : ids) {
        KService::Ptr service = resolveService(id);
        if (!service)
            continue;   // not installed → omit from the menu
        if (fileManager && service->storageId() == fileManager->storageId())
            continue;   // already present as "Show in File Manager"

        if (!sub) {
            sub = menu->addMenu(QIcon::fromTheme(QStringLiteral("system-run")),
                                i18n("Open With"));
            sub->setToolTipsVisible(true);
        }

        // Visible label carries a short, language-neutral hint from the
        // application's own .desktop (GenericName, e.g. "Hex Editor");
        // the longer Comment becomes the tooltip.  Not everyone can map a
        // bare application name to its function.
        const QString generic = service->genericName();
        QString label = service->name();
        if (!generic.isEmpty() && generic != label) {
            label = i18nc("%1 = application name, %2 = what it is",
                          "%1 — %2", service->name(), generic);
        }

        QAction *act = sub->addAction(QIcon::fromTheme(service->icon()), label);
        const QString comment = service->comment();
        act->setToolTip(comment.isEmpty() ? generic : comment);

        QObject::connect(act, &QAction::triggered, act,
                         [service, absolutePath, parent]() {
            // Materialise an ADS to a temp file on demand (plain files
            // pass through unchanged); then launch.  ApplicationLauncherJob
            // substitutes the file into the service's Exec line (%f/%u …)
            // and auto-deletes on finish.
            QString error;
            const QString openPath = materialiseForOpen(absolutePath, &error);
            if (!openPath.isEmpty()) {
                auto *job = new KIO::ApplicationLauncherJob(service);
                job->setUrls({ QUrl::fromLocalFile(openPath) });
                job->start();
                return;
            }
            if (error.isEmpty())
                return;   // silent case (nothing useful to say)

            // Defer so the menu has fully closed before the modal appears.
            const QPointer<QWidget> p(parent);
            QObject *ctx = parent ? static_cast<QObject *>(parent) : qApp;
            QTimer::singleShot(0, ctx, [p, error]() {
                KMessageBox::information(p, error,
                    i18nc("@title:window", "Cannot Open Data Stream"));
            });
        });
    }
}

} // namespace AVRunner
