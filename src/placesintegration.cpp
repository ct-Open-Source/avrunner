// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "placesintegration.h"

#include "mountmanager.h"   // for AVRunner::WindowsPartition

#include <KFilePlacesModel>

#include <QCoreApplication>
#include <QLoggingCategory>
#include <QModelIndex>

#include <utility>   // std::as_const

namespace AVRunner {

Q_LOGGING_CATEGORY(lcPlaces, "avrunner.places")

PlacesIntegration::PlacesIntegration(QObject *parent)
    : QObject(parent)
    , m_model(new KFilePlacesModel(this))
{
    // Sweep out entries left behind by a previous session that didn't
    // unmount cleanly.  Runs before this session adds any of its own.
    removeStalePlaces();
}

PlacesIntegration::~PlacesIntegration() = default;

QString PlacesIntegration::iconName()
{
    // Distinctive icon shared by all avrunner mounts.  Picked from the
    // freedesktop icon naming spec so it works on every theme:
    // drive-removable-media-usb-pendrive evokes the typical scan target
    // (USB stick or attached drive being investigated for malware).
    // If the theme doesn't carry that specific name, KIconLoader falls
    // back to drive-removable-media, then to a generic drive icon.
    return QStringLiteral("drive-removable-media-usb-pendrive");
}

void PlacesIntegration::onMountFinished(const WindowsPartition &partition,
                                        bool success,
                                        const QString &message)
{
    Q_UNUSED(message)
    if (!success || partition.mountPoint.isEmpty())
        return;

    const QUrl url = QUrl::fromLocalFile(partition.mountPoint);

    // De-duplicate: if avrunner mounts the same partition twice in one
    // session (or if a stale entry from a previous run is still around),
    // don't add a second row pointing at the same path.
    if (findPlaceRow(url) >= 0) {
        qCDebug(lcPlaces) << "Place already present for" << url;
        return;
    }

    qCInfo(lcPlaces).noquote()
        << "Adding Places entry:" << partition.placesName()
        << "->" << partition.mountPoint;
    // appName must be empty here — KFilePlacesModel treats it as an
    // 'only visible in this application' filter when it matches
    // QCoreApplication::applicationName(), and an avrunner-only entry
    // is the opposite of what we want.  Identifying avrunner-created
    // entries for future crash recovery would have to lean on the
    // file:///run/avrunner/ or file:///tmp/avrunner- URL prefix
    // instead — equally robust, and doesn't double-up on the
    // appName parameter.
    m_model->addPlace(partition.placesName(),
                      url,
                      iconName());
}

void PlacesIntegration::onUnmountFinished(const WindowsPartition &partition,
                                          bool success,
                                          const QString &message)
{
    Q_UNUSED(message)
    if (!success)
        return;
    if (partition.mountPoint.isEmpty()) {
        // After a successful unmount the WindowsPartition often still
        // carries the mountPoint it had before — but in case it doesn't,
        // we can't do anything useful here.
        return;
    }

    const QUrl url = QUrl::fromLocalFile(partition.mountPoint);
    const int row = findPlaceRow(url);
    if (row < 0) {
        qCDebug(lcPlaces) << "No Places entry to remove for" << url;
        return;
    }

    const QModelIndex idx = m_model->index(row, 0);
    qCInfo(lcPlaces).noquote()
        << "Removing Places entry for" << partition.mountPoint;
    m_model->removePlace(idx);
}

int PlacesIntegration::findPlaceRow(const QUrl &mountUrl) const
{
    // KFilePlacesModel mixes places, devices, remote bookmarks, search
    // entries and so on into one flat list.  We only ever match against
    // places we created ourselves — identified by exact URL equality.
    // Devices have their own URL convention (often empty until set up),
    // so this filter implicitly excludes them.
    for (int row = 0; row < m_model->rowCount(); ++row) {
        const QModelIndex idx = m_model->index(row, 0);
        if (m_model->isDevice(idx))
            continue;
        const QUrl rowUrl = idx.data(KFilePlacesModel::UrlRole).toUrl();
        if (rowUrl == mountUrl)
            return row;
    }
    return -1;
}

bool PlacesIntegration::isAvrunnerMountUrl(const QUrl &url)
{
    if (!url.isLocalFile())
        return false;
    const QString path = url.toLocalFile();
    // Both runtime layouts: /run/avrunner/<instance>/… (preferred) and the
    // /tmp/avrunner-<instance>/… fallback.  These are the same prefixes the
    // leftover-mount cleanup in MountManager keys on, kept in sync by hand
    // (MountManager::runtimePrefix() resolves to one of them at runtime).
    return path.startsWith(QStringLiteral("/run/avrunner/"))
        || path.startsWith(QStringLiteral("/tmp/avrunner-"));
}

void PlacesIntegration::removeStalePlaces()
{
    // Collect first, remove second: removePlace() shifts the rows beneath
    // it, so we gather the stale URLs in one read-only pass and then delete
    // each by a fresh lookup (findPlaceRow re-scans, so it stays correct as
    // rows shift underneath us).
    QList<QUrl> stale;
    for (int row = 0; row < m_model->rowCount(); ++row) {
        const QModelIndex idx = m_model->index(row, 0);
        if (m_model->isDevice(idx))
            continue;
        const QUrl rowUrl = idx.data(KFilePlacesModel::UrlRole).toUrl();
        if (isAvrunnerMountUrl(rowUrl))
            stale.append(rowUrl);
    }

    for (const QUrl &url : std::as_const(stale)) {
        const int row = findPlaceRow(url);
        if (row < 0)
            continue;
        qCInfo(lcPlaces).noquote()
            << "Removing stale Places entry from a previous session:"
            << url.toLocalFile();
        m_model->removePlace(m_model->index(row, 0));
    }

    if (!stale.isEmpty())
        qCInfo(lcPlaces) << "Removed" << stale.size()
                         << "stale avrunner Places entries at startup";
}

} // namespace AVRunner
