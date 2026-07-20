// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QObject>
#include <QString>
#include <QUrl>

class KFilePlacesModel;

namespace AVRunner {

class WindowsPartition;

/**
 * @brief Adds and removes Dolphin/KIO "Places" sidebar entries for the
 *        partitions avrunner mounts.
 *
 * The KDE Frameworks KFilePlacesModel persists entries in
 * ~/.local/share/user-places.xbel and shares them across every KIO-aware
 * application (Dolphin, Kate file dialogs, Gwenview, …).  We add one entry
 * per successfully-mounted partition so users can browse the mount in
 * Dolphin with one click, and remove it again on unmount so the sidebar
 * doesn't accumulate stale entries.
 *
 * The display name is the partition's avrunner-side display name (the same
 * one shown in the avrunner UI), so users see consistent labels in both
 * places.  All entries are tagged with a single icon to make them visually
 * identifiable in the sidebar — KDE Frameworks does not allow adding a
 * custom "avrunner" section header to the places panel, so we lean on the
 * shared icon for recognition instead.
 *
 * Startup cleanup: a previous avrunner session that didn't unmount
 * cleanly (crash, kill, or "Quit, leave drives mounted writable") leaves
 * its entries behind in the shared user-places.xbel.  On construction we
 * sweep them out — mirroring the leftover-mount cleanup in main.cpp — by
 * matching their URL against the avrunner runtime prefixes
 * (file:///run/avrunner/ or file:///tmp/avrunner-).  This runs before the
 * current session adds any entries of its own, so it only ever removes
 * stale ones.  We deliberately do *not* pass appName to
 * KFilePlacesModel::addPlace, because that parameter doubles as an "only
 * visible in this application" filter — passing "avrunner" there would hide
 * the entry from Dolphin, which is the opposite of what we want; the URL
 * prefix is what identifies our entries instead.
 *
 * Usage:
 *   PlacesIntegration places;
 *   connect(&mountManager, &MountManager::mountFinished,
 *           &places, &PlacesIntegration::onMountFinished);
 *   connect(&mountManager, &MountManager::unmountFinished,
 *           &places, &PlacesIntegration::onUnmountFinished);
 */
class PlacesIntegration : public QObject
{
    Q_OBJECT

public:
    explicit PlacesIntegration(QObject *parent = nullptr);
    ~PlacesIntegration() override;

public Q_SLOTS:
    /// Called when MountManager finishes a mount attempt.  On success,
    /// adds a "Places" sidebar entry for the partition.  Silent no-op on
    /// failure or if the mount point is empty.
    void onMountFinished(const AVRunner::WindowsPartition &partition,
                         bool success, const QString &message);

    /// Called when MountManager finishes an unmount attempt.  On success,
    /// removes the matching "Places" sidebar entry, if any.  Silent
    /// no-op on failure.
    void onUnmountFinished(const AVRunner::WindowsPartition &partition,
                           bool success, const QString &message);

private:
    /// Locate the model index of the place pointing at @p mountUrl.
    /// Returns invalid index if not present.
    int findPlaceRow(const QUrl &mountUrl) const;

    /// Remove leftover avrunner mount entries left in the shared Places list
    /// by a previous session that didn't unmount cleanly (crash, kill, or
    /// "Quit, leave drives mounted writable").  Called once from the
    /// constructor, before this session adds any entries of its own, so it
    /// only ever removes stale ones.
    void removeStalePlaces();

    /// True if @p url points at an avrunner mount, i.e. a local-file URL
    /// under a runtime prefix (/run/avrunner/ or /tmp/avrunner-).  This is
    /// how we recognise entries we created ourselves for stale cleanup.
    static bool isAvrunnerMountUrl(const QUrl &url);

    /// Icon name used for all avrunner mount entries.  Defined in one
    /// place so visual identity stays consistent.
    static QString iconName();

    KFilePlacesModel *m_model { nullptr };
};

} // namespace AVRunner
