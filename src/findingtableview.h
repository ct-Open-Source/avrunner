// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

// Shared setup for the findings tables.  The per-scanner ResultWidget and the
// combined CombinedResultsWidget each own a QTableView that is configured
// identically — only the column widths (which depend on each model's columns)
// stay local to the widget.  Keeping the shared part here stops the two copies
// from drifting apart (e.g. the PathElideDelegate wiring or the elide mode
// being changed in one widget but not the other).

#include <QAbstractItemView>
#include <QDesktopServices>
#include <QHeaderView>
#include <QLatin1String>
#include <QString>
#include <QTableView>
#include <QUrl>

#include "pathelidedelegate.h"

namespace AVRunner {
namespace FindingTableView {

/// Apply the standard findings-table look & behaviour to @p view: whole-row
/// selection, multi-select, user-driven sorting (initially by @p fileColumn
/// ascending), alternating row colours, middle-elided text, the path-aware
/// delegate on the file column, read-only cells, a custom context menu and no
/// vertical header.  The caller sets the model and the per-model column widths
/// itself (those differ between the two tables).
inline void configure(QTableView *view, int fileColumn)
{
    view->setSelectionBehavior(QAbstractItemView::SelectRows);
    view->setSelectionMode(QAbstractItemView::ExtendedSelection);
    view->setSortingEnabled(true);
    view->setAlternatingRowColors(true);
    view->setTextElideMode(Qt::ElideMiddle);
    // The File column keeps the leading path and the full file name.
    view->setItemDelegateForColumn(fileColumn, new PathElideDelegate(view));
    view->setEditTriggers(QAbstractItemView::NoEditTriggers);
    view->setContextMenuPolicy(Qt::CustomContextMenu);
    view->verticalHeader()->setVisible(false);
    view->sortByColumn(fileColumn, Qt::AscendingOrder);
}

/// The VirusTotal lookup URL for a file hash.
[[nodiscard]] inline QString virusTotalUrl(const QString &sha256)
{
    return QStringLiteral("https://www.virustotal.com/gui/file/") + sha256;
}

/// Open the VirusTotal page for @p sha256 in the browser, unless the hash is
/// empty or the not-applicable placeholder.
inline void openVirusTotal(const QString &sha256)
{
    if (sha256.isEmpty() || sha256 == QLatin1String("n/a"))
        return;
    QDesktopServices::openUrl(QUrl(virusTotalUrl(sha256)));
}

}  // namespace FindingTableView
}  // namespace AVRunner
