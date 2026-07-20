// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QString>

QT_FORWARD_DECLARE_CLASS(QMenu)
QT_FORWARD_DECLARE_CLASS(QWidget)

namespace AVRunner {

/**
 * @brief Append user-configured "Open With" actions for a file to a menu.
 *
 * Reads the desktop IDs listed in `[FileActions] Applications` from the
 * application config (a conservative default list is used when the key
 * is absent), resolves each via KService and — for those actually
 * installed — appends an "Open With" submenu whose entries launch the
 * application with @p absolutePath as argument.
 * KIO::ApplicationLauncherJob performs the %f/%F/%u/%U substitution per
 * the desktop-entry spec, so the call site never builds an argv.
 *
 * Applications that are configured but not installed are silently
 * skipped.  If none of the configured applications is installed, no
 * submenu is added at all.
 *
 * Language-neutral by design: the visible application names and icons
 * come from the applications' own .desktop files (localised Name[xx]
 * entries), not from avrunner's own translation catalog.  The only
 * avrunner-owned string here is the submenu title.
 *
 * Note: the configured tools should be *inspection*-oriented (terminal,
 * hex editor, text editor), not default MIME handlers — the files in
 * these tables are suspected malware and must not be rendered/executed
 * by association.
 *
 * @param menu          Menu to append to (no-op if null).
 * @param absolutePath  Absolute path of the file to act on.
 * @param parent        Widget used as parent for any informational dialog
 *                      (e.g. when an ADS is too large to open).  May be null.
 */
void addFileActions(QMenu *menu, const QString &absolutePath,
                    QWidget *parent = nullptr);

} // namespace AVRunner
