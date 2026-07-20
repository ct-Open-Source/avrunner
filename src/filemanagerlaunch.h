// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QString>

namespace AVRunner {

/**
 * @brief Open the system file manager with a given path selected.
 *
 * Tries Dolphin first via `dolphin --select <path>` since avrunner
 * targets desinfect (a KDE-based live system) — Dolphin opens the
 * containing directory with the named file highlighted.
 *
 * Fallback: if Dolphin is not available or the call fails, opens
 * the containing directory via QDesktopServices::openUrl, which
 * uses xdg-open under the hood.  The file is not highlighted in
 * the fallback but the right directory is shown.
 *
 * Silent on success.  On total failure (no file manager available
 * at all), the function does nothing — the caller can fall back to
 * other behaviour like copying the path to the clipboard.
 *
 * The path must be absolute.  Non-existing paths are passed through
 * unchanged — Dolphin / xdg-open will then show whatever they
 * choose to show (typically the parent directory of the missing
 * file, or an error dialog).  We don't pre-check existence here
 * because TOCTOU race conditions would make a check meaningless,
 * and surfacing the file manager's own error gives the user more
 * actionable information than a generic 'file gone' from us.
 */
void showInFileManager(const QString &absolutePath);

} // namespace AVRunner
