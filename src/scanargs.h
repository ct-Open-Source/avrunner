// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QString>
#include <QStringList>

#include <algorithm>

namespace AVRunner {

/// Combine a scanner profile's scan arguments with the scan target path(s).
///
/// Two modes, chosen by whether any argument contains the literal token
/// "{target}":
///
///   * No "{target}" → classic behaviour: the (trimmed, non-empty) target
///     paths are appended to the end of the argument list.  Every scanner
///     that takes its path positionally (clamscan, …) relies on this.
///
///   * Contains "{target}" → each argument carrying the token is emitted once
///     per target with the token replaced by that path; all other arguments
///     pass through unchanged, and the targets are NOT additionally appended.
///     This is for scanners whose path must be the value of a flag (THOR's
///     "--path=<p>"), so option flags that sit after the path flag (e.g.
///     --max_file_size) are no longer mistaken for the path itself.
///
/// Empty / whitespace-only targets are dropped in both modes.
inline QStringList composeScanArgs(const QStringList &profileArgs,
                                   const QStringList &targets)
{
    QStringList cleanTargets;
    for (const QString &t : targets) {
        const QString trimmed = t.trimmed();
        if (!trimmed.isEmpty())
            cleanTargets << trimmed;
    }

    const bool hasPlaceholder = std::any_of(
        profileArgs.cbegin(), profileArgs.cend(),
        [](const QString &a) { return a.contains(QStringLiteral("{target}")); });

    if (!hasPlaceholder) {
        QStringList out = profileArgs;
        out << cleanTargets;
        return out;
    }

    QStringList out;
    for (const QString &arg : profileArgs) {
        if (arg.contains(QStringLiteral("{target}"))) {
            for (const QString &t : cleanTargets) {
                QString a = arg;
                a.replace(QStringLiteral("{target}"), t);
                out << a;
            }
        } else {
            out << arg;
        }
    }
    return out;
}

} // namespace AVRunner
