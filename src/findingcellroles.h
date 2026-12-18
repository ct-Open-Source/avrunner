// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QColor>
#include <QFont>
#include <QLocale>
#include <QString>
#include <QVariant>

#ifdef AVRUNNER_NO_KI18N
// Minimal i18n shim for unit tests built with -DAVRUNNER_NO_KI18N, matching
// the one the model .cpp files used to carry individually.  A header that
// several NO_KI18N translation units include must provide it here (and the
// including .cpp must NOT also define it, to avoid a redefinition).
static inline QString i18n(const char *text)
{
    return QString::fromUtf8(text);
}
static inline QString i18n(const char *text, const QString &a1)
{
    return QString::fromUtf8(text).arg(a1);
}
#else
#include <KLocalizedString>
#endif

/**
 * @brief Shared cell presentation for the three finding table models.
 *
 * ResultModel (scanner tabs), ConsolidatedModel (overview) and
 * SkippedModel (skipped list) have the same File / Size / Hash columns
 * and historically each open-coded the *identical* role values for the
 * Size and Hash cells — the link colour, the monospace hash font, the
 * right alignment, the "… Bytes" tooltip and the "SHA-256 … VirusTotal"
 * tooltip.  That copy-paste drifts (a tooltip fixed in one model but not
 * the others is exactly how this surfaced), so the genuinely-identical
 * pieces live here, once.
 *
 * Deliberately NOT centralised, because the three models really differ
 * there: the File column's path prettifying, the DisplayRole text, the
 * empty-hash placeholder, and the row/colour-by-type foreground rules.
 * Those stay in each model.
 */
namespace AVRunner {
namespace FindingCellRoles {

/// True for a SHA-256 string that is a real, computed hash (not pending,
/// not the "n/a" unreadable marker).
[[nodiscard]] inline bool hashIsReal(const QString &sha256)
{
    return !sha256.isEmpty() && sha256 != QLatin1String("n/a");
}

/// The link colour used for a populated SHA-256 cell (the visual cue that
/// double-clicking looks the hash up on VirusTotal).
[[nodiscard]] inline QColor hashLinkColor()
{
    return QColor(0x00, 0x55, 0xCC);
}

/// ForegroundRole for the Hash column: the link colour when a real hash is
/// present, otherwise an invalid QVariant so the caller can apply its own
/// (model-specific) colouring.
[[nodiscard]] inline QVariant hashForeground(const QString &sha256)
{
    if (hashIsReal(sha256))
        return hashLinkColor();
    return {};
}

/// Row foreground by finding type, used to colour whole rows consistently
/// across the per-scanner, overview and overall-results tables: red for an
/// infection, orange for a skipped / not-scanned file.
[[nodiscard]] inline QColor infectedColor()
{
    return QColor(0xCC, 0x00, 0x00);
}
[[nodiscard]] inline QColor skippedColor()
{
    return QColor(0xB8, 0x6C, 0x00);
}
[[nodiscard]] inline QColor typeForeground(bool isSkipped)
{
    return isSkipped ? skippedColor() : infectedColor();
}

/// FontRole for the Hash column: fixed-pitch monospace so hex lines up.
[[nodiscard]] inline QVariant hashFont()
{
    QFont font;
    font.setFamily(QStringLiteral("Monospace"));
    font.setFixedPitch(true);
    return font;
}

/// TextAlignmentRole for numeric columns (Size, scanner counts): right
/// aligned, vertically centred.
[[nodiscard]] inline QVariant numericAlignment()
{
    return QVariant(Qt::AlignRight | Qt::AlignVCenter);
}

/// ToolTipRole for the Size column: the exact byte count, or invalid when
/// the size is unknown.
[[nodiscard]] inline QVariant sizeToolTip(qint64 fileSize)
{
    if (fileSize >= 0)
        return QString(QLocale().toString(fileSize) + QStringLiteral(" Bytes"));
    return {};
}

/// ToolTipRole for a *populated* Hash cell: the SHA-256 plus the
/// VirusTotal hint.  Invalid for pending / "n/a" hashes (callers that want
/// the pending/unreadable hints use hashToolTip() instead).
[[nodiscard]] inline QVariant hashLinkToolTip(const QString &sha256)
{
    if (hashIsReal(sha256))
        return i18n("SHA-256: %1\n\nDouble-click: look up on VirusTotal "
                    "— Right-click for more",
                    sha256);
    return {};
}

/// ToolTipRole for the Hash column covering all three states: pending,
/// unreadable ("n/a") and populated.
[[nodiscard]] inline QVariant hashToolTip(const QString &sha256)
{
    if (sha256.isEmpty())
        return i18n("SHA-256 is being calculated\u2026");
    if (sha256 == QLatin1String("n/a"))
        return i18n("SHA-256 could not be calculated (file not readable)");
    return hashLinkToolTip(sha256);
}

// \u2500\u2500 On-demand ("compute") affordance \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
// For not-scanned (skipped) files the SHA-256 is no longer computed eagerly
// during the scan (that was the dominant source of post-scan hashing load).
// Instead the Hash cell offers a clickable "compute" affordance; the view
// hashes that one file on demand (an explicit click is never size-capped).

/// DisplayRole text for an un-hashed, non-pending Hash cell: a short,
/// clickable label prompting the user to compute the hash on demand.
[[nodiscard]] inline QString hashComputeLabel()
{
    return i18n("compute");
}

/// ToolTipRole for the "compute" affordance.
[[nodiscard]] inline QVariant hashComputeToolTip()
{
    return i18n("Double-click to compute the SHA-256 hash of this file.");
}

} // namespace FindingCellRoles
} // namespace AVRunner
