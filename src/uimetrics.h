// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QFontMetrics>
#include <QWidget>

// Font-relative sizing helpers.  Dialog minimum sizes, fixed widths and table
// column widths used to be hard-coded in absolute pixels, tuned for one font
// size.  When the UI font grows (larger font / higher font DPI) without a
// matching device-pixel-ratio change, those constants stay put and the text
// gets clipped or cramped.  Expressing the same dimensions as multiples of the
// current font's metrics makes them grow with the font.

namespace AVRunner {
namespace UiMetrics {

/// Width of @p n average characters in @p w's current font — the natural unit
/// for text-oriented widths (dialog minimum widths, line-edit widths, …).
[[nodiscard]] inline int chars(const QWidget *w, int n)
{
    return w->fontMetrics().averageCharWidth() * n;
}

/// Height of @p n text lines in @p w's current font — the natural unit for
/// heights and vertical extents.
[[nodiscard]] inline int lines(const QWidget *w, int n)
{
    return w->fontMetrics().height() * n;
}

} // namespace UiMetrics
} // namespace AVRunner
