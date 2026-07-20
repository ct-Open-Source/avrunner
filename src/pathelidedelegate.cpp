// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "pathelidedelegate.h"

#include <QApplication>
#include <QFontMetrics>
#include <QPainter>
#include <QStyle>
#include <QStyleOptionViewItem>

namespace AVRunner {

QString PathElideDelegate::elidePath(const QFontMetrics &fm,
                                     const QString &path, int width)
{
    if (width <= 0 || path.isEmpty())
        return path;
    if (fm.horizontalAdvance(path) <= width)
        return path;   // fits as-is

    const int slash = path.lastIndexOf(QLatin1Char('/'));
    if (slash < 0)
        return fm.elidedText(path, Qt::ElideMiddle, width);   // no directory part

    const QString dir  = path.left(slash + 1);   // up to and including last '/'
    const QString file = path.mid(slash + 1);    // the file name

    const int fileW = fm.horizontalAdvance(file);
    const int ellW  = fm.horizontalAdvance(QStringLiteral("\u2026"));

    // If the file name alone (plus room for at least an ellipsis standing in for
    // the directory) does not fit, fall back to middle elision of the whole
    // path so at least the start and the file-name tail stay visible.
    if (fileW + ellW >= width)
        return fm.elidedText(path, Qt::ElideMiddle, width);

    // Keep as much of the leading directory as fits, eliding its tail, then
    // append the full file name:  "/home/user/Doc\u2026/Bericht.pdf".
    const int dirBudget = width - fileW;
    const QString dirElided = fm.elidedText(dir, Qt::ElideRight, dirBudget);
    return dirElided + file;
}

void PathElideDelegate::paint(QPainter *painter,
                              const QStyleOptionViewItem &option,
                              const QModelIndex &index) const
{
    QStyleOptionViewItem opt = option;
    initStyleOption(&opt, index);

    const QWidget *w = opt.widget;
    QStyle *style = w ? w->style() : QApplication::style();

    // Width actually available for text (excludes icon, checkbox and margins).
    const QRect textRect =
        style->subElementRect(QStyle::SE_ItemViewItemText, &opt, w);

    opt.text = elidePath(opt.fontMetrics, opt.text, textRect.width());
    // We already elided to fit; stop the style from eliding a second time.
    opt.textElideMode = Qt::ElideNone;

    style->drawControl(QStyle::CE_ItemViewItem, &opt, painter, w);
}

} // namespace AVRunner
