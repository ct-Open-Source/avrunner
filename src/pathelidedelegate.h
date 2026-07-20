// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef AVRUNNER_PATHELIDEDELEGATE_H
#define AVRUNNER_PATHELIDEDELEGATE_H

#include <QStyledItemDelegate>

class QFontMetrics;

namespace AVRunner {

/**
 * @brief Item delegate for a file-path column.
 *
 * When the path is wider than the column, Qt::ElideMiddle splits the budget
 * evenly between the two ends and can cut into the file name itself.  This
 * delegate instead keeps the start of the path AND the full file name, eliding
 * only the directory portion in between, e.g.
 *
 *     /home/user/Documents/work/q…/Q2-financial-summary.pdf
 *     └──── leading path ────┘     └──── full file name ───┘
 *
 * so the user can always read where the file lives and what it is called.  If
 * even the file name alone does not fit, it falls back to middle elision of the
 * whole path so at least both ends remain visible.
 */
class PathElideDelegate : public QStyledItemDelegate
{
    Q_OBJECT
public:
    using QStyledItemDelegate::QStyledItemDelegate;

    /// Elide @p path to @p width pixels, keeping the leading path and the full
    /// file name where possible.  Static and side-effect free for testing.
    [[nodiscard]] static QString elidePath(const QFontMetrics &fm,
                                           const QString &path, int width);

protected:
    void paint(QPainter *painter, const QStyleOptionViewItem &option,
               const QModelIndex &index) const override;
};

} // namespace AVRunner

#endif // AVRUNNER_PATHELIDEDELEGATE_H
