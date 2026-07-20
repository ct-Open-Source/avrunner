// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QPixmap>
#include <QWidget>

namespace AVRunner {

/**
 * @brief A subtle workflow indicator showing the scan process phases.
 *
 * Displays three phases connected by a thin line:
 *   Step 1: Mount   →   Step 2: Scan   →   Step 3: Report
 *
 * The active phase is highlighted; completed phases are dimmed.
 * Sits below the toolbar as a visual guide for the user.
 */
class WorkflowStepper : public QWidget
{
    Q_OBJECT

public:
    enum Phase {
        Mount   = 0,  ///< Step 1: Mount NTFS partitions
        Scan    = 1,  ///< Step 2: Signature update + Scan
        Report  = 2,  ///< Step 3: Save report + Clean
    };

    explicit WorkflowStepper(QWidget *parent = nullptr);

    void setPhase(Phase phase);
    [[nodiscard]] Phase phase() const { return m_phase; }

    /// Set the x-positions of the three phase circles.
    /// Called by MainWindow to align circles with toolbar buttons.
    void setAnchorPositions(int x1, int x2, int x3);

    /// Create a pixmap of a numbered circle in the "pending" colour.
    static QPixmap stepCirclePixmap(int number, int size, const QPalette &pal,
                                    QPalette::ColorRole role = QPalette::Mid);

protected:
    void paintEvent(QPaintEvent *event) override;
    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;

private:
    Phase m_phase { Mount };
    int m_anchorX[3] { -1, -1, -1 };  ///< -1 = use default even spacing
};

} // namespace AVRunner
