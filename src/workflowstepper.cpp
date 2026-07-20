// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "workflowstepper.h"

#include <KLocalizedString>
#include <QApplication>
#include <QPainter>
#include <QPaintEvent>
#include <QPalette>

namespace AVRunner {

// ── Layout constants ─────────────────────────────────────────────────────────

static constexpr int k_height       = 48;
static constexpr int k_circleR      = 8;
static constexpr int k_lineH        = 2;
static constexpr int k_marginX      = 24;

struct StepDef {
    const char *label;    // i18n context key
    const char *sub;      // subtitle
};

// Three logical steps, each with a main label and subtitle.
static const StepDef k_steps[] = {
    { "Step 1",  "Mount"           },
    { "Step 2",  "Update & Scan"   },
    { "Step 3",  "Report & Clean"  },
};
static constexpr int k_stepCount = 3;

// ─────────────────────────────────────────────────────────────────────────────

WorkflowStepper::WorkflowStepper(QWidget *parent)
    : QWidget(parent)
{
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
}

void WorkflowStepper::setPhase(Phase phase)
{
    if (m_phase == phase) return;
    m_phase = phase;
    update();
}

void WorkflowStepper::setAnchorPositions(int x1, int x2, int x3)
{
    if (m_anchorX[0] == x1 && m_anchorX[1] == x2 && m_anchorX[2] == x3)
        return;
    m_anchorX[0] = x1;
    m_anchorX[1] = x2;
    m_anchorX[2] = x3;
    update();
}

QSize WorkflowStepper::sizeHint() const
{
    return {400, k_height};
}

QSize WorkflowStepper::minimumSizeHint() const
{
    return {300, k_height};
}

void WorkflowStepper::paintEvent(QPaintEvent * /*event*/)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    const int w = width();
    const int h = height();

    // ── Subtle toolbar-like background ───────────────────────────────────
    const QPalette &pal = palette();
    {
        QColor bg = pal.color(QPalette::Active, QPalette::Window);
        // Darken slightly to distinguish from the content area below.
        bg = bg.darker(108);
        p.fillRect(rect(), bg);
        // Bottom separator line.
        p.setPen(pal.color(QPalette::Active, QPalette::Mid));
        p.drawLine(0, h - 1, w - 1, h - 1);
    }

    // Circles sit in the upper portion; labels sit below them.
    const int cy = h / 2 - 4;

    // ── Colours from palette ─────────────────────────────────────────────
    // Always use the Active color group so the stepper does not fade
    // when a modal dialog is open (which makes the window "inactive").
    const QColor colActive    = pal.color(QPalette::Active, QPalette::Highlight);
    const QColor colDone      = pal.color(QPalette::Active, QPalette::Highlight).lighter(140);
    const QColor colPending   = pal.color(QPalette::Active, QPalette::Mid);
    const QColor colTextActive = pal.color(QPalette::Active, QPalette::HighlightedText);
    const QColor colTextDone   = pal.color(QPalette::Active, QPalette::Text);
    const QColor colTextPend   = pal.color(QPalette::Disabled, QPalette::Text);

    // Localised step labels.
    const QString labels[k_stepCount] = {
        i18n("Mount"),
        i18n("Scan"),
        i18n("Save & Clean"),
    };
    const QString numbers[k_stepCount] = {
        i18n("Step 1"),
        i18n("Step 2"),
        i18n("Step 3"),
    };

    // ── Compute step positions ────────────────────────────────────────────
    // Use toolbar-aligned anchors if available, else evenly spaced.
    int stepX[k_stepCount];
    if (m_anchorX[0] >= 0 && m_anchorX[1] >= 0 && m_anchorX[2] >= 0) {
        for (int i = 0; i < k_stepCount; ++i)
            stepX[i] = m_anchorX[i];
    } else {
        const int usable = w - 2 * k_marginX;
        for (int i = 0; i < k_stepCount; ++i)
            stepX[i] = k_marginX + usable * i / (k_stepCount - 1);
    }

    // ── Draw connecting lines ────────────────────────────────────────────
    for (int i = 0; i < k_stepCount - 1; ++i) {
        const bool segDone = (i < static_cast<int>(m_phase));
        p.setPen(Qt::NoPen);
        p.setBrush(segDone ? colDone : colPending);
        p.drawRect(stepX[i] + k_circleR + 2, cy - k_lineH / 2,
                   stepX[i + 1] - stepX[i] - 2 * (k_circleR + 2), k_lineH);
    }

    // ── Draw step circles + text ─────────────────────────────────────────
    QFont labelFont = font();
    labelFont.setPointSizeF(font().pointSizeF() * 0.82);

    QFont numberFont = labelFont;
    numberFont.setBold(true);

    for (int i = 0; i < k_stepCount; ++i) {
        const bool done   = (i < static_cast<int>(m_phase));
        const bool active = (i == static_cast<int>(m_phase));

        // Circle colour.
        QColor circleCol = active ? colActive : (done ? colDone : colPending);
        p.setPen(Qt::NoPen);
        p.setBrush(circleCol);
        p.drawEllipse(QPoint(stepX[i], cy), k_circleR, k_circleR);

        // Number inside circle.
        p.setPen(active ? colTextActive : (done ? colTextDone : colTextPend));
        QFont numInCircle = font();
        numInCircle.setPointSizeF(font().pointSizeF() * 0.72);
        numInCircle.setBold(true);
        p.setFont(numInCircle);
        p.drawText(QRect(stepX[i] - k_circleR, cy - k_circleR,
                         2 * k_circleR, 2 * k_circleR),
                   Qt::AlignCenter, QString::number(i + 1));

        // Label below circle — alignment varies by position:
        // First step: left-aligned from circle position
        // Last step: right-aligned to circle position
        // Middle steps: centered
        QColor textCol = active ? colActive : (done ? colTextDone : colTextPend);
        p.setPen(textCol);
        p.setFont(active ? numberFont : labelFont);

        const int labelY = cy + k_circleR + 2;
        const int labelH = 18;

        if (i == 0) {
            // Left-aligned: starts at circle center
            const QRect labelRect(stepX[i] - k_circleR, labelY,
                                  stepX[i + 1] - stepX[i], labelH);
            p.drawText(labelRect, Qt::AlignLeft | Qt::AlignTop, labels[i]);
        } else if (i == k_stepCount - 1) {
            // Right-aligned: ends at circle center
            const QRect labelRect(stepX[i - 1], labelY,
                                  stepX[i] - stepX[i - 1] + k_circleR, labelH);
            p.drawText(labelRect, Qt::AlignRight | Qt::AlignTop, labels[i]);
        } else {
            // Centered
            const QRect labelRect(stepX[i] - 100, labelY, 200, labelH);
            p.drawText(labelRect, Qt::AlignHCenter | Qt::AlignTop, labels[i]);
        }
    }
}

QPixmap WorkflowStepper::stepCirclePixmap(int number, int size,
                                          const QPalette &pal,
                                          QPalette::ColorRole role)
{
    const qreal dpr = qApp->devicePixelRatio();
    QPixmap pm(QSize(size, size) * dpr);
    pm.setDevicePixelRatio(dpr);
    pm.fill(Qt::transparent);

    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);

    const QColor circle = pal.color(QPalette::Active, role);
    const QColor text   = pal.color(QPalette::Active, QPalette::Window);

    const int r = size / 2 - 1;
    p.setPen(Qt::NoPen);
    p.setBrush(circle);
    p.drawEllipse(QPoint(size / 2, size / 2), r, r);

    QFont f;
    f.setPixelSize(size * 0.52);
    f.setBold(true);
    p.setFont(f);
    p.setPen(text);
    p.drawText(QRect(0, 0, size, size), Qt::AlignCenter, QString::number(number));

    return pm;
}

} // namespace AVRunner
