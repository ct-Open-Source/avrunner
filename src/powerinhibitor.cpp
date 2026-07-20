// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "powerinhibitor.h"

#include <QDBusConnection>
#include <QDBusInterface>
#include <QDBusReply>
#include <QDBusUnixFileDescriptor>
#include <QLoggingCategory>

#include <unistd.h>   // close()

namespace AVRunner {

// All PowerInhibitor diagnostics use this category so headless mode can mute
// them on the console (they are never scan-relevant); they are still written
// to the log file.
Q_LOGGING_CATEGORY(lcPower, "avrunner.power")

// ── Backend 1: org.freedesktop.PowerManagement (KDE powerdevil, GNOME) ───────

static constexpr char kPmService[]   = "org.freedesktop.PowerManagement";
static constexpr char kPmPath[]      = "/org/freedesktop/PowerManagement/Inhibit";
static constexpr char kPmIface[]     = "org.freedesktop.PowerManagement.Inhibit";

// ── Backend 2: org.freedesktop.login1 (systemd-logind) ───────────────────────

static constexpr char kLogindService[] = "org.freedesktop.login1";
static constexpr char kLogindPath[]    = "/org/freedesktop/login1";
static constexpr char kLogindIface[]   = "org.freedesktop.login1.Manager";

// ── ScreenSaver: org.freedesktop.ScreenSaver (KDE, GNOME, XFCE) ─────────────

static constexpr char kSsService[]   = "org.freedesktop.ScreenSaver";
static constexpr char kSsPath[]      = "/org/freedesktop/ScreenSaver";
static constexpr char kSsIface[]     = "org.freedesktop.ScreenSaver";

// ── PowerInhibitor ────────────────────────────────────────────────────────────

PowerInhibitor::PowerInhibitor(QObject *parent)
    : QObject(parent)
{}

PowerInhibitor::~PowerInhibitor()
{
    uninhibit();
}

bool PowerInhibitor::isActive() const
{
    return m_pmCookie != 0 || m_logindFd >= 0;
}

void PowerInhibitor::inhibit(const QString &reason)
{
    inhibitSuspend(reason);
    if (m_inhibitScreen)
        inhibitScreenSaver(reason);
}

void PowerInhibitor::uninhibit()
{
    uninhibitSuspend();
    uninhibitScreenSaver();
}

// ── Suspend inhibition ───────────────────────────────────────────────────────

void PowerInhibitor::inhibitSuspend(const QString &reason)
{
    if (m_pmCookie != 0 || m_logindFd >= 0)
        return;

    // Try backend 1: org.freedesktop.PowerManagement
    {
        QDBusInterface iface(
            QLatin1String(kPmService),
            QLatin1String(kPmPath),
            QLatin1String(kPmIface),
            QDBusConnection::sessionBus());

        if (iface.isValid()) {
            const QDBusReply<quint32> reply =
                iface.call(QStringLiteral("Inhibit"),
                           QStringLiteral("avrunner"),
                           reason);
            if (reply.isValid()) {
                m_pmCookie = reply.value();
                qCInfo(lcPower, "PowerInhibitor: suspend inhibited via PowerManagement "
                      "(cookie %u).", m_pmCookie);
                return;
            }
            qCWarning(lcPower, "PowerInhibitor: PowerManagement.Inhibit failed: %s",
                     qPrintable(reply.error().message()));
        }
    }

    // Try backend 2: org.freedesktop.login1
    {
        QDBusInterface iface(
            QLatin1String(kLogindService),
            QLatin1String(kLogindPath),
            QLatin1String(kLogindIface),
            QDBusConnection::systemBus());

        if (iface.isValid()) {
            const QDBusReply<QDBusUnixFileDescriptor> reply =
                iface.call(QStringLiteral("Inhibit"),
                           QStringLiteral("sleep:idle"),   // what
                           QStringLiteral("avrunner"),     // who
                           reason,                         // why
                           QStringLiteral("block"));       // mode

            if (reply.isValid() && reply.value().isValid()) {
                m_logindFd = ::dup(reply.value().fileDescriptor());
                if (m_logindFd >= 0) {
                    qCInfo(lcPower, "PowerInhibitor: suspend+idle inhibited via logind "
                          "(fd %d).", m_logindFd);
                    return;
                }
            }
            qCWarning(lcPower, "PowerInhibitor: logind Inhibit failed: %s",
                     qPrintable(reply.error().message()));
        } else {
            qCInfo(lcPower, "PowerInhibitor: neither PowerManagement nor logind "
                     "available – suspend will not be suppressed during scan.");
        }
    }
}

void PowerInhibitor::uninhibitSuspend()
{
    if (m_pmCookie != 0) {
        QDBusInterface iface(
            QLatin1String(kPmService),
            QLatin1String(kPmPath),
            QLatin1String(kPmIface),
            QDBusConnection::sessionBus());

        if (iface.isValid()) {
            const QDBusMessage reply =
                iface.call(QStringLiteral("UnInhibit"), m_pmCookie);
            if (reply.type() == QDBusMessage::ErrorMessage)
                qCWarning(lcPower, "PowerInhibitor: UnInhibit(%u) failed: %s",
                         m_pmCookie, qPrintable(reply.errorMessage()));
            else
                qCInfo(lcPower, "PowerInhibitor: PowerManagement inhibit released "
                      "(cookie %u).", m_pmCookie);
        }
        m_pmCookie = 0;
    }

    if (m_logindFd >= 0) {
        ::close(m_logindFd);
        qCInfo(lcPower, "PowerInhibitor: logind inhibit released (fd closed).");
        m_logindFd = -1;
    }
}

// ── Screen saver inhibition ──────────────────────────────────────────────────

void PowerInhibitor::inhibitScreenSaver(const QString &reason)
{
    if (m_ssCookie != 0)
        return;

    QDBusInterface iface(
        QLatin1String(kSsService),
        QLatin1String(kSsPath),
        QLatin1String(kSsIface),
        QDBusConnection::sessionBus());

    if (!iface.isValid()) {
        qCInfo(lcPower, "PowerInhibitor: org.freedesktop.ScreenSaver not available "
                 "– screen may blank during scan.");
        return;
    }

    const QDBusReply<quint32> reply =
        iface.call(QStringLiteral("Inhibit"),
                   QStringLiteral("avrunner"),
                   reason);

    if (reply.isValid()) {
        m_ssCookie = reply.value();
        qCInfo(lcPower, "PowerInhibitor: screen saver inhibited (cookie %u).", m_ssCookie);
    } else {
        qCWarning(lcPower, "PowerInhibitor: ScreenSaver.Inhibit failed: %s",
                 qPrintable(reply.error().message()));
    }
}

void PowerInhibitor::uninhibitScreenSaver()
{
    if (m_ssCookie == 0)
        return;

    QDBusInterface iface(
        QLatin1String(kSsService),
        QLatin1String(kSsPath),
        QLatin1String(kSsIface),
        QDBusConnection::sessionBus());

    if (iface.isValid()) {
        const QDBusMessage reply =
            iface.call(QStringLiteral("UnInhibit"), m_ssCookie);
        if (reply.type() == QDBusMessage::ErrorMessage)
            qCWarning(lcPower, "PowerInhibitor: ScreenSaver.UnInhibit(%u) failed: %s",
                     m_ssCookie, qPrintable(reply.errorMessage()));
        else
            qCInfo(lcPower, "PowerInhibitor: screen saver inhibit released (cookie %u).",
                  m_ssCookie);
    }
    m_ssCookie = 0;
}

} // namespace AVRunner
