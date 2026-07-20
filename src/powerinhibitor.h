// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QObject>
#include <QString>

namespace AVRunner {

/**
 * @brief Prevents the system from suspending (and optionally blanking the
 *        screen) while a scan is running.
 *
 * Suspend inhibition tries:
 *  1. org.freedesktop.PowerManagement.Inhibit  (KDE powerdevil, GNOME)
 *  2. org.freedesktop.login1.Manager Inhibit   (systemd-logind)
 *
 * Screen inhibition (optional, enabled via setInhibitScreen):
 *  - org.freedesktop.ScreenSaver.Inhibit       (KDE, GNOME, XFCE)
 *
 * If both fail the scan continues normally; a warning is logged.
 * Inhibit cookies / file descriptors are released from the destructor.
 */
class PowerInhibitor : public QObject
{
    Q_OBJECT

public:
    explicit PowerInhibitor(QObject *parent = nullptr);
    ~PowerInhibitor() override;

    /// Returns true if a suspend inhibit is currently held.
    [[nodiscard]] bool isActive() const;

    /// Enable or disable screen blanking prevention.
    /// Must be called before inhibit().
    void setInhibitScreen(bool enabled) { m_inhibitScreen = enabled; }

    /// Request a suspend (and optionally screen) inhibit.
    void inhibit(const QString &reason);

    /// Release all current inhibits.
    void uninhibit();

private:
    void inhibitSuspend(const QString &reason);
    void inhibitScreenSaver(const QString &reason);
    void uninhibitSuspend();
    void uninhibitScreenSaver();

    bool    m_inhibitScreen { false };

    // org.freedesktop.PowerManagement cookie (non-zero when active)
    quint32 m_pmCookie  { 0 };

    // org.freedesktop.login1 fd
    int     m_logindFd  { -1 };

    // org.freedesktop.ScreenSaver cookie (non-zero when active)
    quint32 m_ssCookie  { 0 };
};

} // namespace AVRunner
