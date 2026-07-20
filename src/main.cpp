// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * @file main.cpp
 *
 * Changes vs. previous version:
 *  - ensureXmlGuiPath(): auto-sets KXMLGUI_PATH when running from the build
 *    tree so that setupGUI() finds avrunnerui.rc without cmake --install.
 *  - KAboutData fully populated (needed for Help > About AVRunner).
 *  - Qt::AA_UseHighDpiPixmaps for HiDPI / Wayland on Ubuntu 26.04.
 *  - installLoggingFilter(): suppresses known-noisy Qt/KF diagnostic
 *    categories (i18n, fonts, accessibility) so real warnings stay visible.
 *    Override at runtime with QT_LOGGING_RULES.
 */

#include "mainwindow.h"
#include "headlessrunner.h"
#include "mountmanager.h"

#include <KAboutData>
#include <KLocalizedString>

#include <QApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QTimer>
#include <QFileInfo>
#include <QIcon>
#include <QLoggingCategory>
#include <QNetworkInformation>

#include <cstdio>

// ── Logging filter ────────────────────────────────────────────────────────────
//
// KDE Frameworks and Qt emit a lot of informational/debug messages in
// categories like kf.i18n, qt.qpa.fonts, qt.accessibility, etc. when
// translation catalogs, fonts, or platform plugins are not fully set up.
// These are harmless during development / testing but bury real warnings.
//
// Strategy:
//   1. If the user already set QT_LOGGING_RULES, respect it entirely.
//   2. Otherwise install a custom message handler that:
//        - passes through QtCriticalMsg and QtFatalMsg unconditionally,
//        - passes through QtWarningMsg unless the category is in the
//          known-noisy list,
//        - discards QtInfoMsg / QtDebugMsg from the noisy categories.
//
// To re-enable all output temporarily:
//   QT_LOGGING_RULES="*.debug=true" ./avrunner
// To see only a specific category:
//   QT_LOGGING_RULES="kf.i18n.debug=true" ./avrunner

static const char * const k_noisyPrefixes[] = {
    "kf.i18n",
    "kf.coreaddons",
    "qt.qpa.fonts",
    "qt.qpa.gl",
    "qt.accessibility",
    "qt.text.font",
    "kf.config.core",        // "No kdeglobals file" etc.
    "kf.widgetsaddons",      // icon-lookup noise
    "qt.qpa.services",       // "Failed to register with host portal" (no xdg-desktop-portal)
    nullptr
};

static QtMessageHandler s_defaultHandler = nullptr;
static FILE *s_logFile = nullptr;

// When true (set in headless mode unless --debug is given), avrunner.* INFO
// and DEBUG messages are kept out of stderr.  They are still written to the
// log file, and warnings/criticals always pass through.
static bool s_quietAppLog = false;

static bool isNoisyCategory(const QMessageLogContext &ctx)
{
    if (!ctx.category) return false;
    for (int i = 0; k_noisyPrefixes[i]; ++i) {
        if (qstrncmp(ctx.category,
                     k_noisyPrefixes[i],
                     qstrlen(k_noisyPrefixes[i])) == 0)
            return true;
    }
    return false;
}

// True for this app's own logging categories (Q_LOGGING_CATEGORY names all
// start with "avrunner.").
static bool isAppCategory(const QMessageLogContext &ctx)
{
    return ctx.category && qstrncmp(ctx.category, "avrunner.", 9) == 0;
}

static const char *msgTypeStr(QtMsgType type)
{
    switch (type) {
    case QtDebugMsg:    return "DEBUG";
    case QtInfoMsg:     return "INFO ";
    case QtWarningMsg:  return "WARN ";
    case QtCriticalMsg: return "CRIT ";
    case QtFatalMsg:    return "FATAL";
    }
    return "?????";
}

static void writeToLogFile(QtMsgType type,
                           const QMessageLogContext &ctx,
                           const QString &msg)
{
    if (!s_logFile) return;

    // Timestamp.
    const QByteArray ts = QDateTime::currentDateTime()
        .toString(QStringLiteral("HH:mm:ss.zzz")).toUtf8();
    const QByteArray category = ctx.category ? ctx.category : "";
    const QByteArray message = msg.toUtf8();

    fprintf(s_logFile, "%s %s %s: %s\n",
            ts.constData(), msgTypeStr(type),
            category.constData(), message.constData());
    fflush(s_logFile);
}

static void avrunnerMessageHandler(QtMsgType type,
                                   const QMessageLogContext &ctx,
                                   const QString &msg)
{
    // Always write to log file (unfiltered).
    writeToLogFile(type, ctx, msg);

    // Critical and fatal always pass through to stderr.
    if (type == QtCriticalMsg || type == QtFatalMsg) {
        s_defaultHandler(type, ctx, msg);
        return;
    }
    // Suppress warnings/info/debug from noisy categories on stderr.
    if (isNoisyCategory(ctx))
        return;
    // In quiet (headless, non-debug) mode, keep our own INFO/DEBUG chatter
    // out of stderr — it is already captured in the log file, and warnings
    // still show.
    if (s_quietAppLog && isAppCategory(ctx)
            && (type == QtDebugMsg || type == QtInfoMsg))
        return;
    s_defaultHandler(type, ctx, msg);
}

static void openLogFile()
{
    // Prefer /var/log/avrunner/ — fall back to /tmp/ on live systems
    // where /var/log may be read-only.
    QString logDir = QStringLiteral("/var/log/avrunner");
    if (!QDir().mkpath(logDir) || !QFileInfo(logDir).isWritable())
        logDir = QStringLiteral("/tmp");

    const QString path = logDir + QStringLiteral("/avrunner.log");
    const QString prevPath = logDir + QStringLiteral("/avrunner.log.1");

    // Keep one previous log.
    QFile::remove(prevPath);
    QFile::rename(path, prevPath);

    s_logFile = fopen(path.toLocal8Bit().constData(), "w");
    if (s_logFile) {
        const QByteArray ts = QDateTime::currentDateTime()
            .toString(Qt::ISODate).toUtf8();
        fprintf(s_logFile, "# avrunner log started %s\n", ts.constData());
        fprintf(s_logFile, "# log file: %s\n", path.toLocal8Bit().constData());
        fprintf(s_logFile, "# version:  %s (git %s)\n",
                APP_VERSION, APP_GIT_COMMIT);
        fflush(s_logFile);
    }
}

static void installLoggingFilter()
{
    openLogFile();

    // If the user already set QT_LOGGING_RULES, Qt's built-in filter
    // is already active – don't replace it.  But still install our
    // handler to write to the log file.
    if (!qEnvironmentVariable("QT_LOGGING_RULES").isEmpty()) {
        s_defaultHandler = qInstallMessageHandler(avrunnerMessageHandler);
        return;
    }

    s_defaultHandler = qInstallMessageHandler(avrunnerMessageHandler);
}

// ── KXMLGUI_PATH fallback for build-tree runs ─────────────────────────────────
//
// KXmlGuiWindow::setupGUI() locates the RC file via QStandardPaths, which
// honours the KXMLGUI_PATH environment variable before falling back to the
// installed system paths.
//
// When the binary is run straight from the build directory (typical developer
// workflow), KXMLGUI_PATH is usually not set and the installed path does not
// exist yet.  CMake's POST_BUILD command copies avrunnerui.rc to:
//
//   <build_root>/share/kxmlgui5/<APP_ID>/avrunnerui.rc
//
// The binary lives in <build_root>/bin/avrunner.  We therefore look one level
// up from the binary directory and check for the share/ subtree, then set
// KXMLGUI_PATH = <build_root>/share  so that setupGUI() finds it under
// kxmlgui5/<APP_ID>/avrunnerui.rc – exactly as it does after a real install.
//
// Note: we cannot use  <binary_dir>/<APP_ID>  because that would create a
// directory named "avrunner" alongside the "avrunner" executable, which some
// toolchains reject at the post-link step.
static void ensureXmlGuiPath()
{
    if (!qEnvironmentVariable("KXMLGUI_PATH").isEmpty())
        return;

    const QString binaryDir =
        QFileInfo(QCoreApplication::applicationFilePath()).absolutePath();
    // <build_root>/share/kxmlgui5/<APP_ID>/avrunnerui.rc
    const QString shareDir = binaryDir + QLatin1String("/../share");
    const QString rcPath =
        shareDir + QLatin1String("/kxmlgui5/") + QLatin1String(APP_ID)
        + QLatin1String("/avrunnerui.rc");

    if (QFileInfo::exists(rcPath)) {
        const QString canonical = QFileInfo(shareDir).canonicalFilePath();
        qputenv("KXMLGUI_PATH", canonical.toLocal8Bit());
        qInfo("KXMLGUI_PATH (auto-detected): %s", qPrintable(canonical));
    } else {
        qWarning("avrunnerui.rc not found at '%s'.\n"
                 "Run 'cmake --install .' or set KXMLGUI_PATH manually.",
                 qPrintable(rcPath));
    }
}

// ── main ──────────────────────────────────────────────────────────────────────

int main(int argc, char *argv[])
{
    // Install the logging filter before QApplication so that even
    // early Qt initialisation noise is suppressed.
    installLoggingFilter();

    // ── Headless mode ─────────────────────────────────────────────────────
    // Check raw argv before constructing any Q*Application, because
    // QCoreApplication (no display server) must be used for headless
    // and QApplication (requires X11/Wayland) for the GUI.
    if (AVRunner::HeadlessRunner::isHeadlessRequested(argc, argv)) {
        // Keep our own avrunner.* INFO/DEBUG chatter (orchestrator, pipeline,
        // filecountjob, …) off stderr unless the user asked for it with
        // --debug.  Warnings/criticals always show, and everything is still
        // written to the log file.
        s_quietAppLog = !AVRunner::HeadlessRunner::isDebugRequested(argc, argv);

        QCoreApplication app(argc, argv);
        app.setApplicationName(QLatin1String(APP_ID));
        app.setApplicationVersion(QLatin1String(APP_VERSION));
        app.setOrganizationName(QLatin1String(APP_ORG));
        KLocalizedString::setApplicationDomain(QByteArrayLiteral(APP_ID));

        auto *runner = new AVRunner::HeadlessRunner(&app);
        // Deferred so the event loop is running when run() calls exit().
        QTimer::singleShot(0, runner, &AVRunner::HeadlessRunner::run);
        return app.exec();
    }

    // ── GUI mode ──────────────────────────────────────────────────────────
    // Qt::AA_UseHighDpiPixmaps is always enabled in Qt6 – attribute removed.
    QApplication app(argc, argv);

    // ── i18n: tell KLocalizedString where to find the message catalog ────
    // Must be called before any i18n() use, including inside KAboutData.
    // The domain must match the .mo filename produced from po/<lang>/avrunner.po.
    KLocalizedString::setApplicationDomain(QByteArrayLiteral(APP_ID));

    // ── Application metadata (populates Help > About AVRunner) ────────────
    KAboutData aboutData(
        QLatin1String(APP_ID),
        i18n(APP_DISPLAY_NAME),
        QLatin1String(APP_VERSION),
        i18n("Mounts BitLocker, NTFS and (ex)FAT volumes and scans them "
             "with multiple antivirus engines. Part of Desinfec\u2019t, "
             "expects a suitably configured Linux environment."),
        KAboutLicense::GPL_V3,
        i18n("Copyright \u00a9 2026 Heise Medien GmbH & Co. KG.")
    );
    // Provide our own translator-credit strings, bound to this app's
    // translation domain (set above).  Without this, KAboutData falls back
    // to its built-in, domain-less defaults for the NAME/EMAIL OF
    // TRANSLATORS context, which emit "KLocalizedString: Domain is not set"
    // warnings at startup.  Translators fill these in via the matching
    // msgctxt entries in po/<lang>/avrunner.po.
    aboutData.setTranslator(i18nc("NAME OF TRANSLATORS", "Your names"),
                            i18nc("EMAIL OF TRANSLATORS", "Your emails"));
    aboutData.setOrganizationDomain(QByteArrayLiteral(APP_ORG));
    // Point at the actual filename of our .desktop file (installed as
    // 'avrunner.desktop', not 'de.ct.avrunner.desktop' — the latter
    // would be the reverse-DNS convention but we kept the historic
    // short name).  This is what makes Plasma show the right icon in
    // the window frame and task switcher: it reads the Icon= line
    // from the linked .desktop entry.  Without this hint Qt/KDE fall
    // back to constructing a placeholder from the application's
    // initials, which is what gave avrunner the 'AV' badge in the
    // window title bar before this fix.
    aboutData.setDesktopFileName(QStringLiteral("avrunner"));
    KAboutData::setApplicationData(aboutData);

    // Belt-and-braces window icon: setDesktopFileName() above is the
    // canonical hint, but it only works when the .desktop file is
    // actually installed in a freedesktop search path.  In an
    // uninstalled developer build (build/bin/avrunner …) that
    // condition isn't met and the icon theme has no 'avrunner' entry,
    // so fall back to the stock 'security-high' theme icon there.
    // Installed systems pick up our bundled hicolor 'avrunner' icon.
    app.setWindowIcon(QIcon::fromTheme(QStringLiteral("avrunner"),
                                       QIcon::fromTheme(QStringLiteral("security-high"))));

    // ── Locate avrunnerui.rc before setupGUI() is called ─────────────────
    ensureXmlGuiPath();

    // ── Single-instance enforcement via PID lock file ─────────────────────
    // Write our PID to /run/avrunner/avrunner.lock (or /tmp/ as fallback).
    // If the file already exists and the PID in it belongs to a running
    // process, exit immediately.
    const QString lockDir = QFileInfo(QStringLiteral("/run/avrunner")).isWritable()
        ? QStringLiteral("/run/avrunner")
        : QDir::tempPath();
    const QString lockPath = lockDir + QStringLiteral("/avrunner.lock");
    {
        QFile lockFile(lockPath);
        if (lockFile.open(QIODevice::ReadOnly)) {
            const qint64 pid = lockFile.readAll().trimmed().toLongLong();
            lockFile.close();
            if (pid > 0 && QFileInfo::exists(
                    QStringLiteral("/proc/") + QString::number(pid))) {
                qWarning("avrunner is already running (PID %lld)", pid);
                return 0;
            }
        }
        // Write our own PID
        if (lockFile.open(QIODevice::WriteOnly | QIODevice::Truncate))
            lockFile.write(QByteArray::number(QCoreApplication::applicationPid()));
    }

    // ── Instance identity ─────────────────────────────────────────────────
    // Generate a short hash from PID + startup timestamp.  Used to name the
    // temp directory for this run: /tmp/avrunner-<instanceId>/
    // Any /tmp/avrunner-* directory with a different ID belongs to a dead
    // instance and will be cleaned up below.
    {
        const QByteArray seed =
            QByteArray::number(QCoreApplication::applicationPid())
            + QByteArray::number(QDateTime::currentMSecsSinceEpoch());
        const QString id =
            QString::fromLatin1(
                QCryptographicHash::hash(seed, QCryptographicHash::Md5).toHex())
            .left(8);
        AVRunner::MountManager::setInstanceId(id);
    }

    // ── Main window ───────────────────────────────────────────────────────
    // Allocated on the heap: KXmlGuiWindow sets WA_DeleteOnClose, which
    // causes Qt to call 'delete this' via a deferred QEvent::DeferredDelete
    // when the window closes.  A stack-allocated window would cause ASAN to
    // report "free of stack memory" because operator delete is called on an
    // address that was never malloc()-ed.
    auto *window = new AVRunner::MainWindow;
    window->show();

    // ── Leftover mount cleanup ────────────────────────────────────────────
    // Deferred so the window is visible before the pkexec dialog appears.
    QTimer::singleShot(0, window, []() {
        if (AVRunner::MountManager::hasLeftoverMounts())
            AVRunner::MountManager::cleanupLeftoverMounts();
        // After mounts are gone, remove empty avrunner-* temp directories.
        AVRunner::MountManager::cleanupStaleTempDirs();
    });

    // ── Warm up the network-reachability backend ─────────────────────────
    // QNetworkInformation::loadDefaultBackend() can block for a long time on
    // D-Bus / NetworkManager.  Load it once here, deferred so the window is
    // already visible, and off the update hot path — the first signature
    // update used to trigger this load on the GUI thread and froze the UI.
    // Afterwards ScanOrchestrator::isNetworkAvailable() only queries it.
    QTimer::singleShot(0, window, []() {
        QNetworkInformation::loadDefaultBackend();
    });

    // ── Headless self-test support ────────────────────────────────────────────
    // When AVRUNNER_QUIT_AFTER_MS is set (e.g. by the ASAN CI job), schedule
    // a clean quit after the given number of milliseconds.  This exercises the
    // full teardown path (MainWindow, ScannerTab, ResultWidget, …) under ASAN
    // without requiring user interaction.
    {
        const QByteArray quitEnv = qgetenv("AVRUNNER_QUIT_AFTER_MS");
        bool ok = false;
        const int ms = quitEnv.toInt(&ok);
        if (ok && ms > 0)
            QTimer::singleShot(ms, &app, &QCoreApplication::quit);
    }

    const int ret = app.exec();
    QFile::remove(lockPath);
    return ret;
}
