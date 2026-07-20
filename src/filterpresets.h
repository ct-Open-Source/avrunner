// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <KSharedConfig>
#include <KConfigGroup>

#include <QDir>
#include <QList>
#include <QStandardPaths>
#include <QString>

namespace AVRunner {

/**
 * @brief A named filter expression loaded from filters.conf.
 */
struct FilterPreset {
    QString id;          ///< Unique key, e.g. "executables"
    QString label;       ///< Display label, e.g. "Executable streams only"
    QString expression;  ///< find(1) expression
};

/**
 * @brief Loads filter presets from filters.conf files.
 *
 * Search order (higher priority first):
 *   1. ~/.local/share/avrunner/filters.conf
 *   2. /usr/share/avrunner/filters.conf
 *   3. <binary-dir>/../packaging/filters.conf  (dev fallback)
 *
 * Groups starting with "AdsFilter:" are ADS stream filter presets.
 * Groups starting with "PreFilter:" are pre-scan filter presets.
 * User entries with the same ID override system entries.
 */
class FilterPresets
{
public:
    /// Load all presets from discovered config files.
    static void load(QList<FilterPreset> &adsFilters,
                     QList<FilterPreset> &preFilters)
    {
        adsFilters.clear();
        preFilters.clear();

        QStringList configFiles;

        // Development fallback.
        const QString devPath = QCoreApplication::applicationDirPath()
            + QStringLiteral("/../packaging/filters.conf");
        if (QFileInfo::exists(devPath))
            configFiles << devPath;

        // System path.
        const QString sysPath =
            QStringLiteral("/usr/share/avrunner/filters.conf");
        if (QFileInfo::exists(sysPath))
            configFiles << sysPath;

        // User path (highest priority — loaded last, overwrites).
        const QString userPath =
            QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation)
            + QStringLiteral("/avrunner/filters.conf");
        if (QFileInfo::exists(userPath))
            configFiles << userPath;

        QHash<QString, FilterPreset> adsMap;
        QHash<QString, FilterPreset> preMap;

        for (const QString &path : configFiles) {
            KSharedConfig::Ptr cfg = KSharedConfig::openConfig(
                path, KConfig::SimpleConfig);

            for (const QString &group : cfg->groupList()) {
                KConfigGroup g = cfg->group(group);
                const QString label = g.readEntry("Label", QString());
                const QString expr  = g.readEntry("Expression", QString());
                if (label.isEmpty() || expr.isEmpty())
                    continue;

                if (group.startsWith(QLatin1String("AdsFilter:"))) {
                    const QString id = group.mid(10);  // after "AdsFilter:"
                    adsMap[id] = { id, label, expr };
                } else if (group.startsWith(QLatin1String("PreFilter:"))) {
                    const QString id = group.mid(10);  // after "PreFilter:"
                    preMap[id] = { id, label, expr };
                }
            }
        }

        // Convert to sorted lists.
        adsFilters = adsMap.values();
        std::sort(adsFilters.begin(), adsFilters.end(),
                  [](const FilterPreset &a, const FilterPreset &b) {
                      return a.label < b.label;
                  });
        preFilters = preMap.values();
        std::sort(preFilters.begin(), preFilters.end(),
                  [](const FilterPreset &a, const FilterPreset &b) {
                      return a.label < b.label;
                  });
    }
};

} // namespace AVRunner
