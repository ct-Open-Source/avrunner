# SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)

# ── Project identity ──────────────────────────────────────────────────────────
# To rename the application, change APP_ID and APP_DISPLAY_NAME here.
set(APP_ID          "avrunner")
set(APP_DISPLAY_NAME "AVRunner")
set(APP_VERSION     "0.1.0")
set(APP_DESCRIPTION "Antivirus process runner for KDE Plasma")
set(APP_ORG         "de.ct.avrunner")    # reverse-DNS, used by KConfig

project(${APP_ID}
    VERSION     ${APP_VERSION}
    DESCRIPTION ${APP_DESCRIPTION}
    LANGUAGES   C CXX
)

# ── C++ standard ─────────────────────────────────────────────────────────────
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ── CMake modules (KDE ECM) ───────────────────────────────────────────────────
find_package(ECM 6.0 REQUIRED NO_MODULE)
set(CMAKE_MODULE_PATH ${ECM_MODULE_PATH})

include(KDEInstallDirs)
include(KDECMakeSettings)
include(KDECompilerSettings NO_POLICY_SCOPE)
include(ECMPoQmTools)
include(FeatureSummary)

# ── Qt6 / KF6 dependencies ────────────────────────────────────────────────────
find_package(Qt6 REQUIRED COMPONENTS Core Widgets DBus Network)

find_package(KF6 REQUIRED COMPONENTS
    CoreAddons    # KAboutData
    Config        # KSharedConfig, KConfigGroup
    WidgetsAddons # KMessageBox
    XmlGui        # KMainWindow, KXMLGUIClient, KActionCollection
    I18n          # KLocalizedString
    KIO           # KFilePlacesModel (Dolphin/Places sidebar integration)
    Service       # KService (resolve configured 'Open With' applications)
    #Solid        # replaced by lsblk-based partition discovery
)

feature_summary(WHAT ALL INCLUDE_QUIET_PACKAGES FATAL_ON_MISSING_REQUIRED_PACKAGES)

# ── Git commit hash (short) ───────────────────────────────────────────────────
# 1. Prefer CI_COMMIT_SHORT_SHA (GitLab CI) — always available in pipelines,
#    works even with shallow/no-git clones.
# 2. Fall back to git rev-parse for local builds.
if(DEFINED ENV{CI_COMMIT_SHORT_SHA} AND NOT "$ENV{CI_COMMIT_SHORT_SHA}" STREQUAL "")
    set(APP_GIT_COMMIT "$ENV{CI_COMMIT_SHORT_SHA}")
else()
    find_package(Git QUIET)
    if(Git_FOUND)
        execute_process(
            COMMAND ${GIT_EXECUTABLE} rev-parse --short HEAD
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
            OUTPUT_VARIABLE APP_GIT_COMMIT
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
    endif()
endif()
if(NOT APP_GIT_COMMIT OR APP_GIT_COMMIT STREQUAL "")
    set(APP_GIT_COMMIT "unknown")
endif()
message(STATUS "Git commit: ${APP_GIT_COMMIT}")

# ── Display version (About dialog, HTML report) ───────────────────────────────
# APP_VERSION (above) is the baseline that feeds project() and the no-tag
# fallback in avrunner-deb-version.  For what the user sees, derive the version
# from the git tag so the About dialog matches the package version:
#   1. Prefer CI_COMMIT_TAG — present on tag pipelines, no tag fetch needed.
#   2. Otherwise ask the same helper the packaging uses (git describe).
#   3. Otherwise fall back to the baseline (e.g. a plain source tarball).
# It may be provided explicitly via -DAPP_VERSION_DISPLAY=<version>: the CI does
# this from the build stage (computed once with tags fetched), because that
# stage's checkout is shallow and cannot `git describe` at configure time — the
# reason a tagged .deb previously still showed the baseline in About.
if(NOT APP_VERSION_DISPLAY)
    if(DEFINED ENV{CI_COMMIT_TAG} AND NOT "$ENV{CI_COMMIT_TAG}" STREQUAL "")
        string(REGEX REPLACE "^v" "" APP_VERSION_DISPLAY "$ENV{CI_COMMIT_TAG}")
    else()
        find_package(Git QUIET)
        if(Git_FOUND AND EXISTS "${CMAKE_SOURCE_DIR}/.git")
            execute_process(
                COMMAND sh "${CMAKE_SOURCE_DIR}/packaging/avrunner-deb-version"
                WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
                OUTPUT_VARIABLE APP_VERSION_DISPLAY
                OUTPUT_STRIP_TRAILING_WHITESPACE
                ERROR_QUIET)
        endif()
    endif()
    if(NOT APP_VERSION_DISPLAY)
        set(APP_VERSION_DISPLAY "${APP_VERSION}")
    endif()
endif()
message(STATUS "App version: ${APP_VERSION_DISPLAY}")

# ── Compile-time application metadata ─────────────────────────────────────────
add_compile_definitions(
    APP_ID="${APP_ID}"
    APP_DISPLAY_NAME="${APP_DISPLAY_NAME}"
    APP_VERSION="${APP_VERSION_DISPLAY}"
    APP_ORG="${APP_ORG}"
    APP_GIT_COMMIT="${APP_GIT_COMMIT}"
)

# ── Sanitizers / debug options ────────────────────────────────────────────────
# Must be declared BEFORE add_subdirectory(src) so the definitions and flags
# are visible when the source targets are created.
#
# AVRUNNER_ASAN:            AddressSanitizer + UBSAN
#   cmake -DAVRUNNER_ASAN=ON -DCMAKE_BUILD_TYPE=Debug ..
#   Requires: libasan (apt: libasan8 or gcc-sanitizers)
#
# AVRUNNER_DEBUG_LIFECYCLE: log ctor/dtor of key objects to stderr
#   cmake -DAVRUNNER_DEBUG_LIFECYCLE=ON ..

option(AVRUNNER_ASAN
    "Build with AddressSanitizer + UndefinedBehaviorSanitizer"
    OFF)
if(AVRUNNER_ASAN)
    message(STATUS "ASAN/UBSAN enabled")
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
    add_link_options   (-fsanitize=address,undefined)
endif()

option(AVRUNNER_DEBUG_LIFECYCLE
    "Log constructor/destructor calls for key objects to stderr (debug double-free)"
    OFF)
if(AVRUNNER_DEBUG_LIFECYCLE)
    message(STATUS "Lifecycle debug logging enabled")
    add_compile_definitions(AVRUNNER_DEBUG_LIFECYCLE)
endif()

# ── Sources ───────────────────────────────────────────────────────────────────
add_subdirectory(src)
add_subdirectory(src/filemon)   # standalone C helper (no Qt/KDE deps)

# ── Translations ──────────────────────────────────────────────────────────────
add_subdirectory(po)
ki18n_install(po)  # compiles .po → .mo and installs to share/locale/

# ── Installation (freedesktop) ────────────────────────────────────────────────
install(FILES packaging/${APP_ID}.desktop
    DESTINATION ${KDE_INSTALL_APPDIR}
)

# Application icon (custom hicolor theme tree: <size>/apps/avrunner.png)
install(DIRECTORY packaging/icons/hicolor
    DESTINATION ${KDE_INSTALL_ICONDIR}
)

# ── Polkit action (optional, needed for RunAs=pkexec) ─────────────────────────
# Enable with:  cmake -DAVRUNNER_INSTALL_POLKIT_ACTION=ON …
# The action file is also available at packaging/de.ct.avrunner.policy for
# manual installation:  sudo cp packaging/de.ct.avrunner.policy
#                            /usr/share/polkit-1/actions/
option(AVRUNNER_INSTALL_POLKIT_ACTION
    "Install the Polkit action required for RunAs=pkexec and BitLocker support"
    ON)
if(AVRUNNER_INSTALL_POLKIT_ACTION)
    install(FILES packaging/de.ct.avrunner.policy
        DESTINATION /usr/share/polkit-1/actions
    )
    message(STATUS "Polkit action will be installed to /usr/share/polkit-1/actions/")
endif()

# ── Scanner definitions (shipped as data, not compiled) ───────────────────────
install(FILES
    packaging/scanners/ClamAV.conf
    packaging/scanners/ESET.conf
    packaging/scanners/IKARUS.conf
    packaging/scanners/THOR.conf
    packaging/scanners/WithSecure.conf
    packaging/scanners/YARA.conf
    DESTINATION ${KDE_INSTALL_DATADIR}/avrunner/scanners
)

# ── Filter presets ────────────────────────────────────────────────────────────
install(FILES packaging/filters.conf
    DESTINATION ${KDE_INSTALL_DATADIR}/avrunner
)

# ── Filter syntax help (HTML, language variants) ──────────────────────────────
install(FILES
    packaging/doc/filter-syntax.html
    packaging/doc/filter-syntax-en.html
    DESTINATION ${KDE_INSTALL_DATADIR}/avrunner/doc
)

# ── systemd-tmpfiles (creates /var/log/avrunner at boot) ──────────────────────
install(FILES packaging/tmpfiles.d/avrunner.conf
    DESTINATION ${CMAKE_INSTALL_PREFIX}/lib/tmpfiles.d
)

# ── Analysis tools ────────────────────────────────────────────────────────────
install(PROGRAMS
    tools/check-skipped.sh
    tools/check-pathlengths.sh
    tools/check-coverage.sh
    tools/list-efs-files.sh
    DESTINATION ${KDE_INSTALL_DATADIR}/avrunner/tools
)

# ── Tests ─────────────────────────────────────────────────────────────────────
include(CTest)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
