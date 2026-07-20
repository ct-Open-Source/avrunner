# SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
# SPDX-License-Identifier: GPL-3.0-or-later

# po/CMakeLists.txt
#
# ki18n_install() scans this directory for subdirectories named after
# locale codes (e.g. de/, fr/, pt_BR/) each containing a file called
# avrunner.po.  It compiles them to .mo and installs them under:
#
#   ${KDE_INSTALL_LOCALEDIR}/<locale>/LC_MESSAGES/avrunner.mo
#
# which is typically /usr/share/locale/<locale>/LC_MESSAGES/avrunner.mo
#
# To add a new language:
#   mkdir -p po/de
#   msginit -i po/avrunner.pot -l de -o po/de/avrunner.po
#   # translate po/de/avrunner.po
#   git add po/de/avrunner.po

# ki18n_install() is called from the root CMakeLists.txt after
# add_subdirectory(po) with the correct path argument.
