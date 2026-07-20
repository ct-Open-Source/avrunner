#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
# SPDX-License-Identifier: GPL-3.0-or-later
# extract-messages.sh
#
# Extracts all translatable strings from the C++ source and generates
# (or updates) po/avrunner.pot, the master translation template.
#
# Requirements: xgettext (from gettext), find
#
# Usage:
#   ./extract-messages.sh            # run from repository root
#
# After generating the .pot, update an existing .po file with:
#   msgmerge --update po/de/avrunner.po po/avrunner.pot
#
# Create a new language:
#   msginit -i po/avrunner.pot -l de -o po/de/avrunner.po

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

POT="po/avrunner.pot"

echo "Extracting translatable strings into ${POT} ..."

# Step 1: Extract strings from KXmlGui .rc files.
# extractrc generates a small C++ file (rc.cpp) containing i18n()
# calls for each <text> element in the .rc files.  We deliberately
# use a stable relative filename ('rc.cpp' in the script directory)
# so the resulting .pot has reproducible source references —
# `mktemp` would produce random /tmp paths that change on every
# run and pollute the diff.
RC_CPP="rc.cpp"
trap 'rm -f "$RC_CPP"' EXIT
if command -v extractrc >/dev/null 2>&1; then
    find src -name "*.rc" | xargs extractrc > "$RC_CPP" 2>/dev/null || true
    echo "  extractrc: $(grep -c 'i18n' "$RC_CPP" || echo 0) string(s) from .rc files"
else
    # Fallback when KDE's extractrc is not installed (e.g. some CI
    # images, minimal dev containers).  Sed/grep cover the cases
    # avrunner uses today: <text>...</text> tags inside .rc files.
    # We do not handle ToolBar tooltips, action labels in the .rc,
    # or other <Action> attributes — extractrc is preferred and this
    # is just to keep the .pot honest when it isn't around.
    echo "  extractrc not found — using a minimal sed/grep fallback"
    find src -name "*.rc" -print0 | xargs -0 cat 2>/dev/null \
        | grep -oE '<text>[^<]+</text>' \
        | sed -E 's|<text>(.+)</text>|i18n("\1");|; s|&amp;|\&|g; s|&lt;|<|g; s|&gt;|>|g; s|&quot;|\\"|g' \
        > "$RC_CPP"
    echo "  fallback extract: $(grep -c 'i18n' "$RC_CPP" || echo 0) string(s) from .rc files"
fi

# Step 2: Collect all C++ source files under src/
mapfile -t SOURCES < <(find src -name "*.cpp" -o -name "*.h" | sort)
# Append the extractrc output if available.
if [ -n "$RC_CPP" ] && [ -s "$RC_CPP" ]; then
    SOURCES+=("$RC_CPP")
fi

xgettext \
    --language=C++ \
    --keyword=i18n \
    --keyword=i18nc:1c,2 \
    --keyword=i18np:1,2 \
    --keyword=i18ncp:1c,2,3 \
    --keyword=ki18n \
    --keyword=ki18nc:1c,2 \
    --keyword=ki18np:1,2 \
    --keyword=ki18ncp:1c,2,3 \
    --from-code=UTF-8 \
    --add-comments="i18n" \
    --package-name="avrunner" \
    --package-version="$(grep 'set(APP_VERSION' CMakeLists.txt | grep -oP '"\K[^"]+')" \
    --msgid-bugs-address="avrunner@example.com" \
    --copyright-holder="AVRunner contributors" \
    --output="$POT" \
    "${SOURCES[@]}"

# Note: deliberately *not* extracting Qt's tr(), QT_TR_NOOP() or
# QT_TRANSLATE_NOOP() — avrunner installs no QTranslator, so these
# would silently fall back to English at runtime even if extracted.
# Code that needs translation must use i18n() / ki18n() (KLocalizedString)
# instead.  See commit b8345e2 for the history of this drift.

echo "Done. ${POT} updated."

echo ""
echo "String count: $(grep -c '^msgid ' "$POT" || true)"
echo ""
echo "To update an existing translation:"
echo "  msgmerge --update po/<lang>/avrunner.po po/avrunner.pot"
echo ""
echo "To start a new translation:"
echo "  mkdir -p po/<lang>"
echo "  msginit -i po/avrunner.pot -l <lang> -o po/<lang>/avrunner.po"
