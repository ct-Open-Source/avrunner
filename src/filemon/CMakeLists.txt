# SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
# SPDX-License-Identifier: GPL-3.0-or-later

# avrunner-filemon: standalone C binary, no Qt/KDE dependencies.
#
# KDECompilerSettings contaminates CMAKE_C_FLAGS and CMAKE_CXX_FLAGS with
# C++-only warning flags (-Wzero-as-null-pointer-constant, -Wsuggest-override,
# -Wnon-virtual-dtor, etc.).  These are rejected by the C compiler and cause
# a silent compile failure.  We override CMAKE_C_FLAGS in this directory scope
# so the helper gets clean, C-only flags.

set(CMAKE_C_FLAGS "-Wall -Wextra -Wno-unused-parameter")
set(CMAKE_C_FLAGS_RELEASE "-O2 -DNDEBUG")
set(CMAKE_C_FLAGS_RELWITHDEBINFO "-O2 -g -DNDEBUG")
set(CMAKE_C_FLAGS_DEBUG "-g")

add_executable(avrunner-filemon avrunner-filemon.c)
target_link_libraries(avrunner-filemon pthread)

set_target_properties(avrunner-filemon PROPERTIES
    AUTOMOC OFF
    AUTOUIC OFF
    AUTORCC OFF
    LINKER_LANGUAGE C
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

install(TARGETS avrunner-filemon DESTINATION ${KDE_INSTALL_BINDIR})
