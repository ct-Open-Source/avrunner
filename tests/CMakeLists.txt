# SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
# SPDX-License-Identifier: GPL-3.0-or-later

find_package(Qt6 REQUIRED COMPONENTS Test)

include(ECMAddTests)

# Helper macro: build a test, compiling only the needed source files.
function(avrunner_add_test _testname)
    cmake_parse_arguments(ARG "" "" "SRCS;LIBS" ${ARGN})

    ecm_add_test(
        ${_testname}.cpp
        ${ARG_SRCS}
        TEST_NAME          ${_testname}
        LINK_LIBRARIES
            Qt6::Test
            Qt6::Core
            ${ARG_LIBS}
        NAME_PREFIX        "avrunner-"
    )

    target_include_directories(${_testname} PRIVATE
        ${CMAKE_SOURCE_DIR}/src
    )

    # Tests are built without KI18n; provide a minimal i18n stub.
    target_compile_definitions(${_testname} PRIVATE AVRUNNER_NO_KI18N)
endfunction()

# ── Test executables ──────────────────────────────────────────────────────────

avrunner_add_test(tst_outputparser
    SRCS ${CMAKE_SOURCE_DIR}/src/outputparser.cpp
)

avrunner_add_test(tst_resultaggregator
    SRCS
        ${CMAKE_SOURCE_DIR}/src/outputparser.cpp
        ${CMAKE_SOURCE_DIR}/src/resultaggregator.cpp
)

avrunner_add_test(tst_resultmodel
    SRCS ${CMAKE_SOURCE_DIR}/src/resultmodel.cpp
    LIBS Qt6::Gui
)

avrunner_add_test(tst_scanreport
    SRCS
)

avrunner_add_test(tst_scanargs
    SRCS
)

# ── Integration test: ProcessController ↔ real ClamAV ────────────────────────
# Disabled by default so CI stays green without ClamAV installed.
# Enable with: cmake -DBUILD_INTEGRATION_TESTS=ON ..
# Run with:    ctest -L integration
option(BUILD_INTEGRATION_TESTS "Build integration tests (require ClamAV)" OFF)

if(BUILD_INTEGRATION_TESTS)
    avrunner_add_test(tst_processcontroller_clamav
        SRCS
            ${CMAKE_SOURCE_DIR}/src/processcontroller.cpp
            ${CMAKE_SOURCE_DIR}/src/outputparser.cpp
            ${CMAKE_SOURCE_DIR}/src/resultaggregator.cpp
    )
    set_tests_properties(avrunner-tst_processcontroller_clamav PROPERTIES
        LABELS   "integration"
        TIMEOUT  120
    )
endif()
