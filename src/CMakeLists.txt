# SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
# SPDX-License-Identifier: GPL-3.0-or-later

set(AVRUNNER_SRCS
    main.cpp
    mainwindow.cpp
    scannertab.cpp
    targetlistwidget.cpp
    processcontroller.cpp
    powerinhibitor.cpp
    resourcemonitor.cpp
    logview.cpp
    outputparser.cpp
    mountmanager.cpp
    resultaggregator.cpp
    resultmodel.cpp
    resultwidget.cpp
    pathelidedelegate.cpp
    consolidatedmodel.cpp
    consolidatedwidget.cpp
    skippedmodel.cpp
    combinedresultswidget.cpp
    hashutils.cpp
    adsutils.cpp
    htmlreportgenerator.cpp
    partitionselectdialog.cpp
    bitlockerdialog.cpp
    scanoptionsdialog.cpp
    managescannersdialog.cpp
    filecountmonitor.cpp
    scansession.cpp
    headlessrunner.cpp
    scanorchestrator.cpp
    pipelinerunner.cpp
    pipelinecontext.cpp
    filecountjob.cpp
    fuseproxyjob.cpp
    nsrldatabase.cpp
    cleandialog.cpp
    healthchecker.cpp
    workflowstepper.cpp
    desinfectdmount.cpp
    placesintegration.cpp
    filemanagerlaunch.cpp
    fileactions.cpp
    config/avconfig.cpp
)

set(AVRUNNER_HDRS
    mainwindow.h
    scannertab.h
    targetlistwidget.h
    processcontroller.h
    powerinhibitor.h
    resourcemonitor.h
    resourcewarningformatter.h
    logview.h
    lifecycle_debug.h
    outputparser.h
    mountmanager.h
    scanresult.h
    scanreportformatter.h
    scanoptionfilter.h
    resultaggregator.h
    resultmodel.h
    findingcellroles.h
    findingtableview.h
    uimetrics.h
    resultwidget.h
    consolidatedmodel.h
    consolidatedwidget.h
    skippedmodel.h
    combinedresultswidget.h
    hashutils.h
    adsutils.h
    htmlreportgenerator.h
    partitionselectdialog.h
    bitlockerdialog.h
    scanoptionsdialog.h
    managescannersdialog.h
    filecountmonitor.h
    scansession.h
    headlessrunner.h
    scanorchestrator.h
    orchestratorjob.h
    pipelinerunner.h
    pipelinecontext.h
    scanjob.h
    updatejob.h
    filecountjob.h
    fuseproxyjob.h
    nsrldatabase.h
    teardownjob.h
    prepareresultsjob.h
    cleandialog.h
    desinfectdmount.h
    placesintegration.h
    filemanagerlaunch.h
    fileactions.h
    config/avconfig.h
    config/scannerprofile.h
    config/scanoptions.h
)

add_executable(${APP_ID} ${AVRUNNER_SRCS} ${AVRUNNER_HDRS})

target_include_directories(${APP_ID} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
)

target_link_libraries(${APP_ID} PRIVATE
    Qt6::Core
    Qt6::Widgets
    Qt6::DBus
    Qt6::Network
    KF6::CoreAddons
    KF6::ConfigCore
    KF6::ConfigGui
    KF6::WidgetsAddons
    KF6::XmlGui
    KF6::I18n
    KF6::KIOFileWidgets  # KFilePlacesModel for Dolphin Places sidebar integration
    KF6::KIOGui          # KIO::ApplicationLauncherJob (file-actions context menu)
    KF6::Service         # KService (resolve configured 'Open With' apps)
    #KF6::Solid  # replaced by lsblk-based partition discovery
)

# ── KXmlGui resource file ─────────────────────────────────────────────────────
# Install the RC file into the data directory so setupGUI() can find it at
# runtime (installed builds).
install(FILES avrunnerui.rc
    DESTINATION ${KDE_INSTALL_KXMLGUIDIR}/avrunner
)

# Build-tree: copy RC into <build_root>/share/kxmlgui5/<APP_ID>/avrunnerui.rc
# so that ensureXmlGuiPath() in main.cpp can locate it via KXMLGUI_PATH
# without a prior cmake --install.
#
# We deliberately avoid  $<TARGET_FILE_DIR>/<APP_ID>  because
# $<TARGET_FILE_DIR> resolves to  build/bin/  and APP_ID is "avrunner",
# which would create  build/bin/avrunner/  – a directory with the same
# name as the executable, causing the linker post-step to fail.
# Using the share/ subtree mirrors the real install layout and avoids
# that collision.
add_custom_command(TARGET ${APP_ID} POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory
        "$<TARGET_FILE_DIR:${APP_ID}>/../share/kxmlgui5/${APP_ID}"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_CURRENT_SOURCE_DIR}/avrunnerui.rc"
        "$<TARGET_FILE_DIR:${APP_ID}>/../share/kxmlgui5/${APP_ID}/avrunnerui.rc"
    COMMENT "Mirroring avrunnerui.rc into build tree for developer workflow"
)

# ── Binary ────────────────────────────────────────────────────────────────────
install(TARGETS ${APP_ID} DESTINATION ${KDE_INSTALL_BINDIR})
