// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QString>

namespace AVRunner {

/**
 * @brief Result of a DESINFECT_D mount/lookup attempt.
 *
 * Reports both whether the partition exists at all and, if so, where
 * it is currently reachable on the filesystem.  Callers can use the
 * distinction to compose more helpful error messages.
 */
struct DesinfectDStatus
{
    /// True if a partition with label DESINFECT_D exists in lsblk output,
    /// regardless of whether mounting it succeeded.
    bool partitionExists { false };

    /// Mount point of the DESINFECT_D partition.  Empty if not mounted
    /// and mounting was either not attempted or failed.
    QString mountPoint;
};

/**
 * @brief Locate the DESINFECT_D partition, optionally mounting it.
 *
 * Looks for a partition with the filesystem label `DESINFECT_D` in the
 * output of `lsblk`.  If already mounted, returns its mount point
 * directly.  If not mounted and @p mountIfNeeded is true, mounts it
 * read-write into a temporary directory via the avrunner Polkit
 * mechanism (no GUI prompt — the avrunner Polkit rule
 * `de.ct.avrunner.*` is configured to allow all such actions for active
 * local sessions).
 *
 * Mount options use the current user's uid/gid so that files can be
 * written by the running avrunner process without root privileges.
 *
 * Once mounted, the partition stays mounted for the rest of the
 * avrunner session.  Cleanup happens through the normal session
 * teardown path; callers do not need to unmount manually.
 *
 * @param mountIfNeeded  If true and the partition is found but not
 *                       mounted, attempt to mount it.  If false, only
 *                       reports the current state without side effects.
 *
 * @return Status with `partitionExists` and `mountPoint`.  On success
 *         `mountPoint` is non-empty and points to a writable
 *         directory.  On failure `mountPoint` is empty; inspect
 *         `partitionExists` to decide whether the user can do anything
 *         about it (re-insert the stick, etc.).
 *
 * Implementation detail: uses lsblk -J -o NAME,LABEL,MOUNTPOINT to
 * find the partition (same approach as the shutdown export logic in
 * MainWindow).  Mount happens via pkexec + avrunner-run-as-root
 * /bin/mount, which is whitelisted in the avrunner-run-as-root
 * helper script.
 */
DesinfectDStatus locateDesinfectD(bool mountIfNeeded);

} // namespace AVRunner
