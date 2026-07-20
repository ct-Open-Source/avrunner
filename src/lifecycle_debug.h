// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once
// ── Lifecycle debug helpers ───────────────────────────────────────────────────
// Compile with -DAVRUNNER_DEBUG_LIFECYCLE to enable.
// Usage: place LIFECYCLE_CTOR / LIFECYCLE_DTOR in constructors / destructors.
// Output goes to stderr via fprintf so it is visible even if Qt's logging
// infrastructure has already been torn down during application exit.

#ifdef AVRUNNER_DEBUG_LIFECYCLE
#  include <cstdio>
#  include <typeinfo>
#  define LIFECYCLE_CTOR(tag) \
     std::fprintf(stderr, "[LIFECYCLE] ++ %s  %p\n", (tag), static_cast<void*>(this))
#  define LIFECYCLE_DTOR(tag) \
     std::fprintf(stderr, "[LIFECYCLE] -- %s  %p\n", (tag), static_cast<void*>(this))
#  define LIFECYCLE_MSG(tag, msg) \
     std::fprintf(stderr, "[LIFECYCLE] ## %s  %p  %s\n", (tag), static_cast<void*>(this), (msg))
#else
#  define LIFECYCLE_CTOR(tag)       do {} while(false)
#  define LIFECYCLE_DTOR(tag)       do {} while(false)
#  define LIFECYCLE_MSG(tag, msg)   do {} while(false)
#endif
