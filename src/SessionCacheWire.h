/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#ifndef SQUID_SRC_SESSIONCACHEWIRE_H
#define SQUID_SRC_SESSIONCACHEWIRE_H

class HttpRequest;
class StoreEntry;

/**
 * Squid-side adapter for the SessionCache policy core (SessionCacheGuard.h).
 *
 * The wire layer translates parsed HTTP requests and store entries into the
 * dependency-free policy API and applies the resulting cache-key scope and
 * store invalidations.
 */
namespace SessionCacheWire {

/// Classifies a client request at the start of request processing, sets the
/// per-session cache-key scope on the request, and performs any logout or
/// expiry purges demanded by the registry.
void applyToRequest(HttpRequest &request);

/// Records the cache key of an entry that just became public under a
/// session-scoped key, so later logout/expiry can release it.
void registerPublishedEntry(const HttpRequest &request, const StoreEntry &entry);

} // namespace SessionCacheWire

#endif /* SQUID_SRC_SESSIONCACHEWIRE_H */
