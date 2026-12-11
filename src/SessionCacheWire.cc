/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#include "squid.h"

#include "globals.h"
#include "hash.h"
#include "HttpRequest.h"
#include "HttpHeader.h"
#include "md5.h"
#include "SessionCacheGuard.h"
#include "SessionCacheWire.h"
#include "SquidConfig.h"
#include "Store.h"
#include "store_key_md5.h"
#include "sbuf/SBuf.h"

namespace SessionCacheWire {

namespace {

std::string
headerString(const HttpRequest &request, const Http::HdrType type)
{
    const char *value = request.header.getStr(type);
    return value ? std::string(value) : std::string();
}

/// Extracts the request path without query/fragment. AnyP::Uri::path() already
/// excludes the query for parsed URIs; the trimming here is defensive for
/// callers that supply a raw request target.
std::string
requestPath(const HttpRequest &request)
{
    const SBuf &path = request.url.path();
    std::string result(path.rawContent(), path.length());
    const std::size_t cut = result.find_first_of("?#");
    if (cut != std::string::npos)
        result.resize(cut);
    return result;
}

/// Copies squid.conf settings into the policy core. Called per request so
/// reconfiguration takes effect without restarting the guard.
void
syncConfig()
{
    SessionCache::Config &config = SessionCache::theGuard().config;
    config.enabled = (Config.onoff.session_cache != 0);
    if (Config.sessionCacheCookieName && *Config.sessionCacheCookieName)
        config.cookieName = Config.sessionCacheCookieName;
    if (Config.sessionCacheLogoutPath && *Config.sessionCacheLogoutPath)
        config.logoutPath = Config.sessionCacheLogoutPath;
    if (Config.sessionCacheTtlSeconds > 0)
        config.ttlSeconds = Config.sessionCacheTtlSeconds;
    if (Config.sessionCacheMaxSessions > 0)
        config.maxSessions = static_cast<std::size_t>(Config.sessionCacheMaxSessions);
}

/// Releases store entries identified by raw 16-byte cache key tokens.
int
purgeStoreKeys(const std::vector<std::string> &keys)
{
    int released = 0;
    for (const std::string &key : keys) {
        if (key.size() != SQUID_MD5_DIGEST_LENGTH)
            continue;
        auto *entry = static_cast<StoreEntry *>(hash_lookup(store_table, key.data()));
        if (!entry)
            continue;
        debugs(20, 3, "Session cache: releasing entry " << entry->url());
        entry->release(true);
        ++released;
    }
    return released;
}

} // anonymous namespace

void
applyToRequest(HttpRequest &request)
{
    syncConfig();
    SessionCache::Guard &guard = SessionCache::theGuard();

    if (!guard.config.enabled) {
        request.sessionCacheScope.clear();
        request.sessionCacheId.clear();
        request.sessionCacheLoggedOut = false;
        return;
    }

    const std::string cookie = headerString(request, Http::HdrType::COOKIE);
    const std::string authorization = headerString(request, Http::HdrType::AUTHORIZATION);
    const std::string path = requestPath(request);

    const SessionCache::Classification classification =
        guard.inspect(cookie, authorization, path);

    request.sessionCacheLoggedOut = classification.loggedOut;
    if (classification.sessionPresent) {
        request.sessionCacheScope = SBuf(classification.scope.c_str());
        request.sessionCacheId = SBuf(classification.sessionId.c_str());
    } else {
        request.sessionCacheScope.clear();
        request.sessionCacheId.clear();
    }

    // A logout request or a request carrying a revoked session must never
    // create a fresh cacheable entry under the old session namespace.
    if (classification.isLogout || classification.loggedOut)
        request.flags.cachable.veto();

    if (!classification.purgeKeys.empty()) {
        const int released = purgeStoreKeys(classification.purgeKeys);
        debugs(85, DBG_IMPORTANT,
               "Session cache: session scope " << classification.scope <<
               (classification.isLogout ? " logged out" : " expired/evicted") <<
               ", released " << released << " cached private entry(ies)");
    } else if (classification.isLogout) {
        debugs(85, DBG_IMPORTANT,
               "Session cache: logout observed for session scope " <<
               classification.scope << "; no tracked entries to release");
    } else if (classification.loggedOut) {
        debugs(85, 3, "Session cache: request uses logged-out session scope " <<
               classification.scope << "; cache lookup bypassed");
    }
}

void
registerPublishedEntry(const HttpRequest &request, const StoreEntry &entry)
{
    if (!Config.onoff.session_cache || request.sessionCacheId.isEmpty())
        return;

    const cache_key *key = entry.publicKey();
    if (!key)
        return;

    const std::string keyToken(reinterpret_cast<const char *>(key), SQUID_MD5_DIGEST_LENGTH);
    SessionCache::theGuard().rememberStoredKey(
        std::string(request.sessionCacheId.rawContent(), request.sessionCacheId.length()),
        keyToken);
}

} // namespace SessionCacheWire
