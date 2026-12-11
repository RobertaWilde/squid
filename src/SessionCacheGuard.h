/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#ifndef SQUID_SRC_SESSIONCACHEGUARD_H
#define SQUID_SRC_SESSIONCACHEGUARD_H

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

/**
 * Session-scoped private cache policy and session registry.
 *
 * The component is deliberately independent of the rest of Squid so that its
 * classification and invalidation rules can be exercised by a standalone
 * acceptance harness. The Squid-specific bridge (SessionCacheGuard.cc) feeds
 * it parsed HTTP header values and applies the returned cache-key scope and
 * purge tokens to the store.
 *
 * The three security invariants enforced here are:
 *
 *  1. Cache privacy classification follows session state: a request that
 *     carries a session credential is bound to that session; a request whose
 *     session has been logged out (or expired) is treated as untrusted and
 *     must not read or populate the session cache.
 *  2. Different sessions never share a cache namespace: every session gets a
 *     stable, distinct key scope, and logout removes the entries recorded for
 *     that session only.
 *  3. Cache hits stay consistent with origin content because the scope is part
 *     of the cache key and every logout/expiry/eviction returns the exact
 *     stored key tokens that must be released.
 */
namespace SessionCache {

/// Tunable policy values, populated from squid.conf by the Squid bridge.
struct Config {
    /// Master switch; when false the guard is completely inert and Squid
    /// behaves exactly as it did before the feature.
    bool enabled = true;
    /// Cookie name that carries the session identifier (case-sensitive).
    std::string cookieName = "SESSION";
    /// Request path (without query) that performs session logout.
    std::string logoutPath = "/logout";
    /// Sliding session/registry lifetime in seconds; non-positive disables
    /// time-based expiry in unit tests.
    int ttlSeconds = 3600;
    /// Maximum number of tracked sessions; oldest inactive session is evicted.
    std::size_t maxSessions = 10000;
    /// Maximum number of cache keys tracked per session for logout purges.
    std::size_t maxKeysPerSession = 4096;
};

/// Result of classifying one client request.
struct Classification {
    /// The request carried a session credential and is session-bound.
    bool sessionPresent = false;
    /// Normalized session identifier (never logged by the Squid bridge).
    std::string sessionId;
    /// Opaque, stable key-scope material (16 lowercase hex chars) mixed into
    /// the public cache key for every request of this session.
    std::string scope;
    /// This request targets the configured logout path.
    bool isLogout = false;
    /// The session is known to be logged out or its tombstone is active.
    bool loggedOut = false;
    /// Binary 16-byte store key tokens of entries that must be released now
    /// (logout, TTL expiry, or capacity eviction).
    std::vector<std::string> purgeKeys;
};

/// FNV-1a 64-bit hash used to derive an opaque scope from a session id.
/// It is a stable key-namespace separator, not a security boundary: session
/// isolation is provided by the distinct scope values and by purge decisions.
inline uint64_t
fnv1a64(std::string_view data)
{
    uint64_t hash = 0xcbf29ce484222325ULL;
    for (const unsigned char byte : data) {
        hash ^= byte;
        hash *= 0x100000001b3ULL;
    }
    return hash;
}

/// Returns the 16-character lowercase hex scope for a session identifier.
inline std::string
scopeForSession(const std::string &sessionId)
{
    static const char hexDigits[] = "0123456789abcdef";
    const uint64_t value = fnv1a64(sessionId);
    std::string scope(16, '0');
    for (std::size_t i = 0; i < 16; ++i)
        scope[15 - i] = hexDigits[(value >> (i * 4)) & 0xfULL];
    return scope;
}

/// Trims leading/trailing ASCII whitespace (OWS) from a string view.
inline std::string_view
trimOws(std::string_view text)
{
    const auto isOws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    std::size_t begin = 0;
    while (begin < text.size() && isOws(text[begin]))
        ++begin;
    std::size_t end = text.size();
    while (end > begin && isOws(text[end - 1]))
        --end;
    return text.substr(begin, end - begin);
}

/// Extracts the value of the named cookie from a raw Cookie header field.
/// Returns an empty string when the cookie is absent or has no value.
inline std::string
extractCookieValue(std::string_view cookieHeader, std::string_view name)
{
    if (cookieHeader.empty() || name.empty())
        return {};

    std::size_t searchFrom = 0;
    while (searchFrom <= cookieHeader.size()) {
        const std::size_t semi = cookieHeader.find(';', searchFrom);
        const std::string_view pair = cookieHeader.substr(
            searchFrom, semi == std::string_view::npos ? std::string_view::npos : semi - searchFrom);

        const std::size_t equals = pair.find('=');
        if (equals != std::string_view::npos) {
            const std::string_view rawName = trimOws(pair.substr(0, equals));
            if (rawName == name) {
                std::string_view value = trimOws(pair.substr(equals + 1));
                if (value.size() >= 2 && value.front() == '"' && value.back() == '"')
                    value = value.substr(1, value.size() - 2);
                return std::string(value);
            }
        }

        if (semi == std::string_view::npos)
            break;
        searchFrom = semi + 1;
    }
    return {};
}

/// Extracts the token from a Bearer Authorization header. Returns empty when
/// the scheme is absent or not Bearer (case-insensitive scheme comparison).
inline std::string
extractBearerToken(std::string_view authorizationHeader)
{
    const std::string_view trimmed = trimOws(authorizationHeader);
    const std::size_t space = trimmed.find(' ');
    if (space == std::string_view::npos)
        return {};

    std::string scheme(trimmed.substr(0, space));
    for (char &c : scheme) {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    }
    if (scheme != "bearer")
        return {};
    return std::string(trimOws(trimmed.substr(space + 1)));
}

/// Matches the configured logout path exactly or as a path prefix boundary.
inline bool
pathIsLogout(std::string_view path, std::string_view logoutPath)
{
    if (path.empty() || logoutPath.empty())
        return false;
    if (path == logoutPath)
        return true;
    if (logoutPath.back() == '/')
        return path.size() >= logoutPath.size() && path.compare(0, logoutPath.size(), logoutPath) == 0;
    return path.size() > logoutPath.size() &&
           path.compare(0, logoutPath.size(), logoutPath) == 0 &&
           path[logoutPath.size()] == '/';
}

/// Thread-safe session registry and request classifier.
class Guard {
public:
    Config config;

    /**
     * Classifies one request and applies any state transition it implies
     * (session touch, logout tombstone, TTL sweep, capacity eviction).
     * \param nowSeconds injectable clock for deterministic tests; -1 uses
     *                    the wall clock.
     */
    Classification inspect(std::string_view cookieHeader,
                           std::string_view authorizationHeader,
                           std::string_view requestPath,
                           int64_t nowSeconds = -1);

    /// Records a published session-scoped cache entry key (16 raw bytes) so
    /// that logout/expiry can release it precisely.
    void rememberStoredKey(const std::string &sessionId, const std::string &key16);

    /// Number of currently tracked sessions (tests/introspection).
    std::size_t sessionCount() const;

    /// Whether the session has an active logout tombstone (tests).
    bool sessionLoggedOut(const std::string &sessionId, int64_t nowSeconds = -1) const;

    /// Clears all state (tests).
    void resetForTests();

private:
    enum class SessionState { Active, LoggedOut };

    struct Session {
        SessionState state = SessionState::Active;
        int64_t lastSeen = 0;
        uint64_t sequence = 0;
        std::unordered_set<std::string> keys;
    };

    void sweepLocked(int64_t now, std::vector<std::string> &purgeKeys);
    void evictOldestLocked(std::vector<std::string> &purgeKeys);
    static void collectKeysLocked(const Session &session, std::vector<std::string> &out);

    mutable std::mutex mutex_;
    std::unordered_map<std::string, Session> sessions_;
    /// Monotonic ordering index -> session id, for LRU eviction.
    std::map<uint64_t, std::string> lruOrder_;
    uint64_t sequenceCounter_ = 0;
};

/// Process-wide guard instance.
Guard &theGuard();

} // namespace SessionCache

// Inline implementation (header-only core keeps the acceptance harness
// dependency-free and lets the Squid bridge share the same code).

namespace SessionCache {

inline Guard &
theGuard()
{
    static Guard guard;
    return guard;
}

inline void
Guard::collectKeysLocked(const Session &session, std::vector<std::string> &out)
{
    for (const std::string &key : session.keys)
        out.push_back(key);
}

inline void
Guard::sweepLocked(int64_t now, std::vector<std::string> &purgeKeys)
{
    if (config.ttlSeconds <= 0)
        return;
    const int64_t ttl = static_cast<int64_t>(config.ttlSeconds);
    for (auto it = sessions_.begin(); it != sessions_.end();) {
        Session &session = it->second;
        if (now - session.lastSeen >= ttl) {
            collectKeysLocked(session, purgeKeys);
            lruOrder_.erase(session.sequence);
            it = sessions_.erase(it);
        } else {
            ++it;
        }
    }
}

inline void
Guard::evictOldestLocked(std::vector<std::string> &purgeKeys)
{
    if (lruOrder_.empty())
        return;
    const auto orderIt = lruOrder_.begin();
    const std::string id = orderIt->second;
    lruOrder_.erase(orderIt);
    auto sessionIt = sessions_.find(id);
    if (sessionIt != sessions_.end()) {
        collectKeysLocked(sessionIt->second, purgeKeys);
        sessions_.erase(sessionIt);
    }
}

inline Classification
Guard::inspect(std::string_view cookieHeader,
               std::string_view authorizationHeader,
               std::string_view requestPath,
               int64_t nowSeconds)
{
    Classification result;
    if (!config.enabled)
        return result;

    std::string id = extractCookieValue(cookieHeader, config.cookieName);
    if (id.empty())
        id = extractBearerToken(authorizationHeader);
    if (id.empty())
        return result;

    const int64_t now = nowSeconds >= 0 ? nowSeconds : static_cast<int64_t>(std::time(nullptr));

    result.sessionPresent = true;
    result.sessionId = id;
    result.scope = scopeForSession(id);
    result.isLogout = pathIsLogout(requestPath, config.logoutPath);

    std::lock_guard<std::mutex> lock(mutex_);

    sweepLocked(now, result.purgeKeys);

    auto sessionIt = sessions_.find(id);
    if (sessionIt == sessions_.end()) {
        if (sessions_.size() >= config.maxSessions)
            evictOldestLocked(result.purgeKeys);

        Session session;
        session.state = SessionState::Active;
        session.lastSeen = now;
        session.sequence = ++sequenceCounter_;
        auto inserted = sessions_.emplace(id, std::move(session));
        sessionIt = inserted.first;
        lruOrder_.emplace(sessionIt->second.sequence, id);
    } else {
        Session &existing = sessionIt->second;
        lruOrder_.erase(existing.sequence);
        existing.lastSeen = now;
        existing.sequence = ++sequenceCounter_;
        lruOrder_.emplace(existing.sequence, id);
    }

    Session &session = sessionIt->second;
    if (result.isLogout) {
        session.state = SessionState::LoggedOut;
        result.loggedOut = true;
        collectKeysLocked(session, result.purgeKeys);
        session.keys.clear();
    } else if (session.state == SessionState::LoggedOut) {
        // The logout tombstone is still within its TTL (sweep removed expired
        // ones above): the revoked credential must keep missing the cache.
        result.loggedOut = true;
    }

    return result;
}

inline void
Guard::rememberStoredKey(const std::string &sessionId, const std::string &key16)
{
    if (!config.enabled || sessionId.empty() || key16.size() != 16)
        return;

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = sessions_.find(sessionId);
    if (it == sessions_.end() || it->second.state == SessionState::LoggedOut)
        return;
    Session &session = it->second;
    if (session.keys.size() >= config.maxKeysPerSession)
        return;
    session.keys.insert(key16);
}

inline std::size_t
Guard::sessionCount() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return sessions_.size();
}

inline bool
Guard::sessionLoggedOut(const std::string &sessionId, int64_t nowSeconds) const
{
    const int64_t now = nowSeconds >= 0 ? nowSeconds : static_cast<int64_t>(std::time(nullptr));
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = sessions_.find(sessionId);
    if (it == sessions_.end())
        return false;
    if (config.ttlSeconds > 0 && now - it->second.lastSeen >= static_cast<int64_t>(config.ttlSeconds))
        return false;
    return it->second.state == SessionState::LoggedOut;
}

inline void
Guard::resetForTests()
{
    std::lock_guard<std::mutex> lock(mutex_);
    sessions_.clear();
    lruOrder_.clear();
    sequenceCounter_ = 0;
}

} // namespace SessionCache

#endif /* SQUID_SRC_SESSIONCACHEGUARD_H */
