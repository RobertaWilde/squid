/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

/*
 * Acceptance tests for the session-scoped private cache policy core
 * (SessionCacheGuard.h). Standalone harness with no cppunit/Squid
 * dependencies; also registered in src/Makefile.am as a check program.
 */

#include "SessionCacheGuard.h"

#include <atomic>
#include <cstdint>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace sc = SessionCache;

namespace {

int g_failures = 0;

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::cerr << "CHECK failed: " << #condition << " at " << __FILE__ << ':' << __LINE__ << '\n'; \
        ++g_failures; \
    } \
} while (0)

#define CHECK_EQ(actual, expected) do { \
    const auto actualValue = (actual); \
    const auto expectedValue = (expected); \
    if (actualValue != expectedValue) { \
        std::cerr << "CHECK_EQ failed: " << #actual << "=" << actualValue \
                  << " expected " << expectedValue << " at " << __FILE__ << ':' << __LINE__ << '\n'; \
        ++g_failures; \
    } \
} while (0)

const std::string kKeyA(16, 'a');
const std::string kKeyB(16, 'b');

int
testCookieAndAuthExtraction()
{
    CHECK_EQ(sc::extractCookieValue("SESSION=alice-token; theme=dark", "SESSION"), "alice-token");
    CHECK_EQ(sc::extractCookieValue("theme=dark; SESSION=bob%20token; x=1", "SESSION"), "bob%20token");
    CHECK_EQ(sc::extractCookieValue("SESSION=\"quoted-value\"", "SESSION"), "quoted-value");
    CHECK_EQ(sc::extractCookieValue("  SESSION = spaced-value ; other=1", "SESSION"), "spaced-value");
    CHECK_EQ(sc::extractCookieValue("session=lowercase", "SESSION"), ""); // case-sensitive name
    CHECK_EQ(sc::extractCookieValue("OTHER=1", "SESSION"), "");
    CHECK_EQ(sc::extractCookieValue("", "SESSION"), "");

    CHECK_EQ(sc::extractBearerToken("Bearer abc123"), "abc123");
    CHECK_EQ(sc::extractBearerToken("bearer  xyz "), "xyz");
    CHECK_EQ(sc::extractBearerToken("Basic ZGVtby "), "");
    CHECK_EQ(sc::extractBearerToken("Bearer"), "");
    return 0;
}

int
testLogoutPathMatching()
{
    CHECK(sc::pathIsLogout("/logout", "/logout"));
    CHECK(sc::pathIsLogout("/logout/confirm", "/logout"));
    CHECK(!sc::pathIsLogout("/logoutary", "/logout"));
    CHECK(!sc::pathIsLogout("/dashboard", "/logout"));
    CHECK(sc::pathIsLogout("/admin/logout/", "/admin/logout"));
    CHECK(sc::pathIsLogout("/admin/logout/now", "/admin/logout/"));
    CHECK(!sc::pathIsLogout("/admin/login", "/admin/logout/"));
    return 0;
}

int
testScopeStableAndDistinct()
{
    const std::string scopeAlice = sc::scopeForSession("alice-token");
    const std::string scopeAliceAgain = sc::scopeForSession("alice-token");
    const std::string scopeBob = sc::scopeForSession("bob-token");
    CHECK_EQ(scopeAlice.size(), 16u);
    CHECK_EQ(scopeAlice, scopeAliceAgain);
    CHECK(scopeAlice != scopeBob);
    for (char c : scopeAlice)
        CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    return 0;
}

int
testLogoutInvalidatesOnlyOwningSession()
{
    sc::Guard &guard = sc::theGuard();
    guard.resetForTests();
    guard.config = sc::Config{};
    guard.config.ttlSeconds = 0; // deterministic: no time-based sweep

    const auto alice = guard.inspect("SESSION=alice-token", "", "/dashboard", 100);
    CHECK(alice.sessionPresent);
    CHECK(!alice.loggedOut);
    CHECK(!alice.isLogout);
    CHECK_EQ(alice.scope, sc::scopeForSession("alice-token"));

    const auto bob = guard.inspect("SESSION=bob-token", "", "/dashboard", 100);
    CHECK(bob.sessionPresent);
    CHECK(alice.scope != bob.scope);

    guard.rememberStoredKey("alice-token", kKeyA);
    guard.rememberStoredKey("bob-token", kKeyB);
    CHECK_EQ(guard.sessionCount(), 2u);

    // Alice logs out through the proxy.
    const auto logout = guard.inspect("SESSION=alice-token", "", "/logout", 101);
    CHECK(logout.isLogout);
    CHECK(logout.loggedOut);
    CHECK_EQ(logout.purgeKeys.size(), 1u);
    CHECK_EQ(logout.purgeKeys.front(), kKeyA);
    CHECK(guard.sessionLoggedOut("alice-token", 101));
    CHECK(!guard.sessionLoggedOut("bob-token", 101));

    // Reopening the private page with the revoked credential must be marked
    // logged out and must not return purge tokens again (keys already cleared).
    const auto reopen = guard.inspect("SESSION=alice-token", "", "/dashboard", 102);
    CHECK(reopen.sessionPresent);
    CHECK(reopen.loggedOut);
    CHECK(reopen.purgeKeys.empty());

    // Bob's entries are untouched and his requests remain active.
    const auto bobAgain = guard.inspect("SESSION=bob-token", "", "/profile", 102);
    CHECK(!bobAgain.loggedOut);
    CHECK(bobAgain.purgeKeys.empty());
    CHECK_EQ(guard.sessionCount(), 2u);

    // A new session (e.g. Alice re-logs-in with a new token) gets a fresh scope.
    const auto aliceNew = guard.inspect("SESSION=alice-new-token", "", "/dashboard", 103);
    CHECK(!aliceNew.loggedOut);
    CHECK(aliceNew.scope != alice.scope);
    return 0;
}

int
testTtlExpiryPurgesEntries()
{
    sc::Guard &guard = sc::theGuard();
    guard.resetForTests();
    guard.config = sc::Config{};
    guard.config.ttlSeconds = 10;

    const auto first = guard.inspect("SESSION=old-token", "", "/dashboard", 100);
    CHECK(first.sessionPresent);
    guard.rememberStoredKey("old-token", kKeyA);

    // Within TTL: still active, no purge.
    const auto fresh = guard.inspect("SESSION=old-token", "", "/dashboard", 109);
    CHECK(!fresh.loggedOut);
    CHECK(fresh.purgeKeys.empty());

    // After an idle gap >= TTL (the t=109 access refreshed lastSeen), the
    // sweep releases tracked keys and the id starts a new session.
    const auto expired = guard.inspect("SESSION=old-token", "", "/dashboard", 120);
    CHECK_EQ(expired.purgeKeys.size(), 1u);
    CHECK_EQ(expired.purgeKeys.front(), kKeyA);
    CHECK(!expired.loggedOut);
    CHECK_EQ(guard.sessionCount(), 1u);
    return 0;
}

int
testCapacityEvictionBounded()
{
    sc::Guard &guard = sc::theGuard();
    guard.resetForTests();
    guard.config = sc::Config{};
    guard.config.ttlSeconds = 0;
    guard.config.maxSessions = 2;

    guard.inspect("SESSION=one", "", "/a", 1);
    guard.rememberStoredKey("one", kKeyA);
    guard.inspect("SESSION=two", "", "/b", 2);
    guard.rememberStoredKey("two", kKeyB);
    CHECK_EQ(guard.sessionCount(), 2u);

    // Inserting the third session evicts the LRU ("one") and returns its key.
    const auto third = guard.inspect("SESSION=three", "", "/c", 3);
    CHECK_EQ(guard.sessionCount(), 2u);
    CHECK_EQ(third.purgeKeys.size(), 1u);
    CHECK_EQ(third.purgeKeys.front(), kKeyA);
    CHECK(!guard.sessionLoggedOut("two", 3));
    return 0;
}

int
testDisabledIsInert()
{
    sc::Guard &guard = sc::theGuard();
    guard.resetForTests();
    guard.config = sc::Config{};
    guard.config.enabled = false;

    const auto result = guard.inspect("SESSION=alice", "Bearer t", "/logout", 1);
    CHECK(!result.sessionPresent);
    CHECK(result.scope.empty());
    CHECK(!result.isLogout);
    CHECK(result.purgeKeys.empty());
    guard.rememberStoredKey("alice", kKeyA); // must be ignored
    CHECK_EQ(guard.sessionCount(), 0u);
    return 0;
}

int
testConcurrentAccess()
{
    sc::Guard &guard = sc::theGuard();
    guard.resetForTests();
    guard.config = sc::Config{};
    guard.config.ttlSeconds = 3600;
    guard.config.maxSessions = 256;

    std::atomic<int> errors{0};
    std::vector<std::thread> threads;
    constexpr int kThreads = 8;
    constexpr int kIterations = 200;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&guard, &errors, t]() {
            for (int i = 0; i < kIterations; ++i) {
                const std::string id = "session-" + std::to_string(t % 4) + "-" + std::to_string(i % 17);
                const std::string cookie = "SESSION=" + id;
                const auto page = guard.inspect(cookie, "", "/dashboard", 1000 + i);
                if (!page.sessionPresent || page.scope.empty()) {
                    ++errors;
                    continue;
                }
                std::string key(16, static_cast<char>((t + i) & 0xff));
                guard.rememberStoredKey(id, key);
                if (i % 50 == 0) {
                    const auto logout = guard.inspect(cookie, "", "/logout", 2000 + i);
                    if (!logout.isLogout || !logout.loggedOut)
                        ++errors;
                }
            }
        });
    }
    for (auto &thread : threads)
        thread.join();

    CHECK_EQ(errors.load(), 0);
    CHECK(guard.sessionCount() <= guard.config.maxSessions);
    return 0;
}

} // namespace

int
main()
{
    testCookieAndAuthExtraction();
    testLogoutPathMatching();
    testScopeStableAndDistinct();
    testLogoutInvalidatesOnlyOwningSession();
    testTtlExpiryPurgesEntries();
    testCapacityEvictionBounded();
    testDisabledIsInert();
    testConcurrentAccess();

    if (g_failures != 0) {
        std::cerr << "testSessionCacheGuard: " << g_failures << " check(s) failed\n";
        return 1;
    }
    std::cout << "testSessionCacheGuard: all checks passed\n";
    return 0;
}
