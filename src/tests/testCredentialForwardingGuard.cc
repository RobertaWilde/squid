#include "security/CredentialForwardingGuard.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace cfg = CredentialForwarding;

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
        std::cerr << "CHECK_EQ failed: " << #actual << "=" << static_cast<long long>(actualValue) \
                  << " expected " << static_cast<long long>(expectedValue) << " at " << __FILE__ << ':' \
                  << __LINE__ << '\n'; \
        ++g_failures; \
    } \
} while (0)

cfg::ForwardingRequest
makeRequest(cfg::HeaderKind kind, cfg::RouteClass route, std::string_view credential,
            const cfg::Authority &destination, const cfg::Authority &owner = cfg::Authority{},
            bool configuredPeer = false, bool explicitGrant = false)
{
    cfg::ForwardingRequest request;
    request.kind = kind;
    request.headerName = kind == cfg::HeaderKind::ProxyAuthorization ?
        "Proxy-Authorization" : "Authorization";
    request.credential = credential;
    request.route = route;
    request.destination = destination;
    request.owner = owner;
    request.destinationIsConfiguredPeer = configuredPeer;
    request.explicitPolicyGrant = explicitGrant;
    return request;
}

int
testAuthorityParsing()
{
    const cfg::Authority httpDefault("http://Example.COM/path?x=1#f");
    CHECK(httpDefault.valid);
    CHECK(httpDefault.hostView() == "example.com");
    CHECK_EQ(httpDefault.port, 80);
    CHECK(!httpDefault.explicitPort);
    CHECK(!httpDefault.secure);

    const cfg::Authority httpsExplicit("https://Example.COM:8443/path");
    CHECK(httpsExplicit.valid);
    CHECK(httpsExplicit.hostView() == "example.com");
    CHECK_EQ(httpsExplicit.port, 8443);
    CHECK(httpsExplicit.explicitPort);
    CHECK(httpsExplicit.secure);

    const cfg::Authority ipv6("[2001:DB8::1]:8443");
    CHECK(ipv6.valid);
    CHECK(ipv6.hostView() == "2001:db8::1");
    CHECK_EQ(ipv6.port, 8443);

    CHECK(!cfg::Authority("http://bad host/").valid);
    CHECK(!cfg::Authority("http://[::1").valid);
    CHECK(!cfg::Authority("http://[::1]extra").valid);
    CHECK(!cfg::Authority("http://example.com:99999/").valid);
    CHECK(!cfg::Authority("not a valid authority").valid);

    const std::string oversizedAuthority(2 * 1024U * 1024U, 'a');
    const cfg::Authority huge("http://" + oversizedAuthority);
    CHECK(!huge.valid);

    const cfg::Authority relativeBase("https://app.example", 443, true);
    const cfg::Authority resolved = cfg::Lease::resolveLocation("/login?next=/", relativeBase);
    CHECK(resolved == relativeBase);
    const cfg::Authority protocolRelative =
        cfg::Lease::resolveLocation("//cdn.example:8443/assets", relativeBase);
    CHECK(protocolRelative.valid);
    CHECK(protocolRelative.hostView() == "cdn.example");
    CHECK_EQ(protocolRelative.port, 8443);
    CHECK(protocolRelative.secure);

    return g_failures == 0 ? 0 : 1;
}

int
testFourPathClasses()
{
    cfg::Guard guard;
    const cfg::Authority origin("https://app.example", 443, true);
    const cfg::Authority sameOriginHttp("http://app.example", 80, false);
    const cfg::Authority parent("parent.internal", 3128, false);
    const cfg::Authority evil("https://evil.example", 443, true);

    // Direct path: origin credentials go to the exact origin; proxy credentials stay local.
    {
        const auto allow = makeRequest(cfg::HeaderKind::Authorization, cfg::RouteClass::Direct,
                                       "Basic YWxpY2U6c2VjcmV0", origin, origin);
        CHECK(guard.evaluate(allow).action == cfg::Action::Allow);

        const auto urlCredential = makeRequest(cfg::HeaderKind::UrlUserInfo, cfg::RouteClass::Direct,
                                               "alice:secret", origin, origin);
        CHECK(guard.evaluate(urlCredential).action == cfg::Action::Allow);

        const auto proxyToOrigin = makeRequest(cfg::HeaderKind::ProxyAuthorization,
                                               cfg::RouteClass::Direct, "Basic cHJveHk=", origin, origin);
        const auto decision = guard.evaluate(proxyToOrigin);
        CHECK(decision.action == cfg::Action::Strip);
        CHECK(decision.reason == cfg::Reason::ProxyCredentialToOrigin);

        const auto crossOrigin = makeRequest(cfg::HeaderKind::Authorization, cfg::RouteClass::Direct,
                                             "Bearer leaked", evil, origin);
        const auto crossDecision = guard.evaluate(crossOrigin);
        CHECK(crossDecision.action == cfg::Action::Strip);
        CHECK(crossDecision.reason == cfg::Reason::CredentialScopeMismatch);
    }

    // Chained proxy path: only the selected configured chain hop receives proxy auth,
    // and origin credentials traverse the chain only when that peer is trusted.
    {
        const auto trustedProxyAuth = makeRequest(cfg::HeaderKind::ProxyAuthorization,
                                                  cfg::RouteClass::ChainedProxy, "Basic cGFyZW50",
                                                  parent, origin, true, true);
        CHECK(guard.evaluate(trustedProxyAuth).action == cfg::Action::Allow);

        const auto ungrantedProxyAuth = makeRequest(cfg::HeaderKind::ProxyAuthorization,
                                                    cfg::RouteClass::ChainedProxy, "Basic cGFyZW50",
                                                    parent, origin, true, false);
        const auto deniedProxy = guard.evaluate(ungrantedProxyAuth);
        CHECK(deniedProxy.action == cfg::Action::Strip);
        CHECK(deniedProxy.reason == cfg::Reason::ProxyCredentialToOrigin);

        const auto originViaChain = makeRequest(cfg::HeaderKind::Authorization,
                                                cfg::RouteClass::ChainedProxy, "Bearer origin-token",
                                                parent, origin, true, false);
        CHECK(guard.evaluate(originViaChain).action == cfg::Action::Allow);

        const auto fakePeer = makeRequest(cfg::HeaderKind::Authorization, cfg::RouteClass::ChainedProxy,
                                          "Bearer origin-token", evil, origin, false, false);
        const auto fakeDecision = guard.evaluate(fakePeer);
        CHECK(fakeDecision.action == cfg::Action::Reject);
        CHECK(fakeDecision.reason == cfg::Reason::UnknownRecipient);

        const auto connectTunnel = makeRequest(cfg::HeaderKind::ProxyAuthorization,
                                                cfg::RouteClass::ConnectTunnel, "Basic dGktcHJveHk=",
                                                parent, origin, true, true);
        CHECK(guard.evaluate(connectTunnel).action == cfg::Action::Allow);
    }

    // Originserver cache_peer is the configured origin recipient, not an arbitrary third party.
    {
        const auto originPeer = makeRequest(cfg::HeaderKind::Authorization, cfg::RouteClass::OriginPeer,
                                            "Basic b3JpZ2lu", origin, origin, true, false);
        CHECK(guard.evaluate(originPeer).action == cfg::Action::Allow);
        const auto proxyHeaderToOriginPeer = makeRequest(cfg::HeaderKind::ProxyAuthorization,
                                                         cfg::RouteClass::OriginPeer, "Basic e",
                                                         origin, origin, true, false);
        CHECK(guard.evaluate(proxyHeaderToOriginPeer).action == cfg::Action::Strip);
    }

    // Local URL rewriter ("jump") changes the recipient identity; cross-authority credentials are removed.
    {
        auto lease = guard.openLease(7672101U);
        CHECK(lease != nullptr);
        const cfg::Authority rewritten("https://login.example", 443, true);
        const auto rewrite = lease->noteRewrite(origin, rewritten);
        CHECK(rewrite.action == cfg::Action::Strip);
        CHECK(rewrite.reason == cfg::Reason::RewriteCrossAuthority);

        const cfg::Authority sameHostPath("https://app.example", 443, true);
        auto sameLease = guard.openLease(7672102U);
        CHECK(sameLease != nullptr);
        CHECK(sameLease->noteRewrite(origin, sameHostPath).action == cfg::Action::Allow);

        cfg::ForwardingRequest afterRewrite = makeRequest(cfg::HeaderKind::Authorization,
                                                     cfg::RouteClass::LocalRewrite, "Bearer old",
                                                     rewritten, origin);
        CHECK(guard.evaluate(afterRewrite).action == cfg::Action::Strip);
    }

    // HTTP redirect path: same authority may continue; forged Location and cross-host redirects do not.
    {
        auto lease = guard.openLease(7672103U);
        CHECK(lease != nullptr);
        const auto initial = makeRequest(cfg::HeaderKind::Authorization, cfg::RouteClass::Direct,
                                          "Bearer session", origin, origin);
        CHECK(lease->authorize(initial).action == cfg::Action::Allow);

        CHECK(lease->observeRedirect("https://app.example/after-login").action == cfg::Action::Allow);
        const auto maliciousRedirect = lease->observeRedirect("https://evil.example/steal-credentials");
        CHECK(maliciousRedirect.action == cfg::Action::Strip);
        CHECK(maliciousRedirect.reason == cfg::Reason::RedirectCrossAuthority);

        cfg::ForwardingRequest redirected = makeRequest(cfg::HeaderKind::Authorization,
                                                    cfg::RouteClass::RedirectFollow, "Bearer session",
                                                    evil, origin);
        redirected.redirectDepth = 1;
        const auto forwarded = lease->authorize(redirected);
        CHECK(forwarded.action == cfg::Action::Strip);
        CHECK(forwarded.reason == cfg::Reason::RedirectCrossAuthority);

        auto downgradeLease = guard.openLease(7672104U);
        CHECK(downgradeLease != nullptr);
        const cfg::Authority downgradeOrigin("https://app.example", 443, true);
        const auto downgradeInitial = makeRequest(cfg::HeaderKind::Authorization, cfg::RouteClass::Direct,
                                                  "Bearer session", downgradeOrigin, downgradeOrigin);
        CHECK(downgradeLease->authorize(downgradeInitial).action == cfg::Action::Allow);
        CHECK(downgradeLease->observeRedirect("http://app.example/insecure").reason ==
              cfg::Reason::RedirectDowngrade);

        auto malformedLease = guard.openLease(7672105U);
        CHECK(malformedLease != nullptr);
        CHECK(malformedLease->observeRedirect("http://[broken-location").action == cfg::Action::Reject);

        const std::string hugeLocation(2U * 1024U * 1024U, 'z');
        auto hugeLease = guard.openLease(7672106U);
        CHECK(hugeLease != nullptr);
        const auto hugeRedirect = hugeLease->observeRedirect("http://" + hugeLocation);
        CHECK(hugeRedirect.action == cfg::Action::Reject);
        CHECK(hugeRedirect.reason == cfg::Reason::InvalidDestination);

        auto idleLease = guard.openLease(7672107U);
        CHECK(idleLease != nullptr);
        CHECK(idleLease->observeRedirect("https://example.com/any-redirect").action ==
              cfg::Action::Allow);
    }

    // Cache probe/HTCP-style out-of-band header construction never carries credentials.
    {
        const auto probe = makeRequest(cfg::HeaderKind::Authorization, cfg::RouteClass::CacheProbe,
                                       "Bearer probe", parent, origin, true, false);
        CHECK(guard.evaluate(probe).action == cfg::Action::Strip);
    }

    const auto metrics = guard.metrics();
    CHECK(metrics.stripped > 0);
    CHECK(metrics.rejected > 0);
    CHECK_EQ(metrics.activeLeases, 0U);
    return g_failures == 0 ? 0 : 1;
}

int
testMalformedAndOversizedHeaders()
{
    cfg::Policy policy;
    policy.maxCredentialBytes = 1024;
    cfg::Guard guard(policy);
    const cfg::Authority destination("https://example.com", 443, true);

    const std::string hugeCredential(256U * 1024U, 'B');
    auto request = makeRequest(cfg::HeaderKind::Authorization, cfg::RouteClass::Direct,
                               hugeCredential, destination, destination);
    const auto tooLong = guard.evaluate(request);
    CHECK(tooLong.action == cfg::Action::Reject);
    CHECK(tooLong.reason == cfg::Reason::CredentialTooLong);
    CHECK(guard.metrics().oversized >= 1U);

    request.credential = std::string_view("Basic abc\r\nX-Injected: yes");
    const auto smuggling = guard.evaluate(request);
    CHECK(smuggling.action == cfg::Action::Reject);
    CHECK(smuggling.reason == cfg::Reason::MalformedCredential);

    const std::string nulCredential("Basic abc\0def", 12);
    request.credential = nulCredential;
    const auto nul = guard.evaluate(request);
    CHECK(nul.action == cfg::Action::Reject);
    CHECK(nul.reason == cfg::Reason::MalformedCredential);

    request.credential = {};
    CHECK(guard.evaluate(request).action == cfg::Action::Reject);

    request.headerName = "Authorization";
    for (int byte = 0; byte < 256; ++byte) {
        std::string shortCredential = "Bearer ";
        shortCredential.push_back(static_cast<char>(byte));
        request.credential = shortCredential;
        const auto shortDecision = guard.evaluate(request);
        const bool illegalOctet = (byte < 32 && byte != '\t') || byte == 127;
        CHECK((shortDecision.action == cfg::Action::Reject &&
               shortDecision.reason == cfg::Reason::MalformedCredential) == illegalOctet);

        std::string longCredential(48, 'A');
        longCredential.push_back(static_cast<char>(byte));
        request.credential = longCredential;
        const auto longDecision = guard.evaluate(request);
        CHECK((longDecision.action == cfg::Action::Reject &&
               longDecision.reason == cfg::Reason::MalformedCredential) == illegalOctet);
    }

    const std::string hugeName(4096, 'X');
    request.credential = "Basic abc";
    request.headerName = hugeName;
    CHECK(guard.evaluate(request).reason == cfg::Reason::HeaderNameTooLong);

    return g_failures == 0 ? 0 : 1;
}

int
testHardStateCapacityAndLimits()
{
    cfg::Policy capacityPolicy;
    capacityPolicy.maxActiveLeases = 3;
    cfg::Guard guard(capacityPolicy);

    std::vector<std::shared_ptr<cfg::Lease>> leases;
    for (std::uint64_t id = 1; id <= 3; ++id) {
        auto lease = guard.openLease(id);
        CHECK(lease != nullptr);
        leases.push_back(std::move(lease));
    }
    CHECK(guard.openLease(4) == nullptr);
    CHECK(guard.metrics().leaseCapacityRejected >= 1U);
    CHECK_EQ(guard.metrics().activeLeases, 3U);

    leases.clear();
    CHECK_EQ(guard.metrics().activeLeases, 0U);
    auto replacement = guard.openLease(5);
    CHECK(replacement != nullptr);
    CHECK_EQ(guard.metrics().activeLeases, 1U);

    cfg::Policy limitPolicy;
    limitPolicy.maxHops = 2;
    limitPolicy.maxRedirects = 2;
    cfg::Guard limited(limitPolicy);
    auto lease = limited.openLease(9);
    CHECK(lease != nullptr);
    const cfg::Authority origin("https://limit.example", 443, true);
    const auto request = makeRequest(cfg::HeaderKind::Authorization, cfg::RouteClass::Direct,
                                     "Bearer x", origin, origin);
    CHECK(lease->authorize(request).action == cfg::Action::Allow);
    CHECK(lease->authorize(request).action == cfg::Action::Allow);
    CHECK(lease->authorize(request).reason == cfg::Reason::HopLimitExceeded);

    CHECK(lease->observeRedirect("https://limit.example/1").action == cfg::Action::Allow);
    CHECK(lease->observeRedirect("https://limit.example/2").action == cfg::Action::Allow);
    CHECK(lease->observeRedirect("https://limit.example/3").reason == cfg::Reason::RedirectLimitExceeded);

    return g_failures == 0 ? 0 : 1;
}

int
testConcurrentRequests()
{
    constexpr int threadCount = 16;
    constexpr int iterationsPerThread = 2000;
    cfg::Guard guard;
    std::atomic<int> failures{0};
    std::atomic<std::uint64_t> leasesOpened{0};

    std::vector<std::thread> threads;
    threads.reserve(threadCount);
    for (int threadIndex = 0; threadIndex < threadCount; ++threadIndex) {
        threads.emplace_back([&, threadIndex]() {
            auto lease = guard.openLease(
                static_cast<std::uint64_t>(threadIndex) * 1000U +
                static_cast<std::uint64_t>(threadIndex + 1));
            if (lease)
                leasesOpened.fetch_add(1, std::memory_order_relaxed);
            else
                failures.fetch_add(1, std::memory_order_relaxed);

            const cfg::Authority allowedOrigin("https://api.example", 443, true);
            const cfg::Authority evilOrigin("https://evil.example", 443, true);
            for (int iteration = 0; iteration < iterationsPerThread; ++iteration) {
                const bool safe = (iteration & 1) == 0;
                const cfg::Authority &destination = safe ? allowedOrigin : evilOrigin;
                auto request = makeRequest(cfg::HeaderKind::Authorization, cfg::RouteClass::Direct,
                                           safe ? "Bearer safe-token" : "Bearer stolen-token",
                                           destination, allowedOrigin);
                const auto decision = guard.evaluate(request);
                if (safe && decision.action != cfg::Action::Allow)
                    failures.fetch_add(1, std::memory_order_relaxed);
                if (!safe && decision.action != cfg::Action::Strip)
                    failures.fetch_add(1, std::memory_order_relaxed);
            }
            if (lease) {
                const auto leaseRequest = makeRequest(cfg::HeaderKind::Authorization,
                                                      cfg::RouteClass::Direct, "Bearer lease",
                                                      allowedOrigin, allowedOrigin);
                if (lease->authorize(leaseRequest).action != cfg::Action::Allow)
                    failures.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }
    for (auto &thread : threads)
        thread.join();

    CHECK_EQ(failures.load(), 0);
    CHECK_EQ(leasesOpened.load(), static_cast<std::uint64_t>(threadCount));
    const auto metrics = guard.metrics();
    CHECK_EQ(metrics.activeLeases, 0U);
    CHECK_EQ(metrics.stripped,
             static_cast<std::uint64_t>(threadCount * iterationsPerThread / 2));
    return g_failures == 0 ? 0 : 1;
}

int
testConcurrentLeaseCapacity()
{
    cfg::Policy policy;
    policy.maxActiveLeases = 256;
    cfg::Guard guard(policy);
    constexpr int threadCount = 8;
    constexpr int iterations = 500;
    std::atomic<std::uint64_t> opened{0};
    std::atomic<std::uint64_t> rejected{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < threadCount; ++t) {
        threads.emplace_back([&]() {
            for (int i = 0; i < iterations; ++i) {
                auto lease = guard.openLease();
                if (lease)
                    opened.fetch_add(1, std::memory_order_relaxed);
                else
                    rejected.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }
    for (auto &thread : threads)
        thread.join();
    CHECK_EQ(guard.metrics().activeLeases, 0U);
    CHECK_EQ(opened.load() + rejected.load(),
             static_cast<std::uint64_t>(threadCount * iterations));
    return g_failures == 0 ? 0 : 1;
}

} // namespace

int
main()
{
    int result = 0;
    result |= testAuthorityParsing();
    result |= testFourPathClasses();
    result |= testMalformedAndOversizedHeaders();
    result |= testHardStateCapacityAndLimits();
    result |= testConcurrentRequests();
    result |= testConcurrentLeaseCapacity();

    if (g_failures == 0 && result == 0) {
        std::cout << "CredentialForwardingGuard tests passed\n";
        return 0;
    }
    std::cerr << "CredentialForwardingGuard tests failed: " << g_failures << " check failures\n";
    return 1;
}
