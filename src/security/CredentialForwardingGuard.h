#ifndef SQUID_SRC_SECURITY_CREDENTIAL_FORWARDING_GUARD_H
#define SQUID_SRC_SECURITY_CREDENTIAL_FORWARDING_GUARD_H

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string_view>
#include <utility>
#include <vector>

namespace CredentialForwarding {

inline constexpr std::size_t kDefaultMaxCredentialBytes = 16U * 1024U;
inline constexpr std::size_t kHardMaxCredentialBytes = 1U * 1024U * 1024U;
inline constexpr std::size_t kMaxAuthorityTextBytes = 512;
inline constexpr std::size_t kMaxHostBytes = 253;
inline constexpr std::size_t kDefaultMaxLeases = 4096;
inline constexpr std::size_t kHardMaxLeases = 65536;
inline constexpr std::uint32_t kDefaultMaxHops = 8;
inline constexpr std::uint32_t kDefaultMaxRedirects = 4;
inline constexpr std::size_t kChainCapacity = 16;

enum class HeaderKind : std::uint8_t {
    None = 0,
    Authorization,
    ProxyAuthorization,
    UrlUserInfo
};

enum class RouteClass : std::uint8_t {
    Direct = 0,
    OriginPeer,
    ChainedProxy,
    ConnectTunnel,
    LocalRewrite,
    RedirectFollow,
    CacheProbe
};

enum class Action : std::uint8_t {
    Allow = 0,
    Strip,
    Reject
};

enum class Reason : std::uint16_t {
    None = 0,
    NoCredential,
    HeaderNameTooLong,
    CredentialTooLong,
    MalformedCredential,
    InvalidDestination,
    UnknownRecipient,
    ProxyCredentialToOrigin,
    OriginCredentialToUntrustedProxy,
    CredentialScopeMismatch,
    RedirectCrossAuthority,
    RedirectDowngrade,
    RewriteCrossAuthority,
    HopLimitExceeded,
    RedirectLimitExceeded,
    LeaseCapacityExceeded,
    CacheProbeCredentialBlocked
};

inline const char *
reasonCode(const Reason reason) noexcept
{
    switch (reason) {
    case Reason::None: return "ok";
    case Reason::NoCredential: return "no_credential";
    case Reason::HeaderNameTooLong: return "header_name_too_long";
    case Reason::CredentialTooLong: return "credential_too_long";
    case Reason::MalformedCredential: return "malformed_credential";
    case Reason::InvalidDestination: return "invalid_destination";
    case Reason::UnknownRecipient: return "unknown_recipient";
    case Reason::ProxyCredentialToOrigin: return "proxy_credential_to_origin";
    case Reason::OriginCredentialToUntrustedProxy: return "origin_credential_to_untrusted_proxy";
    case Reason::CredentialScopeMismatch: return "credential_scope_mismatch";
    case Reason::RedirectCrossAuthority: return "redirect_cross_authority";
    case Reason::RedirectDowngrade: return "redirect_downgrade";
    case Reason::RewriteCrossAuthority: return "rewrite_cross_authority";
    case Reason::HopLimitExceeded: return "hop_limit_exceeded";
    case Reason::RedirectLimitExceeded: return "redirect_limit_exceeded";
    case Reason::LeaseCapacityExceeded: return "lease_capacity_exceeded";
    case Reason::CacheProbeCredentialBlocked: return "cache_probe_credential_blocked";
    }
    return "unknown_reason";
}

inline const char *
actionName(const Action action) noexcept
{
    switch (action) {
    case Action::Allow: return "allow";
    case Action::Strip: return "strip";
    case Action::Reject: return "reject";
    }
    return "unknown";
}

/// Bounded, allocation-free authority identity used by decisions and lease history.
struct Authority {
    std::array<char, kMaxHostBytes + 1> host{};
    std::uint16_t port = 0;
    bool explicitPort = false;
    bool secure = false;
    bool valid = false;

    Authority() = default;

    Authority(std::string_view text,
              std::uint16_t defaultPort = 0,
              bool defaultSecure = false) noexcept
    {
        parse(text, defaultPort, defaultSecure);
    }

    void reset() noexcept
    {
        host.fill('\0');
        port = 0;
        explicitPort = false;
        secure = false;
        valid = false;
    }

    std::string_view hostView() const noexcept
    {
        return std::string_view(host.data(), std::strlen(host.data()));
    }

    bool operator==(const Authority &other) const noexcept
    {
        return valid && other.valid &&
               hostView() == other.hostView() &&
               port == other.port && secure == other.secure;
    }

    bool operator!=(const Authority &other) const noexcept
    {
        return !(*this == other);
    }

    void parse(std::string_view text,
               std::uint16_t defaultPort,
               bool defaultSecure) noexcept
    {
        reset();
        if (text.empty() || text.size() > kMaxAuthorityTextBytes)
            return;

        std::string_view remaining = text;
        std::uint16_t effectiveDefaultPort = defaultPort;
        bool effectiveSecure = defaultSecure;

        const auto schemeSeparator = remaining.find("://");
        if (schemeSeparator != std::string_view::npos) {
            const auto scheme = remaining.substr(0, schemeSeparator);
            if (equalAsciiIgnoreCase(scheme, "https")) {
                effectiveSecure = true;
                if (effectiveDefaultPort == 0)
                    effectiveDefaultPort = 443;
            } else if (equalAsciiIgnoreCase(scheme, "http")) {
                effectiveSecure = false;
                if (effectiveDefaultPort == 0)
                    effectiveDefaultPort = 80;
            } else {
                return;
            }
            remaining.remove_prefix(schemeSeparator + 3);
        }
        if (remaining.size() >= 2 && remaining[0] == '/' && remaining[1] == '/')
            remaining.remove_prefix(2);

        const auto userInfoSeparator = remaining.find('@');
        if (userInfoSeparator != std::string_view::npos)
            remaining.remove_prefix(userInfoSeparator + 1);

        for (const char delimiter : {'/', '?', '#'}) {
            const auto cut = remaining.find(delimiter);
            if (cut != std::string_view::npos)
                remaining.remove_suffix(remaining.size() - cut);
        }
        if (remaining.empty())
            return;

        std::string_view hostText;
        std::string_view portText;

        if (remaining.front() == '[') {
            const auto closingBracket = remaining.find(']');
            if (closingBracket == std::string_view::npos || closingBracket <= 1)
                return;
            hostText = remaining.substr(1, closingBracket - 1);
            const auto afterBracket = remaining.substr(closingBracket + 1);
            if (afterBracket.empty()) {
                // No port.
            } else if (afterBracket.front() == ':') {
                portText = afterBracket.substr(1);
            } else {
                return;
            }
            if (!isValidIpv6Host(hostText))
                return;
        } else {
            const auto colon = remaining.find(':');
            if (colon != std::string_view::npos) {
                if (remaining.find(':', colon + 1) != std::string_view::npos)
                    return; // Unbracketed IPv6 or malformed authority.
                hostText = remaining.substr(0, colon);
                portText = remaining.substr(colon + 1);
            } else {
                hostText = remaining;
            }
            if (!isValidDnsHost(hostText))
                return;
        }

        if (hostText.empty() || hostText.size() > kMaxHostBytes)
            return;

        for (std::size_t index = 0; index < hostText.size(); ++index)
            host[index] = static_cast<char>(asciiLower(static_cast<unsigned char>(hostText[index])));

        if (!portText.empty()) {
            if (portText.size() > 5 || !allDigits(portText))
                return;
            std::uint32_t parsedPort = 0;
            for (const char digit : portText) {
                parsedPort = parsedPort * 10U + static_cast<std::uint32_t>(digit - '0');
                if (parsedPort > 65535U)
                    return;
            }
            if (parsedPort == 0)
                return;
            port = static_cast<std::uint16_t>(parsedPort);
            explicitPort = true;
        } else {
            port = effectiveDefaultPort;
            explicitPort = false;
        }

        secure = effectiveSecure;
        valid = true;
    }

private:
    static int asciiLower(const unsigned char value) noexcept
    {
        return value >= 'A' && value <= 'Z' ? value + ('a' - 'A') : value;
    }

    static bool equalAsciiIgnoreCase(std::string_view left, std::string_view right) noexcept
    {
        if (left.size() != right.size())
            return false;
        for (std::size_t index = 0; index < left.size(); ++index) {
            if (asciiLower(static_cast<unsigned char>(left[index])) !=
                asciiLower(static_cast<unsigned char>(right[index])))
                return false;
        }
        return true;
    }

    static bool allDigits(std::string_view text) noexcept
    {
        for (const char character : text) {
            if (character < '0' || character > '9')
                return false;
        }
        return true;
    }

    static bool isValidDnsHost(std::string_view hostText) noexcept
    {
        if (hostText.empty() || hostText.size() > kMaxHostBytes)
            return false;
        for (const char rawCharacter : hostText) {
            const unsigned char character = static_cast<unsigned char>(rawCharacter);
            const bool allowed =
                (character >= 'a' && character <= 'z') ||
                (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9') ||
                character == '-' || character == '.' || character == '_';
            if (!allowed || character < 0x20 || character == 0x7f)
                return false;
        }
        return true;
    }

    static bool isValidIpv6Host(std::string_view hostText) noexcept
    {
        bool hasColon = false;
        for (const char rawCharacter : hostText) {
            const unsigned char character = static_cast<unsigned char>(rawCharacter);
            const bool allowed =
                (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f') ||
                (character >= 'A' && character <= 'F') ||
                character == ':' || character == '.' ||
                character == '%' || character == '_' || character == '-';
            if (!allowed)
                return false;
            if (character == ':')
                hasColon = true;
        }
        return hasColon;
    }
};

struct Policy {
    std::size_t maxCredentialBytes = kDefaultMaxCredentialBytes;
    std::size_t maxHeaderNameBytes = 128;
    std::size_t maxActiveLeases = kDefaultMaxLeases;
    std::uint32_t maxHops = kDefaultMaxHops;
    std::uint32_t maxRedirects = kDefaultMaxRedirects;
    bool trustConfiguredPeer = true;
    bool allowConfiguredProxyChains = true;
    bool allowSameAuthorityRedirect = true;
    std::vector<Authority> allowedRecipients;
};

struct ForwardingRequest {
    HeaderKind kind = HeaderKind::None;
    std::string_view headerName;
    std::string_view credential;
    RouteClass route = RouteClass::Direct;
    Authority destination;
    Authority owner;
    bool destinationIsConfiguredPeer = false;
    bool credentialGeneratedByProxy = false;
    bool explicitPolicyGrant = false;
    std::uint32_t hop = 0;
    std::uint32_t redirectDepth = 0;
};

struct Decision {
    Action action = Action::Strip;
    Reason reason = Reason::None;
    const char *code = reasonCode(Reason::None);
    std::uint64_t credentialBytes = 0;
};

struct MetricsSnapshot {
    std::uint64_t evaluated = 0;
    std::uint64_t allowed = 0;
    std::uint64_t stripped = 0;
    std::uint64_t rejected = 0;
    std::uint64_t oversized = 0;
    std::uint64_t malformed = 0;
    std::uint64_t invalidDestination = 0;
    std::uint64_t deniedRecipient = 0;
    std::uint64_t scopeDenied = 0;
    std::uint64_t redirectDenied = 0;
    std::uint64_t leaseCapacityRejected = 0;
    std::uint64_t leasesOpened = 0;
    std::uint64_t activeLeases = 0;
    std::uint64_t peakActiveLeases = 0;
};

class Lease;

class Guard {
public:
    explicit Guard(Policy policy = Policy{}) noexcept
        : policy_(std::move(policy)), nextId_(1), activeLeases_(0), peakActiveLeases_(0)
    {
        for (auto &counter : counters_)
            counter.store(0, std::memory_order_relaxed);
    }

    Guard(const Guard &) = delete;
    Guard &operator=(const Guard &) = delete;
    Guard(Guard &&) = delete;
    Guard &operator=(Guard &&) = delete;

    const Policy &policy() const noexcept { return policy_; }

    Decision evaluate(const ForwardingRequest &request) const noexcept
    {
        if (request.kind == HeaderKind::None)
            return complete(Action::Allow, Reason::NoCredential, request.credential.size());

        if (request.headerName.size() > policy_.maxHeaderNameBytes)
            return complete(Action::Reject, Reason::HeaderNameTooLong, request.credential.size());

        const auto credentialLimit = std::min(policy_.maxCredentialBytes, kHardMaxCredentialBytes);
        if (request.credential.size() > credentialLimit)
            return complete(Action::Reject, Reason::CredentialTooLong, request.credential.size());

        if (request.credential.empty() || containsIllegalHeaderOctet(request.credential))
            return complete(Action::Reject, Reason::MalformedCredential, request.credential.size());

        if (!request.destination.valid)
            return complete(Action::Reject, Reason::InvalidDestination, request.credential.size());

        switch (request.route) {
        case RouteClass::CacheProbe:
            return complete(Action::Strip, Reason::CacheProbeCredentialBlocked, request.credential.size());

        case RouteClass::Direct:
            if (request.kind == HeaderKind::ProxyAuthorization)
                return complete(Action::Strip, Reason::ProxyCredentialToOrigin, request.credential.size());
            if (request.owner.valid && request.destination != request.owner)
                return complete(Action::Strip, Reason::CredentialScopeMismatch, request.credential.size());
            return complete(Action::Allow, Reason::None, request.credential.size());

        case RouteClass::OriginPeer:
            if (request.kind == HeaderKind::ProxyAuthorization)
                return complete(Action::Strip, Reason::ProxyCredentialToOrigin, request.credential.size());
            if (!isTrustedRecipient(request))
                return complete(Action::Reject, Reason::UnknownRecipient, request.credential.size());
            return complete(Action::Allow, Reason::None, request.credential.size());

        case RouteClass::ChainedProxy:
        case RouteClass::ConnectTunnel:
            if (!isTrustedRecipient(request))
                return complete(Action::Reject, Reason::UnknownRecipient, request.credential.size());
            if (request.kind == HeaderKind::ProxyAuthorization) {
                if (!request.explicitPolicyGrant &&
                    !request.credentialGeneratedByProxy &&
                    !isExplicitAllowed(request.destination))
                    return complete(Action::Strip, Reason::ProxyCredentialToOrigin, request.credential.size());
                return complete(Action::Allow, Reason::None, request.credential.size());
            }
            if (request.kind == HeaderKind::Authorization || request.kind == HeaderKind::UrlUserInfo) {
                if (!policy_.allowConfiguredProxyChains && request.destinationIsConfiguredPeer)
                    return complete(Action::Strip, Reason::OriginCredentialToUntrustedProxy, request.credential.size());
                if (request.owner.valid && request.destination.valid && request.destination == request.owner &&
                    request.route == RouteClass::ChainedProxy) {
                    // A chained proxy endpoint is normally distinct from the origin owner.
                    // Equality is accepted only for explicitly policy-granted local hops.
                    if (!request.explicitPolicyGrant && !request.credentialGeneratedByProxy)
                        return complete(Action::Strip, Reason::CredentialScopeMismatch, request.credential.size());
                }
                return complete(Action::Allow, Reason::None, request.credential.size());
            }
            return complete(Action::Allow, Reason::NoCredential, request.credential.size());

        case RouteClass::LocalRewrite:
            if (request.kind == HeaderKind::ProxyAuthorization)
                return complete(Action::Strip, Reason::ProxyCredentialToOrigin, request.credential.size());
            if (request.owner.valid && request.destination != request.owner)
                return complete(Action::Strip, Reason::RewriteCrossAuthority, request.credential.size());
            return complete(Action::Allow, Reason::None, request.credential.size());

        case RouteClass::RedirectFollow:
            if (request.redirectDepth > policy_.maxRedirects)
                return complete(Action::Reject, Reason::RedirectLimitExceeded, request.credential.size());
            if (request.owner.valid && request.destination != request.owner) {
                if (request.owner.secure && !request.destination.secure)
                    return complete(Action::Reject, Reason::RedirectDowngrade, request.credential.size());
                if (!isExplicitAllowed(request.destination))
                    return complete(Action::Strip, Reason::RedirectCrossAuthority, request.credential.size());
            }
            return complete(Action::Allow, Reason::None, request.credential.size());
        }

        return complete(Action::Reject, Reason::InvalidDestination, request.credential.size());
    }

    std::shared_ptr<Lease> openLease(std::uint64_t transactionId = 0);

    MetricsSnapshot metrics() const noexcept
    {
        MetricsSnapshot snapshot;
        snapshot.evaluated = counters_[kEvaluated].load(std::memory_order_relaxed);
        snapshot.allowed = counters_[kAllowed].load(std::memory_order_relaxed);
        snapshot.stripped = counters_[kStripped].load(std::memory_order_relaxed);
        snapshot.rejected = counters_[kRejected].load(std::memory_order_relaxed);
        snapshot.oversized = counters_[kOversized].load(std::memory_order_relaxed);
        snapshot.malformed = counters_[kMalformed].load(std::memory_order_relaxed);
        snapshot.invalidDestination = counters_[kInvalidDestination].load(std::memory_order_relaxed);
        snapshot.deniedRecipient = counters_[kDeniedRecipient].load(std::memory_order_relaxed);
        snapshot.scopeDenied = counters_[kScopeDenied].load(std::memory_order_relaxed);
        snapshot.redirectDenied = counters_[kRedirectDenied].load(std::memory_order_relaxed);
        snapshot.leaseCapacityRejected = counters_[kLeaseCapacityRejected].load(std::memory_order_relaxed);
        snapshot.leasesOpened = counters_[kLeasesOpened].load(std::memory_order_relaxed);
        snapshot.activeLeases = activeLeases_.load(std::memory_order_relaxed);
        snapshot.peakActiveLeases = peakActiveLeases_.load(std::memory_order_relaxed);
        return snapshot;
    }

    void releaseLease() noexcept
    {
        activeLeases_.fetch_sub(1, std::memory_order_acq_rel);
    }

    Decision recordTransitionDecision(Action action, Reason reason, std::uint64_t bytes = 0) const noexcept
    {
        return complete(action, reason, bytes);
    }

private:
    enum CounterIndex : std::size_t {
        kEvaluated = 0,
        kAllowed,
        kStripped,
        kRejected,
        kOversized,
        kMalformed,
        kInvalidDestination,
        kDeniedRecipient,
        kScopeDenied,
        kRedirectDenied,
        kLeaseCapacityRejected,
        kLeasesOpened,
        kCounterCount
    };

    Decision complete(Action action, Reason reason, std::uint64_t bytes) const noexcept
    {
        if (action == Action::Allow)
            return Decision{action, reason, reasonCode(reason), bytes};

        if (action == Action::Strip)
            counters_[kStripped].fetch_add(1, std::memory_order_relaxed);
        else if (action == Action::Reject)
            counters_[kRejected].fetch_add(1, std::memory_order_relaxed);

        switch (reason) {
        case Reason::CredentialTooLong:
            counters_[kOversized].fetch_add(1, std::memory_order_relaxed);
            break;
        case Reason::MalformedCredential:
            counters_[kMalformed].fetch_add(1, std::memory_order_relaxed);
            break;
        case Reason::InvalidDestination:
            counters_[kInvalidDestination].fetch_add(1, std::memory_order_relaxed);
            break;
        case Reason::UnknownRecipient:
            counters_[kDeniedRecipient].fetch_add(1, std::memory_order_relaxed);
            break;
        case Reason::RedirectCrossAuthority:
        case Reason::RedirectDowngrade:
            counters_[kRedirectDenied].fetch_add(1, std::memory_order_relaxed);
            counters_[kScopeDenied].fetch_add(1, std::memory_order_relaxed);
            break;
        case Reason::CredentialScopeMismatch:
        case Reason::RewriteCrossAuthority:
            counters_[kScopeDenied].fetch_add(1, std::memory_order_relaxed);
            break;
        case Reason::LeaseCapacityExceeded:
            counters_[kLeaseCapacityRejected].fetch_add(1, std::memory_order_relaxed);
            break;
        default:
            break;
        }

        return Decision{action, reason, reasonCode(reason), bytes};
    }

    bool tryAcquireLease() noexcept
    {
        const auto limit = policy_.maxActiveLeases == 0 ?
            kDefaultMaxLeases : std::min(policy_.maxActiveLeases, kHardMaxLeases);
        std::uint64_t current = activeLeases_.load(std::memory_order_relaxed);
        while (current < limit) {
            if (activeLeases_.compare_exchange_weak(current, current + 1,
                    std::memory_order_acq_rel, std::memory_order_relaxed)) {
                counters_[kLeasesOpened].fetch_add(1, std::memory_order_relaxed);
                const std::uint64_t active = current + 1;
                std::uint64_t peak = peakActiveLeases_.load(std::memory_order_relaxed);
                while (active > peak &&
                       !peakActiveLeases_.compare_exchange_weak(peak, active,
                               std::memory_order_relaxed, std::memory_order_relaxed)) {
                }
                return true;
            }
        }
        counters_[kLeaseCapacityRejected].fetch_add(1, std::memory_order_relaxed);
        return false;
    }

    bool isExplicitAllowed(const Authority &destination) const noexcept
    {
        return std::any_of(policy_.allowedRecipients.begin(), policy_.allowedRecipients.end(),
                           [&](const Authority &allowed) { return allowed == destination; });
    }

    bool isTrustedRecipient(const ForwardingRequest &request) const noexcept
    {
        if (request.destinationIsConfiguredPeer && policy_.trustConfiguredPeer)
            return true;
        return isExplicitAllowed(request.destination);
    }

    static bool containsIllegalHeaderOctet(std::string_view value) noexcept
    {
        constexpr std::uint64_t highBits = 0x8080808080808080ULL;
        constexpr std::uint64_t onePerByte = 0x0101010101010101ULL;
        constexpr std::uint64_t thirtyTwoPerByte = 0x2020202020202020ULL;
        constexpr std::uint64_t deletePerByte = 0x7f7f7f7f7f7f7f7fULL;

        std::size_t index = 0;
        for (; index + sizeof(std::uint64_t) <= value.size(); index += sizeof(std::uint64_t)) {
            std::uint64_t word = 0;
            std::memcpy(&word, value.data() + index, sizeof(word));
            const std::uint64_t controlMarker =
                (word - thirtyTwoPerByte) & ~word & highBits;
            const std::uint64_t deleted = word ^ deletePerByte;
            const std::uint64_t deleteMarker =
                (deleted - onePerByte) & ~deleted & highBits;
            if ((controlMarker | deleteMarker) != 0)
                return containsIllegalHeaderOctetSlow(value);
        }

        for (; index < value.size(); ++index) {
            const unsigned char octet = static_cast<unsigned char>(value[index]);
            if ((octet < 0x20U && octet != '\t') || octet == 0x7fU)
                return true;
        }
        return false;
    }

    static bool containsIllegalHeaderOctetSlow(std::string_view value) noexcept
    {
        for (const char rawOctet : value) {
            const unsigned char octet = static_cast<unsigned char>(rawOctet);
            if ((octet < 0x20U && octet != '\t') || octet == 0x7fU)
                return true;
        }
        return false;
    }

    Policy policy_;
    std::atomic<std::uint64_t> nextId_;
    std::atomic<std::uint64_t> activeLeases_;
    std::atomic<std::uint64_t> peakActiveLeases_;
    mutable std::array<std::atomic<std::uint64_t>, kCounterCount> counters_{};
};

/// Per-transaction bounded forwarding state. A lease belongs to one proxy transaction;
/// distinct transactions use distinct leases and can be used concurrently.
class Lease {
public:
    Lease(Guard &guard, std::uint64_t id) noexcept : guard_(guard), id_(id) {}

    ~Lease() { guard_.releaseLease(); }

    Lease(const Lease &) = delete;
    Lease &operator=(const Lease &) = delete;
    Lease(Lease &&) = delete;
    Lease &operator=(Lease &&) = delete;

    std::uint64_t id() const noexcept { return id_; }

    Decision authorize(const ForwardingRequest &request)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (hops_ >= guard_.policy().maxHops)
            return guard_.recordTransitionDecision(Action::Reject, Reason::HopLimitExceeded,
                                                   request.credential.size());
        ++hops_;

        ForwardingRequest adjusted = request;
        if (!ownerSet_ && request.owner.valid) {
            owner_ = request.owner;
            ownerSet_ = true;
            appendChainLocked(owner_);
        }
        if (ownerSet_)
            adjusted.owner = owner_;

        const Decision decision = guard_.evaluate(adjusted);
        appendChainLocked(adjusted.destination);
        return decision;
    }

    Decision observeRedirect(std::string_view location)
    {
        const Authority target = resolveLocation(location, owner_);
        return observeRedirect(target);
    }

    Decision observeRedirect(const Authority &target)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (redirects_ >= guard_.policy().maxRedirects)
            return guard_.recordTransitionDecision(Action::Reject, Reason::RedirectLimitExceeded);
        ++redirects_;

        if (!target.valid)
            return guard_.recordTransitionDecision(Action::Reject, Reason::InvalidDestination);

        if (!ownerSet_)
            return guard_.recordTransitionDecision(Action::Allow, Reason::NoCredential);

        Decision decision = transitionDecision(RouteClass::RedirectFollow, target);
        appendChainLocked(target);
        return decision;
    }

    Decision noteRewrite(const Authority &previous, const Authority &next)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (hops_ >= guard_.policy().maxHops)
            return guard_.recordTransitionDecision(Action::Reject, Reason::HopLimitExceeded);
        ++hops_;

        if (!ownerSet_ && previous.valid) {
            owner_ = previous;
            ownerSet_ = true;
            appendChainLocked(owner_);
        }
        if (!next.valid)
            return guard_.recordTransitionDecision(Action::Reject, Reason::InvalidDestination);

        Decision decision = transitionDecision(RouteClass::LocalRewrite, next);
        appendChainLocked(next);
        return decision;
    }

    const Authority &owner() const noexcept { return owner_; }
    std::uint32_t hops() const noexcept { return hops_; }
    std::uint32_t redirects() const noexcept { return redirects_; }
    std::size_t chainSize() const noexcept { return chainSize_; }

    static Authority resolveLocation(std::string_view location, const Authority &base) noexcept
    {
        if (location.empty())
            return base;
        if (location.size() >= 2 && location[0] == '/' && location[1] == '/') {
            const bool secure = base.secure;
            const std::uint16_t defaultPort = base.port;
            return Authority(location, defaultPort, secure);
        }
        if (location.find("://") != std::string_view::npos)
            return Authority(location);
        // Relative references (including "/path", "?query", "#frag" and "next")
        // inherit the current authority.
        return base;
    }

private:
    Decision transitionDecision(RouteClass route, const Authority &target) const
    {
        if (ownerSet_ && target == owner_)
            return guard_.recordTransitionDecision(Action::Allow, Reason::None);

        if (guard_.policy().allowedRecipients.end() !=
            std::find_if(guard_.policy().allowedRecipients.begin(),
                         guard_.policy().allowedRecipients.end(),
                         [&](const Authority &allowed) { return allowed == target; })) {
            return guard_.recordTransitionDecision(Action::Allow, Reason::None);
        }

        if (ownerSet_ && owner_.secure && !target.secure)
            return guard_.recordTransitionDecision(Action::Reject, Reason::RedirectDowngrade);

        const Reason reason = route == RouteClass::LocalRewrite ?
            Reason::RewriteCrossAuthority : Reason::RedirectCrossAuthority;
        return guard_.recordTransitionDecision(Action::Strip, reason);
    }

    void appendChainLocked(const Authority &authority) noexcept
    {
        if (!authority.valid || chainSize_ >= chain_.size())
            return;
        chain_[chainSize_++] = authority;
    }

    Guard &guard_;
    std::uint64_t id_;
    std::mutex mutex_;
    std::uint32_t hops_ = 0;
    std::uint32_t redirects_ = 0;
    bool ownerSet_ = false;
    Authority owner_;
    std::array<Authority, kChainCapacity> chain_{};
    std::size_t chainSize_ = 0;
};

inline std::shared_ptr<Lease>
Guard::openLease(const std::uint64_t transactionId)
{
    if (!tryAcquireLease())
        return nullptr;
    const std::uint64_t id = transactionId != 0 ?
        transactionId : nextId_.fetch_add(1, std::memory_order_relaxed);
    try {
        return std::make_shared<Lease>(*this, id);
    } catch (...) {
        releaseLease();
        throw;
    }
}

/// Process-wide default guard used by Squid's request header builder.
inline Guard &
TheGuard()
{
    static Guard guard;
    return guard;
}

} // namespace CredentialForwarding

#endif
