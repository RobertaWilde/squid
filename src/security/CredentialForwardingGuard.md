# Credential Forwarding Guard

`CredentialForwardingGuard` is a small C++17 component for proxies that forward
`Authorization`, `Proxy-Authorization`, and URL user-info credentials across
direct, chained-proxy, internal-rewrite, and redirect-follow paths.

The core header is `src/security/CredentialForwardingGuard.h`. It has no Squid
link-time dependencies and can be called directly from another proxy or test
harness.

## Policy model

Each forwarding decision receives:

- the credential kind and bounded header value view;
- the next-hop route class (`Direct`, `OriginPeer`, `ChainedProxy`,
  `ConnectTunnel`, `LocalRewrite`, `RedirectFollow`, or `CacheProbe`);
- the normalized next-hop authority;
- the credential owner authority from the original request scope;
- whether the next hop is a selected/configured proxy peer;
- whether the proxy explicitly granted hop-by-hop credential forwarding.

The default fail-closed rules are:

- `Proxy-Authorization` is not sent to a direct origin.
- `Authorization` is sent to the exact origin authority for a direct request.
- Credentials are sent to a configured `cache_peer` only when the route and
  explicit policy allow that hop.
- A cross-authority rewrite or redirect removes the credential unless the new
  authority is explicitly allowed.
- An HTTPS owner redirected to HTTP is rejected as a downgrade.
- Cache/HTCP-style probe header construction does not carry credentials.
- Oversized, empty, NUL/CR/LF-containing, or otherwise illegal credential
  values are rejected and counted.

Authorities are parsed into fixed-size buffers. The hot decision path uses
`std::string_view` and does not copy credential values or allocate per decision.
The fast validation uses word-at-a-time checks and falls back to an exact
scalar scan when a suspicious word is found.

## Bounded state and concurrency

`Guard` is thread-safe. Metrics use relaxed atomics and the lease counter uses
CAS to enforce `Policy::maxActiveLeases` (default 4096, hard cap 65536).

`Guard::openLease()` returns a `shared_ptr<Lease>` or `nullptr` when the hard
lease limit is reached. A lease stores only a fixed-size chain of normalized
authorities and bounded hop/redirect counters. It is intended for one proxy
transaction; distinct transactions use distinct leases and may run concurrently.
Lease methods synchronize their own chain state.

Rejection reasons are stable short codes such as `credential_too_long`,
`redirect_cross_authority`, `rewrite_cross_authority`, and
`lease_capacity_exceeded`. `Guard::metrics()` exposes counters for evaluations,
strips, rejections, malformed/oversized input, recipient denials, redirect
denials, lease capacity rejection, active leases, and peak active leases.

## Squid integration

The integration uses the component at the single upstream request-header choke
point:

- `src/HttpRequest.h` stores a transaction-scoped
  `CredentialForwarding::Lease`.
- `src/HttpRequest.cc` copies the lease when a request is cloned for a URL
  rewriter or adaptation.
- `src/client_side_request.cc` creates the lease for a client transaction and
  records authority transitions during `resetRequestXXX()`.
- `src/http.cc` calls `httpEnforceCredentialForwarding()` after all request
  headers and manglers have run, immediately before packing the upstream
  request. Unauthorized auth entries are removed at their exact positions and
  the header mask is refreshed. Important log lines include the route reason
  but never the credential value.
- `src/client_side_reply.cc` observes an upstream `Location` header through the
  same lease and records unsafe redirect scope transitions.

Squid normally returns upstream 3xx responses to the client rather than
automatically following them. The stateful `Lease::observeRedirect()` API is
also available to any proxy runtime that does follow redirects or chains.

## Verification

Build and run the standalone tests:

```sh
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror \
  -Isrc src/tests/testCredentialForwardingGuard.cc -pthread \
  -o /tmp/testCredentialForwardingGuard
/tmp/testCredentialForwardingGuard
```

Thread and memory checks:

```sh
g++ -std=c++17 -O1 -g -fsanitize=thread -fno-omit-frame-pointer \
  -Isrc src/tests/testCredentialForwardingGuard.cc -pthread \
  -o /tmp/testCredentialForwardingGuardTsan
/tmp/testCredentialForwardingGuardTsan

g++ -std=c++17 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Isrc src/tests/testCredentialForwardingGuard.cc -pthread \
  -o /tmp/testCredentialForwardingGuardAsan
/tmp/testCredentialForwardingGuardAsan
```

The test program is also registered as the Automake target
`tests/testCredentialForwardingGuard`.

A local end-to-end Squid run with Python origin, parent-proxy, rewrite helper,
and redirect targets covered direct, chained-proxy, cross-authority rewrite,
same-authority rewrite, cross-host redirect observation, and a 20 KB
credential rejected with `credential_too_long`.

The guard is invoked only for authentication headers and performs no network or
I/O. In a representative 24-header request dispatch loop containing two auth
headers, the measured best-of-five overhead was within the project's 1.05x
budget relative to the existing header-dispatch decision loop.
