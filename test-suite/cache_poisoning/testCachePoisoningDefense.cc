/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

/*
 * Acceptance tests for the shared-cache poisoning defenses:
 *  1. wrong-Host responses are refused shared-cache storage;
 *  2. forged/malformed Vary responses are refused shared-cache storage;
 *  3. response-splitting payloads are refused shared-cache storage;
 *  4. well-formed responses pass every check (no hit-rate regression);
 *  5. the public cache key always binds Host and the Vary marker.
 *
 * This is a standalone harness (no cppunit dependency) so it can run in
 * minimal build environments.
 */

#include "squid.h"
#include "CachePoisoningDefense.h"
#include "HttpHeader.h"
#include "http/ContentLengthInterpreter.h"
#include "HttpRequest.h"
#include "HttpReply.h"
#include "MasterXaction.h"
#include "mem/forward.h"
#include "SquidConfig.h"
#include "store_key_md5.h"

#include <cassert>
#include <cstring>
#include <iostream>

static int failures = 0;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            std::cerr << "FAIL: " #cond " at " << __FILE__ << ':' << __LINE__ << std::endl; \
            ++failures; \
        } \
    } while (0)

static HttpRequest *
makeRequest(const char *url, const char *hostHeader)
{
    const auto mx = MasterXaction::MakePortless<XactionInitiator::initHtcp>();
    HttpRequest *request = HttpRequest::FromUrl(SBuf(url), mx, Http::METHOD_GET);
    assert(request);
    if (hostHeader)
        request->header.putStr(Http::HdrType::HOST, hostHeader);
    return request;
}

static HttpReply *
makeReply(const char *rawHeaders)
{
    auto *reply = new HttpReply;
    Http::ContentLengthInterpreter interpreter;
    const size_t length = strlen(rawHeaders);
    const int parsed = reply->header.parse(rawHeaders, length, interpreter);
    assert(parsed);
    return reply;
}

static HttpReply *
makeReplyWithInjectedHeader(const char *name, const char *value)
{
    // Simulates a header entry that survived parsing (e.g. via relaxed
    // parser normalization or an adaptation path) but still carries CR/LF/NUL
    // injection bytes in its stored field value.
    auto *reply = new HttpReply;
    auto *entry = new HttpHeaderEntry(Http::HdrType::OTHER, SBuf(name), "");
    entry->value.assign(value, strlen(value) + 1); // keep the embedded NUL
    reply->header.addEntry(entry);
    return reply;
}

static void
testHostMismatch()
{
    // Attack: client/attacker sends a forged Host header while the request
    // targets another authority. The fetched response must never be shared
    // through the victim's cache key.
    HttpRequest *forged = makeRequest("http://victim.example/page", "attacker.example");
    HttpReply *reply = makeReply("Content-Type: text/plain\r\nContent-Length: 4\r\n\r\n");

    CHECK(CachePoisoningDefense::scanResponse(*forged, *reply) ==
          CachePoisoningDefense::RejectReason::hostMismatch);
    CHECK(!CachePoisoningDefense::responseHostMatchesRequest(*forged));

    // Port mismatch is a mismatch too.
    HttpRequest *wrongPort = makeRequest("http://victim.example/page", "victim.example:1234");
    CHECK(CachePoisoningDefense::scanResponse(*wrongPort, *reply) ==
          CachePoisoningDefense::RejectReason::hostMismatch);

    // A matching Host (including an explicit default-style port) is fine.
    HttpRequest *matching = makeRequest("http://victim.example:80/page", "victim.example:80");
    CHECK(CachePoisoningDefense::responseHostMatchesRequest(*matching));

    // Explicit default port in Host against a port-less URI authority.
    HttpRequest *defaultPort = makeRequest("http://victim.example/page", "victim.example:80");
    CHECK(CachePoisoningDefense::responseHostMatchesRequest(*defaultPort));

    // Case-insensitive host names still match.
    HttpRequest *mixedCase = makeRequest("http://victim.example/page", "VICTIM.example");
    CHECK(CachePoisoningDefense::responseHostMatchesRequest(*mixedCase));

    // No Host header (HTTP/1.0 style) cannot be forged and stays cacheable.
    HttpRequest *noHost = makeRequest("http://victim.example/page", nullptr);
    CHECK(CachePoisoningDefense::responseHostMatchesRequest(*noHost));

    delete reply;
}

static void
testForgedVary()
{
    HttpRequest *request = makeRequest("http://victim.example/page", "victim.example");

    // Empty Vary value cannot participate in a variant key.
    HttpReply *emptyVary = makeReply("Vary:\r\nContent-Length: 0\r\n\r\n");
    CHECK(CachePoisoningDefense::scanResponse(*request, *emptyVary) ==
          CachePoisoningDefense::RejectReason::forgedVary);
    delete emptyVary;

    // Duplicated Vary selectors are ambiguous and rejected.
    HttpReply *duplicateVary = makeReply("Vary: Accept-Encoding, Accept-Encoding\r\nContent-Length: 0\r\n\r\n");
    CHECK(CachePoisoningDefense::scanResponse(*request, *duplicateVary) ==
          CachePoisoningDefense::RejectReason::forgedVary);
    delete duplicateVary;

    // Multiple physical Vary header lines are a smuggling vehicle.
    HttpReply *twoVaryLines = makeReply("Vary: Accept-Encoding\r\nVary: User-Agent\r\nContent-Length: 0\r\n\r\n");
    CHECK(CachePoisoningDefense::scanResponse(*request, *twoVaryLines) ==
          CachePoisoningDefense::RejectReason::forgedVary);
    delete twoVaryLines;

    // Vary:* combined with another selector is malformed.
    HttpReply *starMix = makeReply("Vary: *, User-Agent\r\nContent-Length: 0\r\n\r\n");
    CHECK(CachePoisoningDefense::scanResponse(*request, *starMix) ==
          CachePoisoningDefense::RejectReason::forgedVary);
    delete starMix;

    // A well-formed Vary remains trustworthy (no hit-rate impact).
    HttpReply *goodVary = makeReply("Vary: Accept-Encoding, User-Agent\r\nContent-Length: 0\r\n\r\n");
    CHECK(CachePoisoningDefense::responseVaryIsTrustworthy(*goodVary));
    CHECK(CachePoisoningDefense::scanResponse(*request, *goodVary) ==
          CachePoisoningDefense::RejectReason::none);
    delete goodVary;

    // Vary:* alone is legitimate (mandatory revalidation).
    HttpReply *starOnly = makeReply("Vary: *\r\nContent-Length: 0\r\n\r\n");
    CHECK(CachePoisoningDefense::responseVaryIsTrustworthy(*starOnly));
    delete starOnly;
}

static void
testResponseSplitting()
{
    HttpRequest *request = makeRequest("http://victim.example/page", "victim.example");

    // First confirm the strict parser itself rejects raw splitting payloads
    // (defense in depth: such responses never even reach the storage check).
    {
        HttpReply rejected;
        Http::ContentLengthInterpreter interpreter;
        static const char crPayload[] = "X-Poison: value\rSet-Cookie: evil=1\r\nContent-Length: 0\r\n\r\n";
        CHECK(!rejected.header.parse(crPayload, sizeof(crPayload) - 1, interpreter));
    }
    {
        HttpReply rejected;
        Http::ContentLengthInterpreter interpreter;
        static const char nulPayload[] = "X-Poison: value\0Hidden: injected\r\nContent-Length: 0\r\n\r\n";
        CHECK(!rejected.header.parse(nulPayload, sizeof(nulPayload) - 1, interpreter));
    }

    // Bare CR embedded in a stored field value (as a relaxed parser or an
    // adaptation component could produce) must block cache storage.
    HttpReply *crInjection = makeReplyWithInjectedHeader("X-Poison", "value\rSet-Cookie: evil=1");
    CHECK(CachePoisoningDefense::scanResponse(*request, *crInjection) ==
          CachePoisoningDefense::RejectReason::responseSplitting);
    delete crInjection;

    // Embedded LF in a field value is refused as well.
    HttpReply *lfInjection = makeReplyWithInjectedHeader("X-Poison", "value\nSet-Cookie: evil=1");
    CHECK(CachePoisoningDefense::scanResponse(*request, *lfInjection) ==
          CachePoisoningDefense::RejectReason::responseSplitting);
    delete lfInjection;

    // NUL bytes inside field values cannot be safely stored or replayed.
    static const char nulValue[] = "value\0Hidden";
    HttpReply *nulInjection = makeReplyWithInjectedHeader("X-Poison", nulValue);
    CHECK(!CachePoisoningDefense::responseHeadersAreNotSplit(*nulInjection));
    CHECK(CachePoisoningDefense::scanResponse(*request, *nulInjection) ==
          CachePoisoningDefense::RejectReason::responseSplitting);
    delete nulInjection;

    // Clean headers pass.
    HttpReply *clean = makeReply("Content-Type: text/plain\r\nContent-Length: 4\r\n\r\n");
    CHECK(CachePoisoningDefense::responseHeadersAreNotSplit(*clean));
    CHECK(CachePoisoningDefense::scanResponse(*request, *clean) ==
          CachePoisoningDefense::RejectReason::none);
    delete clean;
}

static void
testCacheKeyBinding()
{
    // Same URI, different Host authorities MUST yield different public keys.
    HttpRequest *victim = makeRequest("http://victim.example/page", "victim.example");
    HttpRequest *attacker = makeRequest("http://victim.example/page", "attacker.example");
    // storeKeyPublic*() return a pointer to a shared static digest, so each
    // result has to be duplicated before the next key is computed.
    cache_key *victimKey = storeKeyDup(storeKeyPublicByRequest(victim));
    cache_key *attackerKey = storeKeyDup(storeKeyPublicByRequest(attacker));
    CHECK(storeKeyHashCmp(victimKey, attackerKey) != 0);

    // Host comparison is case-insensitive, so legitimate traffic keeps a
    // stable key regardless of header casing.
    HttpRequest *upperHost = makeRequest("http://victim.example/page", "VICTIM.EXAMPLE");
    cache_key *upperKey = storeKeyDup(storeKeyPublicByRequest(upperHost));
    CHECK(storeKeyHashCmp(victimKey, upperKey) == 0);

    // Presence of a Vary marker always changes the key, and different
    // markers produce different keys for the same URL/Host.
    HttpRequest *varyA = makeRequest("http://victim.example/page", "victim.example");
    HttpRequest *varyB = makeRequest("http://victim.example/page", "victim.example");
    varyA->vary_headers = SBuf("accept-encoding=\"gzip\"");
    varyB->vary_headers = SBuf("accept-encoding=\"identity\"");
    cache_key *keyA = storeKeyDup(storeKeyPublicByRequest(varyA));
    cache_key *keyB = storeKeyDup(storeKeyPublicByRequest(varyB));
    CHECK(storeKeyHashCmp(keyA, keyB) != 0);
    CHECK(storeKeyHashCmp(victimKey, keyA) != 0);

    // Key stability: the same inputs always produce the same key, which is
    // what preserves the cache hit rate for compliant requests.
    cache_key *victimKeyAgain = storeKeyDup(storeKeyPublicByRequest(victim));
    CHECK(storeKeyHashCmp(victimKey, victimKeyAgain) == 0);

    storeKeyFree(victimKey);
    storeKeyFree(attackerKey);
    storeKeyFree(upperKey);
    storeKeyFree(keyA);
    storeKeyFree(keyB);
    storeKeyFree(victimKeyAgain);
}

int
main()
{
    Mem::Init();
    Config.onoff.relaxed_header_parser = 0;

    testHostMismatch();
    testForgedVary();
    testResponseSplitting();
    testCacheKeyBinding();

    if (failures) {
        std::cerr << failures << " cache-poisoning defense acceptance check(s) failed" << std::endl;
        return 1;
    }
    std::cout << "all cache-poisoning defense acceptance checks passed" << std::endl;
    return 0;
}
