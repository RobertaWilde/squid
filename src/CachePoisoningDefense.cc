/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

/* DEBUG: section 20    Storage Manager Cache-Poisoning Defenses */

#include "squid.h"
#include "CachePoisoningDefense.h"
#include "base/CharacterSet.h"
#include "debug/Stream.h"
#include "HttpHeader.h"
#include "HttpRequest.h"
#include "HttpReply.h"
#include "sbuf/SBuf.h"
#include "SquidString.h"
#include "StrList.h"

#include <cstring>
#include <vector>

namespace {

/// Characters that must never appear inside a parsed header field value once
/// line folding has been removed: NUL terminates parsing, CR/LF delimit
/// header lines and can be abused for response splitting.
bool
containsInjectionBytes(const char *value, const size_t length)
{
    if (!value)
        return false;

    for (size_t i = 0; i < length; ++i) {
        const unsigned char c = static_cast<unsigned char>(value[i]);
        if (c == '\0' || c == '\r' || c == '\n')
            return true;
    }
    return false;
}

bool
containsInjectionBytes(const SBuf &value)
{
    return containsInjectionBytes(value.rawContent(), value.length());
}

bool
containsInjectionBytes(const String &value)
{
    return containsInjectionBytes(value.termedBuf(), value.size());
}

/// Compare a Host header field value against the host[:port] authority of
/// the request URI. The comparison is case-insensitive for the host name
/// and treats an absent URI port or an explicitly supplied default port as
/// equivalent, matching the authority equivalence rules of RFC 7230.
bool
hostAuthorityEquals(const SBuf &hostField, const char *uriHost, int uriPort,
                    const int uriDefaultPort)
{
    static const SBuf whitespace(" \t");
    SBuf authority(hostField);
    authority.trim(whitespace);

    SBuf host = authority;
    SBuf port;
    static const SBuf openBracket("[");
    if (authority.startsWith(openBracket)) {
        const SBuf::size_type bracket = authority.find(']');
        if (bracket == SBuf::npos)
            return false;
        host = authority.substr(0, bracket + 1);
        if (bracket + 1 < authority.length() && authority[bracket + 1] == ':')
            port = authority.substr(bracket + 2);
    } else {
        const SBuf::size_type colon = authority.find(':');
        if (colon != SBuf::npos) {
            host = authority.substr(0, colon);
            port = authority.substr(colon + 1);
        }
    }

    host.toLower();
    const SBuf uriHostBuf(uriHost);
    if (host.cmp(uriHostBuf) != 0)
        return false;

    if (uriPort == 0)
        uriPort = uriDefaultPort;

    if (port.isEmpty())
        return true; // the Host field relies on the scheme default port

    char *parseEnd = nullptr;
    const long parsedPort = strtol(port.c_str(), &parseEnd, 10);
    if (parseEnd == port.c_str() || *parseEnd != '\0' ||
            parsedPort < 1 || parsedPort > 65535)
        return false;

    return static_cast<int>(parsedPort) == uriPort;
}

/// Splits a Vary field value into its individual field-name tokens and
/// verifies each one is a valid, non-empty HTTP token without injection
/// bytes. Duplicate field-names are reported as well: two identical Vary
/// selectors do not add variance but let a crafted response influence
/// variant-key construction.
bool
validVaryFieldValue(const String &value, std::vector<SBuf> &seenNames)
{
    String work(value);
    const char *pos = nullptr;
    const char *item = nullptr;
    int itemLength = 0;
    bool sawAsterisk = false;

    while (strListGetItem(&work, ',', &item, &itemLength, &pos)) {
        if (itemLength <= 0)
            return false;

        SBuf name(item, itemLength);
        static const SBuf whitespace(" \t");
        name.trim(whitespace);
        if (name.isEmpty())
            return false;

        if (containsInjectionBytes(name))
            return false;

        for (const auto ch : name) {
            if (!CharacterSet::TCHAR[static_cast<unsigned char>(ch)])
                return false;
        }

        name.toLower();

        // RFC 7231 Vary:* stands alone and must not be combined with names.
        const bool asterisk = (name.cmp("*") == 0);
        if (asterisk) {
            if (sawAsterisk || !seenNames.empty())
                return false;
            sawAsterisk = true;
        } else if (sawAsterisk) {
            return false;
        }

        for (const auto &seen : seenNames) {
            if (seen.cmp(name) == 0)
                return false;
        }
        seenNames.push_back(name);
    }

    // An empty Vary field (e.g. "Vary:" or "Vary: ,") names no selectors,
    // so it cannot be trusted to participate in the cache key.
    return !seenNames.empty();
}

} // anonymous namespace

namespace CachePoisoningDefense {

bool
responseHostMatchesRequest(const HttpRequest &request)
{
    // Prefer the raw client Host value captured before Squid normalizes the
    // request Host field to the request-URI authority; fall back to the
    // current field for internally generated requests that never had one.
    SBuf hostFieldBuf;
    if (!request.clientHostAuthority.isEmpty())
        hostFieldBuf = request.clientHostAuthority;
    else if (const char *currentHost = request.header.getStr(Http::HdrType::HOST))
        hostFieldBuf = SBuf(currentHost);

    const char *hostField = hostFieldBuf.isEmpty() ? nullptr : hostFieldBuf.c_str();

    // Requests without a Host field (e.g. HTTP/1.0 origin-style traffic)
    // cannot be compared; the URI remains the sole key component.
    if (!hostField)
        return true;

    if (containsInjectionBytes(hostField, strlen(hostField)))
        return false;

    const char *uriHost = request.url.host();
    if (!uriHost || !*uriHost)
        return false;

    const int uriPort = request.url.port().value_or(0);
    const int uriDefaultPort = request.url.getScheme().defaultPort().value_or(0);
    if (!hostAuthorityEquals(SBuf(hostField), uriHost, uriPort, uriDefaultPort)) {
        debugs(20, DBG_IMPORTANT, "SECURITY: cache-poisoning defense: "
               "Host header '" << hostField << "' does not match request "
               "URI authority '" << uriHost << ":" << uriPort << "' for " <<
               request.effectiveRequestUri());
        return false;
    }

    return true;
}

bool
responseVaryIsTrustworthy(const HttpReply &reply)
{
    if (!reply.header.has(Http::HdrType::VARY))
        return true;

    std::vector<SBuf> seenNames;
    HttpHeaderPos headerPos = HttpHeaderInitPos;
    int varyFieldCount = 0;

    while (const auto *entry = reply.header.getEntry(&headerPos)) {
        if (entry->id != Http::HdrType::VARY)
            continue;

        ++varyFieldCount;

        if (containsInjectionBytes(entry->name) || containsInjectionBytes(entry->value)) {
            debugs(20, DBG_IMPORTANT, "SECURITY: cache-poisoning defense: "
                   "Vary header contains CR/LF/NUL injection bytes");
            return false;
        }

        if (!validVaryFieldValue(entry->value, seenNames)) {
            debugs(20, DBG_IMPORTANT, "SECURITY: cache-poisoning defense: "
                   "malformed or duplicate Vary header field value '" <<
                   entry->value << "'");
            return false;
        }
    }

    // Repeated Vary header lines are combined by the parser, but more than
    // one physical line is a common smuggling/poisoning vehicle; require a
    // single, unambiguous Vary field.
    if (varyFieldCount > 1) {
        debugs(20, DBG_IMPORTANT, "SECURITY: cache-poisoning defense: "
               "multiple Vary header fields are not cacheable");
        return false;
    }

    return true;
}

bool
responseHeadersAreNotSplit(const HttpReply &reply)
{
    HttpHeaderPos headerPos = HttpHeaderInitPos;

    while (const auto *entry = reply.header.getEntry(&headerPos)) {
        if (containsInjectionBytes(entry->name) || containsInjectionBytes(entry->value)) {
            debugs(20, DBG_IMPORTANT, "SECURITY: cache-poisoning defense: "
                   "response header '" << entry->name <<
                   "' contains CR/LF/NUL bytes (response splitting attempt)");
            return false;
        }
    }

    if (const char *reasonPhrase = reply.sline.reason()) {
        if (containsInjectionBytes(reasonPhrase, strlen(reasonPhrase)))
            return false;
    }

    return true;
}

RejectReason
scanResponse(const HttpRequest &request, const HttpReply &reply)
{
    if (!responseHostMatchesRequest(request))
        return RejectReason::hostMismatch;

    if (!responseVaryIsTrustworthy(reply))
        return RejectReason::forgedVary;

    if (!responseHeadersAreNotSplit(reply))
        return RejectReason::responseSplitting;

    return RejectReason::none;
}

const char *
RejectReasonDescription(const RejectReason reason)
{
    switch (reason) {
    case RejectReason::none:
        return "no cache-poisoning defense violation";
    case RejectReason::hostMismatch:
        return "Host header does not match request URI authority";
    case RejectReason::forgedVary:
        return "malformed or forged Vary header";
    case RejectReason::responseSplitting:
        return "CR/LF/NUL injection in response headers";
    }
    return "unknown cache-poisoning defense violation";
}

} // namespace CachePoisoningDefense
