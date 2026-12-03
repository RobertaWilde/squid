/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#ifndef SQUID_SRC_CACHEPOISONINGDEFENSE_H
#define SQUID_SRC_CACHEPOISONINGDEFENSE_H

#include "http/forward.h"
#include "sbuf/SBuf.h"

class HttpReply;
class HttpRequest;
class StoreEntry;

/// Cache-poisoning defenses that operate while a fresh origin/peer response
/// is being considered for shared storage. All checks are conservative:
/// a response that fails any of them is still delivered to the requesting
/// client, but it is refused entry into the public cache, so an attacker
/// cannot make other clients receive it.
namespace CachePoisoningDefense
{

/// Reasons a response is refused shared-cache storage.
enum class RejectReason {
    none, ///< response passed all poisoning defenses
    hostMismatch, ///< request Host field does not match the request URI host
    forgedVary, ///< Vary field is malformed or cannot be honored
    responseSplitting ///< response header contains CR/LF/NUL injection
};

/// whether the response Host-related information is consistent with the
/// request that fetched it. A mismatch means the response may have been
/// produced for a different authority and MUST NOT be shared via a key
/// derived from the request URI.
bool responseHostMatchesRequest(const HttpRequest &request);

/// whether every Vary header field in the response is syntactically valid
/// and names request header fields Squid can actually include in the cache
/// key. Rejects empty Vary fields, Vary fields containing CR/LF/NUL, and
/// duplicated Vary field-names (which let an attacker steer variant keys).
bool responseVaryIsTrustworthy(const HttpReply &reply);

/// whether the parsed response headers are free of response-splitting
/// artifacts (bare CR, embedded LF, or NUL bytes inside field values).
bool responseHeadersAreNotSplit(const HttpReply &reply);

/// Runs all storage-time poisoning defenses against the response.
/// \returns RejectReason::none when the response may be stored, or the
/// first failing check otherwise.
RejectReason scanResponse(const HttpRequest &request, const HttpReply &reply);

/// Human-readable description of a RejectReason value, for cache.log.
const char *RejectReasonDescription(RejectReason reason);

} // namespace CachePoisoningDefense

#endif /* SQUID_SRC_CACHEPOISONINGDEFENSE_H */
