/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#ifndef SQUID_SRC_CONNECTTARGETACCESS_H
#define SQUID_SRC_CONNECTTARGETACCESS_H

#include "AccessLogEntry.h"
#include "acl/forward.h"
#include "error/Detail.h"
#include "sbuf/SBuf.h"

#include <cstddef>
#include <string>
#include <unordered_map>
#include <vector>

class HttpRequest;
class StoreEntry;

/// A "target host-port-allowed source" ruleset for CONNECT requests.
///
/// Rules are evaluated in squid.conf order. The first rule whose target
/// (host and port) and source ACLs match wins. If no rule matches, the
/// CONNECT target is denied (fail closed).
class ConnectTargetAccess
{
public:
    struct PortRange {
        unsigned short first = 0;
        unsigned short last = 0;

        bool matches(unsigned short port) const {
            return first <= port && port <= last;
        }
    };

    /// The result of checking a CONNECT target.
    struct Result {
        bool allowed = false;
        int ruleId = 0; ///< winning rule number (or zero when no rule matched)
        SBuf reason; ///< stable, space-free audit token
        ErrorDetail::Pointer detail; ///< nil for allowed results
    };

    /// Parses one connect_target_access directive line and appends its rules.
    void parseRule();

    /// Checks the final CONNECT target, including its source ACLs.
    Result check(HttpRequest *, const AccessLogEntry::Pointer &) const;

    /// Reports configured rules using squid.conf syntax.
    void dump(StoreEntry *, const char *directiveName) const;

private:
    struct Target {
        std::string indexKey; ///< normalized host or suffix root
        std::string displayHost; ///< canonical host spelling for dumping
        bool suffix = false; ///< whether this target is a .domain wildcard
        PortRange ports;
    };

    struct TargetEntry {
        std::size_t ruleIndex = 0;
        PortRange ports;
    };

    struct Rule {
        bool allow = false;
        int id = 0;
        std::vector<std::string> sourceNames;
        ACLList sourceChecklist;
        std::vector<Target> targets;
    };

    using TargetEntries = std::vector<TargetEntry>;
    using TargetIndex = std::unordered_map<std::string, TargetEntries>;

    enum class SourceResult { Matched, Mismatched, Unavailable };
    SourceResult checkSource(const Rule &, HttpRequest *, const AccessLogEntry::Pointer &) const;
    void addTarget(std::size_t ruleIndex, const Target &);

    std::vector<Rule> rules_;
    TargetIndex exactHosts_;
    TargetIndex suffixHosts_;
};

void parse_connect_target_access(ConnectTargetAccess **);
void dump_connect_target_access(StoreEntry *, const char *, ConnectTargetAccess *);
void free_connect_target_access(ConnectTargetAccess **);

#endif /* SQUID_SRC_CONNECTTARGETACCESS_H */
