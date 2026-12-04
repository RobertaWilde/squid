/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

/* DEBUG: section 28    Access Control */

#include "squid.h"
#include "acl/Acl.h"
#include "acl/BoolOps.h"
#include "acl/Checklist.h"
#include "acl/FilledChecklist.h"
#include "acl/Node.h"
#include "acl/Tree.h"
#include "cache_cf.h"
#include "ConfigParser.h"
#include "ConnectTargetAccess.h"
#include "debug/Stream.h"
#include "HttpRequest.h"
#include "ip/Address.h"
#include "Store.h"
#include "sbuf/Stream.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <utility>

namespace {

/// Reports a CONNECT target denial in a compact form suitable for %err_detail.
class ConnectTargetDeniedDetail: public ErrorDetail
{
public:
    ConnectTargetDeniedDetail(const SBuf &aTarget, const int aRuleId, const SBuf &aReason):
        target(aTarget), ruleId(aRuleId), reason(aReason)
    {}

    SBuf brief() const override {
        if (ruleId > 0)
            return ToSBuf("CONNECT_TARGET_DENIED:target=", target, ":rule=", ruleId, ":reason=", reason);
        return ToSBuf("CONNECT_TARGET_DENIED:target=", target, ":rule=none:reason=", reason);
    }

    SBuf verbose(const HttpRequestPointer &) const override {
        if (ruleId > 0)
            return ToSBuf("CONNECT target ", target,
                          " was denied by connect_target_access rule #", ruleId, " (", reason, ").");
        return ToSBuf("CONNECT target ", target, " was denied by connect_target_access (", reason, ").");
    }

private:
    SBuf target;
    int ruleId;
    SBuf reason;
};

/// Normalizes letters without changing the caller's buffer.
std::string
lowercase(const std::string &value)
{
    std::string result(value);
    std::transform(result.begin(), result.end(), result.begin(), [](const unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return result;
}

/// Removes trailing DNS dots.
void
stripTrailingDots(std::string &host)
{
    while (!host.empty() && host.back() == '.')
        host.pop_back();
}

/// Splits a CONNECT target token into host and port-range parts.
bool
splitTarget(const std::string &token, std::string &host, std::string &portRange)
{
    if (token.empty())
        return false;

    // Bracketed IPv6 literal followed by a port.
    if (token.front() == '[') {
        const auto close = token.find(']');
        if (close == std::string::npos || close + 1 >= token.size() || token[close + 1] != ':')
            return false;
        host = token.substr(1, close - 1);
        portRange = token.substr(close + 2);
        return !host.empty() && !portRange.empty();
    }

    const auto colon = token.rfind(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 == token.size())
        return false;

    // Unbracketed IPv6 targets are ambiguous when a port is required.
    if (token.find(':') != colon)
        return false;

    host = token.substr(0, colon);
    portRange = token.substr(colon + 1);
    return true;
}

/// Parses a decimal port or an inclusive first-last range.
bool
parsePortRange(const std::string &text, ConnectTargetAccess::PortRange &range)
{
    const auto dash = text.find('-');
    if (dash != std::string::npos && text.find('-', dash + 1) != std::string::npos)
        return false;

    const auto firstText = dash == std::string::npos ? text : text.substr(0, dash);
    const auto lastText = dash == std::string::npos ? text : text.substr(dash + 1);
    if (firstText.empty() || lastText.empty())
        return false;

    const auto parsePort = [](const std::string &value, unsigned short &port) {
        if (!std::all_of(value.begin(), value.end(), [](const unsigned char c) {
            return std::isdigit(c);
        }))
            return false;

        errno = 0;
        char *end = nullptr;
        const auto parsed = std::strtoul(value.c_str(), &end, 10);
        if (errno || !end || *end || parsed < 1 || parsed > 65535)
            return false;

        port = static_cast<unsigned short>(parsed);
        return true;
    };

    unsigned short first = 0;
    unsigned short last = 0;
    if (!parsePort(firstText, first) || !parsePort(lastText, last) || last < first)
        return false;

    range = {first, last};
    return true;
}

/// Canonicalizes a host and reports whether it is an IP address.
std::pair<std::string, bool>
normalizeHost(const std::string &rawHost)
{
    std::string host = lowercase(rawHost);
    stripTrailingDots(host);

    if (const auto ip = Ip::Address::Parse(host.c_str())) {
        char buf[MAX_IPSTRLEN];
        const auto len = ip->toHostStr(buf, sizeof(buf));
        return {std::string(buf, len), true};
    }

    return {host, false};
}

/// Formats the final CONNECT target for logs and error details.
SBuf
formatTarget(const HttpRequest &request)
{
    const auto host = request.url.host();
    const auto port = request.url.port().value_or(0);
    if (request.url.hostIsNumeric() && request.url.hostIP().isIPv6())
        return ToSBuf('[', host, "]:", port);
    return ToSBuf(host, ':', port);
}

} // namespace

void
ConnectTargetAccess::addTarget(const std::size_t ruleIndex, const Target &target)
{
    const TargetEntry entry{ruleIndex, target.ports};
    auto &index = target.suffix ? suffixHosts_ : exactHosts_;
    index[target.indexKey].push_back(entry);
}

void
ConnectTargetAccess::parseRule()
{
    const char *actionToken = ConfigParser::NextToken();
    if (!actionToken)
        throw TextException("connect_target_access requires allow or deny", Here());

    Rule rule;
    if (!strcmp(actionToken, "allow"))
        rule.allow = true;
    else if (!strcmp(actionToken, "deny"))
        rule.allow = false;
    else
        throw TextException(ToSBuf("connect_target_access expects allow or deny, not ", actionToken), Here());

    std::unique_ptr<Acl::AndNode> sourceAnd(new Acl::AndNode);
    sourceAnd->context(ToSBuf("connect_target_access#", rules_.size() + 1, "-sources"), config_input_line);

    bool seenTo = false;
    size_t sourceCount = 0;
    while (const char *token = ConfigParser::NextToken()) {
        if (!strcmp(token, "to")) {
            seenTo = true;
            break;
        }

        std::string sourceName(token);
        bool negated = false;
        if (sourceName.size() > 1 && sourceName.front() == '!') {
            negated = true;
            sourceName.erase(sourceName.begin());
        }
        if (sourceName.empty())
            throw TextException("connect_target_access has an empty source ACL name", Here());

        const auto sourceAcl = Acl::Node::FindByName(SBuf(sourceName));
        if (!sourceAcl)
            throw TextException(ToSBuf("connect_target_access source ACL not found: ", sourceName), Here());

        sourceAnd->add(negated ? new Acl::NotNode(sourceAcl) : sourceAcl);
        rule.sourceNames.push_back(negated ? "!" + sourceName : sourceName);
        ++sourceCount;
    }

    if (!seenTo || !sourceCount)
        throw TextException("connect_target_access requires source ACLs followed by 'to' and targets", Here());

    size_t targetCount = 0;
    while (const char *token = ConfigParser::NextToken()) {
        std::string host;
        std::string portText;
        if (!splitTarget(token, host, portText))
            throw TextException(ToSBuf("connect_target_access target must be host:port, not ", token), Here());

        PortRange ports;
        if (!parsePortRange(portText, ports))
            throw TextException(ToSBuf("connect_target_access target has an invalid port or port range: ",
                                       token), Here());

        Target target;
        target.ports = ports;

        if (host == "*") {
            throw TextException("connect_target_access does not support a catch-all host; "
                                "list explicit hosts or .domain patterns", Here());
        } else if (host.size() > 2 && host.front() == '*' && host[1] == '.') {
            target.suffix = true;
            host.erase(host.begin()); // convert "*.example.com" to ".example.com"
        } else if (host.front() == '.') {
            target.suffix = true;
        } else if (host.find('*') != std::string::npos) {
            throw TextException(ToSBuf("connect_target_access has an invalid wildcard target: ", host), Here());
        }

        if (target.suffix) {
            auto normalized = normalizeHost(host.substr(1));
            if (normalized.second)
                throw TextException("connect_target_access cannot use an IP address as a domain wildcard", Here());
            if (normalized.first.empty())
                throw TextException("connect_target_access has an empty domain wildcard", Here());
            target.indexKey = std::move(normalized.first);
            target.displayHost = "." + target.indexKey;
        } else {
            auto normalized = normalizeHost(host);
            if (normalized.first.empty())
                throw TextException("connect_target_access has an empty target host", Here());
            target.indexKey = std::move(normalized.first);
            target.displayHost = normalized.second ?
                (host.find(':') != std::string::npos ? "[" + target.indexKey + "]" : target.indexKey) :
                target.indexKey;
        }

        rule.targets.push_back(target);
        ++targetCount;
    }

    if (!targetCount)
        throw TextException("connect_target_access requires at least one host:port target", Here());

    rule.id = rules_.size() + 1;
    auto sourceTree = new Acl::Tree;
    sourceTree->add(sourceAnd.release());
    rule.sourceChecklist = sourceTree;

    const auto ruleIndex = rules_.size();
    rules_.push_back(std::move(rule));
    for (const auto &target : rules_.back().targets)
        addTarget(ruleIndex, target);
}

ConnectTargetAccess::SourceResult
ConnectTargetAccess::checkSource(const Rule &rule, HttpRequest *request, const AccessLogEntry::Pointer &al) const
{
    Must(request);
    Must(rule.sourceChecklist);

    ACLFilledChecklist checklist(nullptr, request);
    if (al)
        checklist.updateAle(al);
    checklist.syncAle(request, nullptr);

    const auto answer = checklist.fastCheck(&rule.sourceChecklist);
    if (!answer.allowed())
        debugs(28, 3, "connect_target_access rule #" << rule.id <<
               " source check did not match: " << answer);
    if (answer.allowed())
        return SourceResult::Matched;
    if (answer.conflicted())
        return SourceResult::Unavailable;
    return SourceResult::Mismatched;
}

ConnectTargetAccess::Result
ConnectTargetAccess::check(HttpRequest *request, const AccessLogEntry::Pointer &al) const
{
    Must(request);

    const auto denied = [&](const SBuf &reason, const int ruleId) {
        const auto target = formatTarget(*request);
        debugs(28, DBG_IMPORTANT, "CONNECT_TARGET_DENIED target=" << target <<
               " source=" << request->client_addr << " rule=" <<
               (ruleId > 0 ? ToSBuf(ruleId) : SBuf("none")) << " reason=" << reason);
        return Result{false, ruleId, reason, new ConnectTargetDeniedDetail(target, ruleId, reason)};
    };

    const std::string host = lowercase(request->url.host());
    const auto port = request->url.port().value_or(0);
    if (port < 1 || !request->url.host()[0])
        return denied(SBuf("INVALID_TARGET"), 0);

    std::vector<const TargetEntry *> candidates;
    candidates.reserve(8);

    if (const auto pos = exactHosts_.find(host); pos != exactHosts_.end()) {
        for (const auto &entry : pos->second)
            candidates.push_back(&entry);
    }

    if (!request->url.hostIsNumeric()) {
        std::string suffix = host;
        while (!suffix.empty()) {
            if (const auto pos = suffixHosts_.find(suffix); pos != suffixHosts_.end()) {
                for (const auto &entry : pos->second)
                    candidates.push_back(&entry);
            }

            const auto dot = suffix.find('.');
            if (dot == std::string::npos)
                break;
            suffix.erase(0, dot + 1);
        }
    }

    std::sort(candidates.begin(), candidates.end(), [](const TargetEntry *a, const TargetEntry *b) {
        return a->ruleIndex < b->ruleIndex;
    });

    bool targetMatched = false;
    bool sourceUnknown = false;
    std::size_t lastRuleIndex = std::numeric_limits<std::size_t>::max();
    for (const auto *entry : candidates) {
        if (!entry->ports.matches(port))
            continue;

        targetMatched = true;
        if (entry->ruleIndex == lastRuleIndex)
            continue;
        lastRuleIndex = entry->ruleIndex;

        const auto &rule = rules_.at(entry->ruleIndex);
        const auto sourceResult = checkSource(rule, request, al);
        if (sourceResult == SourceResult::Matched) {
            if (rule.allow)
                return Result{true, rule.id, SBuf("ALLOWED"), nullptr};
            return denied(SBuf("DENY_RULE"), rule.id);
        }

        if (sourceResult == SourceResult::Unavailable)
            sourceUnknown = true;
    }

    const auto reason = targetMatched
        ? (sourceUnknown ? SBuf("SOURCE_CHECK_UNAVAILABLE") : SBuf("SOURCE_MISMATCH"))
        : SBuf("NO_TARGET_MATCH");
    return denied(reason, 0);
}

void
ConnectTargetAccess::dump(StoreEntry *entry, const char *directiveName) const
{
    for (const auto &rule : rules_) {
        storeAppendPrintf(entry, "%s %s", directiveName, rule.allow ? "allow" : "deny");
        for (const auto &source : rule.sourceNames)
            storeAppendPrintf(entry, " %s", source.c_str());
        storeAppendPrintf(entry, " to");
        for (const auto &target : rule.targets) {
            storeAppendPrintf(entry, " %s:", target.displayHost.c_str());
            if (target.ports.first == target.ports.last)
                storeAppendPrintf(entry, "%u", target.ports.first);
            else
                storeAppendPrintf(entry, "%u-%u", target.ports.first, target.ports.last);
        }
        storeAppendPrintf(entry, "\n");
    }
}

void
parse_connect_target_access(ConnectTargetAccess **config)
{
    assert(config);
    if (!*config)
        *config = new ConnectTargetAccess;
    (*config)->parseRule();
}

void
dump_connect_target_access(StoreEntry *entry, const char *name, ConnectTargetAccess *config)
{
    if (config)
        config->dump(entry, name);
}

void
free_connect_target_access(ConnectTargetAccess **config)
{
    assert(config);
    delete *config;
    *config = nullptr;
}
