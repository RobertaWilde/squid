#!/usr/bin/env python3
"""
End-to-end acceptance test for the session-scoped private cache.

Starts a real built squid in front of a local origin that models a
cookie-session web application (login, private dashboard/profile, logout) and
verifies the three required invariants:

  1. Private-content cache classification follows session state: a session's
     private page is cached and reused for that same session, while a
     logged-out/revoked session is never served cached private content.
  2. After logout the session's cached entries are invalidated and are never
     reused by another session (alice logout does not affect bob, and a new
     session id gets an isolated namespace).
  3. Every cache hit returns the content the origin currently produces for
     that session (cross-session bodies never leak; post-logout requests
     fetch the origin's login-required response).

The script is self-contained (python3 + curl + a built squid). Usage:

    python3 e2e_session_cache.py --squid /path/to/build/src/squid \
        --workdir /tmp/session-cache-e2e

Add --session-cache off to verify the compatibility mode restores the
historical shared-cache behavior (Cache-Control: private responses are not
stored and the feature emits no log markers).
"""

import argparse
import http.server
import os
import re
import shutil
import signal
import socketserver
import subprocess
import sys
import threading
import time
from urllib.parse import urlparse, parse_qs


class SessionOrigin(http.server.BaseHTTPRequestHandler):
    """Minimal session-aware origin. State is shared via class attributes."""

    protocol_version = "HTTP/1.1"

    active_sessions = {
        "alice-token": "alice",
        "bob-token": "bob",
    }
    revoked_tokens = set()
    origin_hits = {}
    state_lock = threading.Lock()

    def log_message(self, *args):
        pass

    def _count(self, path):
        with self.state_lock:
            SessionOrigin.origin_hits[path] = SessionOrigin.origin_hits.get(path, 0) + 1

    def _cookie(self, name):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            if "=" not in part:
                continue
            key, value = part.split("=", 1)
            if key.strip() == name:
                return value.strip().strip('"')
        return ""

    def _send(self, status, headers, body):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _session_user(self):
        token = self._cookie("SESSION")
        with self.state_lock:
            if token in SessionOrigin.revoked_tokens:
                return None
            return SessionOrigin.active_sessions.get(token)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        self._count(path)

        if path == "/public":
            self._send(200, [
                ("Cache-Control", "max-age=3600, public"),
                ("Content-Type", "text/plain; charset=utf-8"),
            ], "PUBLIC-CONTENT-OK")
            return

        if path == "/login" or path.startswith("/login/"):
            if path.startswith("/login/"):
                parts = path.strip("/").split("/")
                user = parts[1] if len(parts) > 1 else "anonymous"
                nonce = parts[2] if len(parts) > 2 else ""
            else:
                user = query.get("user", ["anonymous"])[0]
                nonce = query.get("nonce", [""])[0]
            token = f"{user}-token" + (f"-{nonce}" if nonce else "")
            with self.state_lock:
                SessionOrigin.active_sessions[token] = user
                SessionOrigin.revoked_tokens.discard(token)
            self._send(200, [
                ("Cache-Control", "no-store"),
                ("Content-Type", "text/plain; charset=utf-8"),
                ("Set-Cookie", f"SESSION={token}; Path=/; HttpOnly; Max-Age=3600"),
            ], f"LOGIN-{user}")
            return

        if path == "/logout":
            token = self._cookie("SESSION")
            with self.state_lock:
                SessionOrigin.active_sessions.pop(token, None)
                if token:
                    SessionOrigin.revoked_tokens.add(token)
            self._send(200, [
                ("Cache-Control", "no-store"),
                ("Content-Type", "text/plain; charset=utf-8"),
                ("Set-Cookie", "SESSION=; Path=/; Max-Age=0"),
            ], "LOGGED-OUT")
            return

        if path in ("/dashboard", "/profile"):
            user = self._session_user()
            if user is None:
                self._send(401, [
                    ("Cache-Control", "no-store"),
                    ("Content-Type", "text/plain; charset=utf-8"),
                ], "LOGIN-REQUIRED")
                return
            if path == "/dashboard":
                # Explicitly private: a shared cache must not store it, but a
                # session-scoped private cache may.
                cache_control = "private, max-age=3600"
                body = f"DASHBOARD user={user} token={self._cookie('SESSION')}"
            else:
                # Cacheable without a private directive: the classic case where
                # a shared proxy would leak session content via one URL key.
                cache_control = "max-age=3600"
                body = f"PROFILE user={user} token={self._cookie('SESSION')}"
            self._send(200, [
                ("Cache-Control", cache_control),
                ("Content-Type", "text/plain; charset=utf-8"),
            ], body)
            return

        self._send(404, [("Content-Type", "text/plain")], "NOT-FOUND")


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def wait_port(host, port, timeout=15.0):
    import socket
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), 0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


class Client:
    def __init__(self, proxy_port, workdir):
        self.proxy_port = proxy_port
        self.workdir = workdir
        self.seq = 0
        # Strip every proxy environment setting so the explicit -x proxy is
        # the only route; otherwise a host no_proxy entry could bypass Squid.
        self.env = dict(os.environ)
        for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
                    "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"):
            self.env.pop(key, None)

    def get(self, url, cookie=None):
        self.seq += 1
        header_file = os.path.join(self.workdir, f"hdr-{self.seq}.txt")
        body_file = os.path.join(self.workdir, f"body-{self.seq}.txt")
        args = [
            "curl", "-sS", "--max-time", "20",
            "-x", f"http://127.0.0.1:{self.proxy_port}",
            "-D", header_file, "-o", body_file,
            "-w", "%{http_code}",
        ]
        if cookie:
            args += ["-H", f"Cookie: SESSION={cookie}"]
        args.append(url)
        result = subprocess.run(args, capture_output=True, text=True, env=self.env)
        if result.returncode != 0:
            raise RuntimeError(f"curl failed ({result.returncode}): {result.stderr}")
        status = result.stdout.strip()
        try:
            with open(header_file, "r", encoding="utf-8", errors="replace") as handle:
                headers = handle.read()
            with open(body_file, "r", encoding="utf-8", errors="replace") as handle:
                body = handle.read()
        finally:
            for path in (header_file, body_file):
                try:
                    os.remove(path)
                except OSError:
                    pass
        cache_state = ""
        for line in headers.splitlines():
            lower = line.lower()
            if lower.startswith("cache-status:"):
                # Squid v8 emits the RFC 9211 Cache-Status header, e.g.
                # "zqzl;hit;detail=match" or "zqzl;fwd=miss;detail=mismatch".
                cache_state = line.split(":", 1)[1].strip()
                break
            if lower.startswith("x-cache:") and not cache_state:
                cache_state = line.split(":", 1)[1].strip()
        return status, body, cache_state, headers


def is_cache_hit(cache_state):
    """True when a Cache-Status/X-Cache value reports a cache hit."""
    if not cache_state:
        return None  # header absent; origin-count checks remain authoritative
    lowered = cache_state.lower()
    if "cache-status" in lowered or ";" in lowered:
        return bool(re.search(r"(?:^|;)\s*hit\s*(?:;|$)", lowered))
    return "hit" in lowered


def origin_hits(path):
    with SessionOrigin.state_lock:
        return SessionOrigin.origin_hits.get(path, 0)


def write_config(args, workdir, repo_root):
    cache_dir = os.path.join(workdir, "cache")
    os.makedirs(cache_dir, exist_ok=True)
    mime_table = os.path.join(repo_root, "src", "mime.conf.default")
    unlinkd = os.path.join(repo_root, "src", "unlinkd")
    icon_dir = os.path.join(repo_root, "icons")
    error_dir = os.path.join(repo_root, "errors", "templates")
    lines = [
        f"http_port 127.0.0.1:{args.proxy_port}",
        f"cache_dir ufs {cache_dir} 100 16 256",
        f"pid_filename {workdir}/squid.pid",
        f"access_log stdio:{workdir}/access.log squid",
        f"cache_log {workdir}/cache.log",
        "http_access allow all",
        f"session_cache {args.session_cache}",
        "session_cache_cookie SESSION",
        "session_cache_logout /logout",
        "session_cache_ttl 3600",
        "session_cache_max_sessions 10000",
        "shutdown_lifetime 1 second",
        f"mime_table {mime_table}",
        f"icon_directory {icon_dir}",
        f"error_directory {error_dir}",
    ]
    if os.path.exists(unlinkd):
        lines.append(f"unlinkd_program {unlinkd}")
    conf_path = os.path.join(workdir, "squid.conf")
    with open(conf_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return conf_path


def run_mode(args, repo_root):
    mode = args.session_cache
    failures = []
    workdir = os.path.join(args.workdir, mode)
    if os.path.exists(workdir):
        shutil.rmtree(workdir)
    os.makedirs(workdir)

    SessionOrigin.active_sessions = {"alice-token": "alice", "bob-token": "bob"}
    SessionOrigin.revoked_tokens.clear()
    SessionOrigin.origin_hits.clear()

    origin = ThreadingHTTPServer(("127.0.0.1", 0), SessionOrigin)
    origin_port = origin.server_address[1]
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{origin_port}"
    client = Client(args.proxy_port, workdir)
    conf_path = write_config(args, workdir, repo_root)

    init = subprocess.run([args.squid, "-f", conf_path, "-z", "-N"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if init.returncode != 0:
        origin.shutdown()
        return [f"squid -z failed for mode={mode}: {init.stderr[-500:]}"]

    squid_log = open(os.path.join(workdir, "squid-stdout.log"), "w", encoding="utf-8")
    squid = subprocess.Popen([args.squid, "-f", conf_path, "-N", "-d", "1"],
                             stdout=squid_log, stderr=subprocess.STDOUT, text=True)
    try:
        if not wait_port("127.0.0.1", args.proxy_port):
            return [f"proxy port {args.proxy_port} never accepted connections; "
                    f"see {workdir}/squid-stdout.log"]

        client.get(base + "/public")
        public_before = origin_hits("/public")
        _, _, xcache, _ = client.get(base + "/public")
        if origin_hits("/public") != public_before:
            failures.append("public baseline response was not cached (hit-rate regression)")
        elif is_cache_hit(xcache) is False:
            failures.append(f"public repeat reported non-hit Cache-Status/X-Cache={xcache!r}")
        print(f"  [info] public repeat X-Cache={xcache or '(absent)'}")

        if mode == "off":
            # Historical rules refuse CC:private storage, so two fetches both
            # reach the origin and the feature stays silent.
            client.get(base + "/dashboard", cookie="alice-token")
            before = origin_hits("/dashboard")
            status, body, _, _ = client.get(base + "/dashboard", cookie="alice-token")
            if status != "200" or "DASHBOARD user=alice" not in body:
                failures.append(f"[off] private dashboard delivery broken: {status} {body!r}")
            if origin_hits("/dashboard") != before + 1:
                failures.append("[off] CC:private response was cached despite session_cache off")
        else:
            failures.extend(run_on_checks(client, base))

    finally:
        squid.send_signal(signal.SIGTERM)
        try:
            squid.wait(timeout=10)
        except subprocess.TimeoutExpired:
            squid.kill()
            squid.wait()
        squid_log.close()
        origin.shutdown()

    log_text = ""
    cache_log = os.path.join(workdir, "cache.log")
    if os.path.exists(cache_log):
        with open(cache_log, "r", encoding="utf-8", errors="replace") as handle:
            log_text = handle.read()

    if mode == "off":
        if "Session cache:" in log_text:
            failures.append("[off] session cache emitted log markers while disabled")
    else:
        if "Session cache:" not in log_text:
            failures.append("cache.log missing Session cache lifecycle markers")
        if "logged out" not in log_text:
            failures.append("cache.log missing logout invalidation marker")
        if "FATAL" in log_text or "assertion" in log_text.lower():
            failures.append("cache.log contains FATAL/assertion output")

        access_log = os.path.join(workdir, "access.log")
        if os.path.exists(access_log):
            with open(access_log, "r", encoding="utf-8", errors="replace") as handle:
                access_text = handle.read()
            dashboard_lines = [line for line in access_text.splitlines() if "/dashboard" in line]
            if not any(("TCP_HIT" in line or "TCP_MEM_HIT" in line) for line in dashboard_lines):
                failures.append("access.log has no TCP_HIT/TCP_MEM_HIT for /dashboard")
            if not any(("TCP_MISS" in line or "TCP_REFRESH" in line) for line in dashboard_lines):
                failures.append("access.log has no MISS/refresh line for /dashboard")

    if failures:
        print(f"[{mode}] E2E FAILURES (workdir {workdir}):")
        for item in failures:
            print(" -", item)
        print("--- cache.log tail ---")
        print("\n".join(log_text.splitlines()[-25:]))
    else:
        print(f"[{mode}] all session-cache end-to-end checks passed (workdir {workdir})")
    return failures


def run_on_checks(client, base):
    """The three acceptance invariants for session_cache on."""
    failures = []

    # Criterion 1: same-session private content is cached and reused.
    status, body, _, _ = client.get(base + "/dashboard", cookie="alice-token")
    if status != "200" or "DASHBOARD user=alice" not in body:
        failures.append(f"alice first dashboard failed: {status} {body!r}")
    if origin_hits("/dashboard") != 1:
        failures.append(f"alice first dashboard should hit origin once, got {origin_hits('/dashboard')}")

    status, body, xcache, _ = client.get(base + "/dashboard", cookie="alice-token")
    if status != "200" or "DASHBOARD user=alice" not in body:
        failures.append(f"alice cached dashboard mismatch: {status} {body!r}")
    if origin_hits("/dashboard") != 1:
        failures.append("alice dashboard second request reached origin (session cache HIT missing)")
    if is_cache_hit(xcache) is False:
        failures.append(f"alice dashboard repeat Cache-Status/X-Cache not a hit: {xcache!r}")
    print(f"  [info] alice dashboard repeat X-Cache={xcache or '(absent)'}")

    status, body, _, _ = client.get(base + "/profile", cookie="alice-token")
    if "PROFILE user=alice" not in body:
        failures.append(f"alice profile first failed: {status} {body!r}")
    status, body, _, _ = client.get(base + "/profile", cookie="alice-token")
    if "PROFILE user=alice" not in body:
        failures.append(f"alice profile cached mismatch: {body!r}")
    if origin_hits("/profile") != 1:
        failures.append("alice profile was not served from session cache")

    # Criterion 2: another session gets an isolated key and content.
    status, body, _, _ = client.get(base + "/dashboard", cookie="bob-token")
    if status != "200" or "DASHBOARD user=bob" not in body or "user=alice" in body:
        failures.append(f"bob dashboard leaked/incorrect: {status} {body!r}")
    if origin_hits("/dashboard") != 2:
        failures.append(f"bob dashboard should MISS (distinct scope), origin count={origin_hits('/dashboard')}")
    status, body, _, _ = client.get(base + "/dashboard", cookie="bob-token")
    if "DASHBOARD user=bob" not in body:
        failures.append(f"bob cached dashboard mismatch: {body!r}")
    if origin_hits("/dashboard") != 2:
        failures.append("bob dashboard repeat should be a session-cache HIT")

    # Warm Bob's profile in his own session namespace before the logout test.
    status, body, _, _ = client.get(base + "/profile", cookie="bob-token")
    if status != "200" or "PROFILE user=bob" not in body:
        failures.append(f"bob profile first failed: {status} {body!r}")
    status, body, _, _ = client.get(base + "/profile", cookie="bob-token")
    if "PROFILE user=bob" not in body:
        failures.append(f"bob profile cached mismatch: {body!r}")
    if origin_hits("/profile") != 2:
        failures.append(f"bob profile should be served from his session cache (hits={origin_hits('/profile')})")

    # Anonymous requests must never receive a session's private entry.
    status, body, _, _ = client.get(base + "/dashboard")
    if status != "401" or "LOGIN-REQUIRED" not in body:
        failures.append(f"anonymous dashboard expected 401 LOGIN-REQUIRED, got {status} {body!r}")

    # Alice's entry is still intact immediately before logout.
    dash_before_logout = origin_hits("/dashboard")
    status, body, _, _ = client.get(base + "/dashboard", cookie="alice-token")
    if "DASHBOARD user=alice" not in body or origin_hits("/dashboard") != dash_before_logout:
        failures.append("alice dashboard changed before logout")

    # Logout invalidates Alice's session cache.
    status, body, _, _ = client.get(base + "/logout", cookie="alice-token")
    if status != "200" or "LOGGED-OUT" not in body:
        failures.append(f"logout request failed: {status} {body!r}")

    # Reopen on the same device with the revoked credential: the entry must be
    # gone and the current origin 401 page must be returned.
    status, body, _, _ = client.get(base + "/dashboard", cookie="alice-token")
    if status != "401" or "LOGIN-REQUIRED" not in body:
        failures.append(f"post-logout alice dashboard must be origin 401, got {status} {body!r}")
    if origin_hits("/dashboard") != dash_before_logout + 1:
        failures.append(
            f"post-logout alice dashboard must reach the origin once after purge: "
            f"count={origin_hits('/dashboard')} expected {dash_before_logout + 1}")

    profile_before_post_logout = origin_hits("/profile")
    status, body, _, _ = client.get(base + "/profile", cookie="alice-token")
    if status != "401" or "LOGIN-REQUIRED" not in body:
        failures.append(f"post-logout alice profile must be origin 401, got {status} {body!r}")
    if origin_hits("/profile") != profile_before_post_logout + 1:
        failures.append(f"alice profile entry was not purged by logout (hits={origin_hits('/profile')}, "
                        f"expected {profile_before_post_logout + 1})")

    # Bob's session and cache must be untouched by Alice's logout.
    profile_bob_before = origin_hits("/profile")
    status, body, xcache, _ = client.get(base + "/profile", cookie="bob-token")
    if "PROFILE user=bob" not in body:
        failures.append(f"bob profile affected by alice logout: {status} {body!r}")
    if origin_hits("/profile") != profile_bob_before:
        failures.append("bob profile was re-fetched after alice logout (cross-session purge)")
    bob_dash_before = origin_hits("/dashboard")
    status, body, _, _ = client.get(base + "/dashboard", cookie="bob-token")
    if "DASHBOARD user=bob" not in body or origin_hits("/dashboard") != bob_dash_before:
        failures.append("bob dashboard cache affected by alice logout")
    print(f"  [info] bob profile after alice logout X-Cache={xcache or '(absent)'}")

    # A fresh login with a new session id gets an isolated cached namespace.
    status, body, _, _ = client.get(base + "/login/alice/9")
    if status != "200" or "LOGIN-alice" not in body:
        failures.append(f"re-login failed: {status} {body!r}")
    new_token = "alice-token-9"
    status, body, _, _ = client.get(base + "/dashboard", cookie=new_token)
    if "DASHBOARD user=alice" not in body or "alice-token-9" not in body:
        failures.append(f"new alice session dashboard wrong: {status} {body!r}")
    status, body, _, _ = client.get(base + "/dashboard", cookie=new_token)
    if "DASHBOARD user=alice" not in body:
        failures.append("new alice session dashboard not cached")

    return failures


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.abspath(os.path.join(script_dir, "..", ".."))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--squid", default=os.path.join(repo_root, "src", "squid"),
                        help="path to the built squid binary")
    parser.add_argument("--workdir", default="/tmp/session-cache-e2e")
    parser.add_argument("--proxy-port", type=int, default=31404)
    parser.add_argument("--session-cache", choices=("on", "off"), default="on")
    args = parser.parse_args()

    if not os.path.exists(args.squid):
        print(f"squid binary not found: {args.squid}; build Squid first", file=sys.stderr)
        return 2

    failures = run_mode(args, repo_root)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
