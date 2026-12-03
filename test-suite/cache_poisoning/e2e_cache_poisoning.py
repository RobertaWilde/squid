#!/usr/bin/env python3
"""
End-to-end cache-poisoning acceptance test for Squid.

Runs a real (built) squid binary in front of a local origin server and
verifies:

  1. Wrong-Host responses never enter the shared cache (no HIT, no leak).
  2. Forged/malformed Vary responses never enter the shared cache.
  3. Response-splitting payloads never enter the shared cache.
  4. Normal, well-formed responses still produce cache HITs (hit rate is
     not reduced for compliant traffic).

The script is self-contained and only needs python3, curl and a squid
build tree. Usage:
    e2e_cache_poisoning.py --squid /path/to/squid --workdir /tmp/cpd-e2e
"""

import argparse
import http.server
import os
import shutil
import signal
import socketserver
import subprocess
import sys
import threading
import time


class Origin(http.server.BaseHTTPRequestHandler):
    # Maps (path) -> (status, headers, body); default is a cacheable page.
    attack_mode = {}
    request_log = []

    def log_message(self, *args):
        pass

    def _send(self, status, headers, body):
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        Origin.request_log.append((self.headers.get("Host"), self.path))
        body = b"origin-body-for-" + self.path.encode()
        headers = [
            ("Cache-Control", "max-age=3600, public"),
            ("Content-Type", "text/plain"),
        ]
        mode = Origin.attack_mode.get(self.path)
        if mode == "forged-vary":
            # Duplicate Vary selectors: refused storage by Squid.
            headers.append(("Vary", "Accept-Encoding, Accept-Encoding"))
        elif mode == "valid-vary":
            headers.append(("Vary", "Accept-Encoding"))
        elif mode == "splitting":
            # Raw CR inside a field value: strict parser rejects the field,
            # and the response must never become a shared cache object.
            self._send_raw(
                b"HTTP/1.1 200 OK\r\n"
                b"Cache-Control: max-age=3600, public\r\n"
                b"X-Poison: value\rSet-Cookie: evil=1\r\n"
                b"Content-Type: text/plain\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
            )
            return
        elif mode == "vary-star-mix":
            headers.append(("Vary", "*, User-Agent"))
        self._send(200, headers, body)

    def _send_raw(self, raw):
        self.wfile.write(raw)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def wait_port(host, port, timeout=10.0):
    import socket
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), 0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def curl(proxy_port, url, host_header=None):
    args = ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code} %{size_download}",
            "-x", f"http://127.0.0.1:{proxy_port}", "--noproxy", "", "--max-time", "15"]
    if host_header:
        args += ["-H", f"Host: {host_header}"]
    args.append(url)
    return subprocess.run(args, capture_output=True, text=True, check=True).stdout


def squid_request(proxy_port, raw_request):
    """Send a raw HTTP request through the proxy (for Host-forgery tests)."""
    import socket
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=10) as sock:
        sock.sendall(raw_request)
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    return data


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--squid", required=True)
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--proxy-port", type=int, default=3128)
    parser.add_argument("--defenses", default="on",
                        choices=("on", "off"),
                        help="value of the cache_poisoning_defenses directive")
    parser.add_argument("--mime-table",
                        default=os.path.join(os.path.dirname(__file__), "..", "..", "src", "mime.conf.default"))
    parser.add_argument("--unlinkd",
                        default=os.path.join(os.path.dirname(__file__), "..", "..", "src", "unlinkd"))
    parser.add_argument("--icon-dir",
                        default=os.path.join(os.path.dirname(__file__), "..", "..", "icons"))
    parser.add_argument("--error-dir",
                        default=os.path.join(os.path.dirname(__file__), "..", "..", "errors", "templates"))
    args = parser.parse_args()

    failures = []

    if os.path.exists(args.workdir):
        shutil.rmtree(args.workdir)
    os.makedirs(args.workdir)
    cache_dir = os.path.join(args.workdir, "cache")
    os.makedirs(cache_dir)

    origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    origin_port = origin.server_address[1]
    threading.Thread(target=origin.serve_forever, daemon=True).start()

    conf = os.path.join(args.workdir, "squid.conf")
    with open(conf, "w") as f:
        f.write(f"""
http_port 127.0.0.1:{args.proxy_port}
cache_dir ufs {cache_dir} 100 16 256
pid_filename {args.workdir}/squid.pid
access_log stdio:{args.workdir}/access.log
cache_log {args.workdir}/cache.log
http_access allow all
cache_poisoning_defenses {args.defenses}
# "warn" keeps the relaxed parser's normalization (so the response reaches
# the storage layer) while logging the bare-CR anomaly, demonstrating the
# response-splitting defense end-to-end.
relaxed_header_parser warn
shutdown_lifetime 1 second
mime_table {os.path.abspath(args.mime_table)}
unlinkd_program {os.path.abspath(args.unlinkd)}
icon_directory {os.path.abspath(args.icon_dir)}
error_directory {os.path.abspath(args.error_dir)}
""")

    # Initialise the UFS swap directories before starting Squid.
    subprocess.run([args.squid, "-f", conf, "-z", "-N"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    squid_stdout = open(os.path.join(args.workdir, "squid-stdout.log"), "w")
    squid = subprocess.Popen(
        [args.squid, "-f", conf, "-N", "-d", "1"],
        stdout=squid_stdout, stderr=subprocess.STDOUT, text=True,
    )
    try:
        proxy_port = args.proxy_port
        if not wait_port("127.0.0.1", proxy_port):
            raise RuntimeError("proxy port never accepted connections; see "
                               f"{args.workdir}/squid-stdout.log")

        base = f"http://127.0.0.1:{origin_port}"

        if args.defenses == "off":
            # Compatibility mode: poisoning responses are cacheable again,
            # proving the feature can be fully disabled without breaking
            # normal proxy operation or baseline caching.
            curl(proxy_port, base + "/compat-off")
            origin_hits = len(Origin.request_log)
            curl(proxy_port, base + "/compat-off")
            if len(Origin.request_log) != origin_hits:
                failures.append("baseline caching broke with defenses disabled")
            # The forged-Vary response must no longer be blocked from the
            # cache by this feature: no SECURITY refusal lines are logged, and
            # the response keeps flowing normally (log verification below).
            Origin.attack_mode["/compat-vary"] = "forged-vary"
            forged_status = curl(proxy_port, base + "/compat-vary")
            if not forged_status.startswith("200"):
                failures.append("forged-Vary response delivery broke with defenses disabled")

        # --- Baseline: normal responses must cache and produce HITs.
        if args.defenses == "on":
            curl(proxy_port, base + "/normal")
            hits_before = len(Origin.request_log)
            curl(proxy_port, base + "/normal")
            if len(Origin.request_log) != hits_before:
                failures.append("normal response was not served from cache (hit-rate regression)")

            # --- Attack 1: wrong Host. The origin receives the forged Host,
            # but Squid must refuse to store the response under any shared key.
            forged_host = "attacker.invalid"
            raw = (f"GET http://127.0.0.1:{origin_port}/host-attack HTTP/1.1\r\n"
                   f"Host: {forged_host}\r\nProxy-Connection: close\r\n\r\n").encode()
            resp1 = squid_request(proxy_port, raw)
            if b"200" not in resp1.split(b"\r\n", 1)[0]:
                failures.append("wrong-Host response was not delivered to the requesting client")
            # Re-fetch through the legitimate authority: must be an origin MISS,
            # proving nothing poisoned was cached.
            origin_hits = len(Origin.request_log)
            curl(proxy_port, base + "/host-attack")
            if len(Origin.request_log) <= origin_hits:
                failures.append("wrong-Host response was served from the shared cache")

            # --- Attack 2: forged Vary.
            Origin.attack_mode["/vary-attack"] = "forged-vary"
            curl(proxy_port, base + "/vary-attack")
            origin_hits = len(Origin.request_log)
            curl(proxy_port, base + "/vary-attack")
            if len(Origin.request_log) <= origin_hits:
                failures.append("forged-Vary response was served from the shared cache")

            Origin.attack_mode["/vary-attack2"] = "vary-star-mix"
            curl(proxy_port, base + "/vary-attack2")
            origin_hits = len(Origin.request_log)
            curl(proxy_port, base + "/vary-attack2")
            if len(Origin.request_log) <= origin_hits:
                failures.append("malformed Vary:* response was served from the shared cache")

            # --- Attack 3: response splitting.
            # Layer 1: the parser normalizes (relaxed) or rejects (strict) a
            # bare CR; either way the response must never be reusable from the
            # shared cache. Layer 2 (storage-time CR/LF/NUL scanning) is
            # covered by the C++ acceptance harness, including entries that
            # reach the store with injection bytes after normalization.
            Origin.attack_mode["/split-attack"] = "splitting"
            split_resp = curl(proxy_port, base + "/split-attack")
            if not split_resp.startswith("200") and not split_resp.startswith(("4", "5")):
                failures.append(f"unexpected status for splitting response: {split_resp!r}")
            origin_hits = len(Origin.request_log)
            curl(proxy_port, base + "/split-attack")
            if len(Origin.request_log) <= origin_hits:
                failures.append("response-splitting payload was served from the shared cache")

            # --- Post-attack baseline: caching still works for good traffic.
            curl(proxy_port, base + "/normal2")
            origin_hits = len(Origin.request_log)
            curl(proxy_port, base + "/normal2")
            if len(Origin.request_log) != origin_hits:
                failures.append("cache stopped working for compliant traffic after attacks")

    finally:
        squid.send_signal(signal.SIGTERM)
        try:
            squid.wait(timeout=10)
        except subprocess.TimeoutExpired:
            squid.kill()
        squid_stdout.close()
        origin.shutdown()

    with open(os.path.join(args.workdir, "cache.log")) as f:
        log_text = f.read()
    if args.defenses == "off":
        if "cache-poisoning defense" in log_text:
            failures.append("poisoning defenses still enforced after cache_poisoning_defenses off")
        if not failures:
            print("compatibility mode (cache_poisoning_defenses off) behaved as expected")
        return 0 if not failures else 1
    for marker in ("Host header", "malformed or duplicate Vary"):
        if marker not in log_text:
            failures.append(f"cache.log missing poisoning warning for: {marker}")
    if ("response splitting" not in log_text and
            "suspicious CR characters" not in log_text and
            "unparsable HTTP header field" not in log_text):
        failures.append("cache.log missing any response-splitting defense warning")

    if failures:
        print("E2E FAILURES:")
        for item in failures:
            print(" -", item)
        return 1
    print("all end-to-end cache-poisoning checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
