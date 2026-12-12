"""Validating egress proxy for the analysis sandbox.

The browser inside the sandbox has NO network of its own (empty network namespace). Its only way out is a relay to the
unix socket served here. Every connection is checked HERE, after name resolution and against the resolved address:
  * only http/https, ports 80/443/8080/8443
  * every resolved address must be globally routable -> private ranges, loopback, link-local (169.254.169.254 cloud
    metadata), CGNAT, multicast, reserved, IPv4-mapped/6to4 forms and integer/hex host spellings are all refused
  * the proxy connects to the address it validated (no second lookup -> no DNS rebinding)
  * byte, connection-count and wall-clock budgets
"""
import ipaddress
import os
import select
import socket
import socketserver
import threading
import time
from urllib.parse import urlsplit

ALLOWED_PORTS = {80, 443, 8080, 8443}
BAD_SUFFIX = (".local", ".internal", ".localhost", ".lan", ".home", ".corp", ".intranet")


def ip_is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address):
        if a.ipv4_mapped is not None:
            return ip_is_public(str(a.ipv4_mapped))
        if a.sixtofour is not None:
            return ip_is_public(str(a.sixtofour))
        if a.teredo is not None:
            return False
    if not a.is_global or a.is_multicast or a.is_reserved or a.is_loopback or a.is_link_local or a.is_private or a.is_unspecified:
        return False
    return True


def resolve_public(host, port):
    """-> (ip, None) for the first public address of `host`, or (None, reason). Refuses if ANY address is non-public."""
    h = (host or "").strip("[]").lower().rstrip(".")
    if not h:
        return None, "empty host"
    if h == "localhost" or h.endswith(BAD_SUFFIX) or "." not in h and ":" not in h and not h.isdigit() and not h.startswith("0x"):
        return None, "internal host name"
    if port not in ALLOWED_PORTS:
        return None, f"port {port} not allowed"
    try:
        infos = socket.getaddrinfo(h, port, type=socket.SOCK_STREAM)
    except OSError:
        return None, "unresolvable"
    ips = [i[4][0] for i in infos]
    if not ips:
        return None, "unresolvable"
    bad = [i for i in ips if not ip_is_public(i)]
    if bad:
        return None, f"non-public address {bad[0]}"
    return ips[0], None


def check_url(url):
    """Pre-flight for a URL the user asked us to open. -> (ok, reason)."""
    try:
        u = urlsplit(url)
    except ValueError:
        return False, "bad url"
    if u.scheme not in ("http", "https"):
        return False, "scheme not allowed"
    if u.username or u.password:
        return False, "credentials in url"
    port = u.port or (443 if u.scheme == "https" else 80)
    ip, why = resolve_public(u.hostname or "", port)
    return (ip is not None), why


class _H(socketserver.BaseRequestHandler):
    def _read_head(self, s):
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 32768:
            c = s.recv(4096)
            if not c:
                break
            buf += c
        return buf

    def handle(self):
        P = self.server.proxy
        s = self.request
        s.settimeout(15)
        if not P.take_slot():
            return
        up = None
        try:
            head = self._read_head(s)
            line = head.split(b"\r\n", 1)[0].decode("latin1", "replace")
            parts = line.split(" ")
            if len(parts) < 3:
                return
            method, target = parts[0], parts[1]
            if method == "CONNECT":
                host, _, port = target.rpartition(":")
                port = int(port or 443); scheme = "https"; rest = b""
            else:
                u = urlsplit(target)
                host, port, scheme = u.hostname, u.port or (443 if u.scheme == "https" else 80), u.scheme
                if scheme not in ("http",):
                    P.log(host, None, False, "scheme not allowed"); s.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n"); return
            ip, why = resolve_public(host, port)
            if ip is None:
                P.log(host, None, False, why)
                s.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\nblocked by sandbox egress policy: " + why.encode() + b"\n")
                return
            P.log(host, ip, True, "")
            up = P.connect_upstream(ip, host, port)
            if method == "CONNECT":
                s.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            else:
                path = target.split("//", 1)[1].split("/", 1)
                path = "/" + path[1] if len(path) > 1 else "/"
                hdr = head.split(b"\r\n", 1)[1]
                up.sendall(f"{method} {path} HTTP/1.1\r\n".encode() + hdr)
            self._pipe(s, up, P)
        except Exception as e:           # a failing connection must never take the proxy down
            P.log("?", None, False, type(e).__name__)
        finally:
            P.release_slot()
            if up:
                try: up.close()
                except OSError: pass

    def _pipe(self, a, b, P):
        socks = [a, b]
        end = P.deadline
        while time.time() < end:
            r, _, _ = select.select(socks, [], [], 1.0)
            for s in r:
                try:
                    d = s.recv(16384)
                except OSError:
                    return
                if not d:
                    return
                if not P.count(len(d)):
                    return
                (b if s is a else a).sendall(d)


class _Srv(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class EgressProxy:
    def __init__(self, sock_path, max_bytes=25_000_000, max_conns=24, ttl=45, upstream=None):
        self.sock_path, self.max_bytes, self.max_conns, self.deadline = sock_path, max_bytes, max_conns, time.time() + ttl
        self.upstream = upstream      # optional "host:port" of a parent HTTP proxy (only for lab networks that force one)
        self.events, self._lock, self._bytes, self._open = [], threading.Lock(), 0, 0
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        self.srv = _Srv(sock_path, _H); self.srv.proxy = self
        os.chmod(sock_path, 0o600)

    def start(self):
        threading.Thread(target=self.srv.serve_forever, daemon=True).start(); return self

    def stop(self):
        self.srv.shutdown(); self.srv.server_close()
        try: os.unlink(self.sock_path)
        except OSError: pass

    def log(self, host, ip, ok, why):
        with self._lock:
            if len(self.events) < 500:
                self.events.append({"host": host, "ip": ip, "allowed": ok, "reason": why})

    def count(self, n):
        with self._lock:
            self._bytes += n
            return self._bytes <= self.max_bytes

    def take_slot(self):
        with self._lock:
            if self._open >= self.max_conns:
                return False
            self._open += 1; return True

    def release_slot(self):
        with self._lock:
            self._open -= 1

    def connect_upstream(self, ip, host, port):
        if self.upstream:        # lab only: we already validated `host` -> `ip`; the parent proxy re-resolves the name
            uh, up_ = self.upstream.rsplit(":", 1)
            c = socket.create_connection((uh, int(up_)), timeout=10)
            c.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
            resp = b""
            while b"\r\n\r\n" not in resp:
                d = c.recv(4096)
                if not d:
                    raise OSError("upstream closed")
                resp += d
            if b" 200" not in resp.split(b"\r\n", 1)[0]:
                raise OSError("upstream refused")
            return c
        return socket.create_connection((ip, port), timeout=10)
