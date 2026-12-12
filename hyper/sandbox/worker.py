"""Runs INSIDE the sandbox (empty network namespace, own PID namespace, throw-away profile). Never imported by the web app.
usage: python -m hyper.sandbox.worker <url> <egress_unix_socket> <work_dir> <budget_seconds>
Output: one JSON object on stdout. The page may run any JavaScript it likes; the only thing it can reach is the relay below,
which leads to the validating egress proxy (hyper/sandbox/egress.py)."""
import fcntl
import os
import json
import socket
import struct
import sys
import threading
import time

PORT = 3128


def lo_up():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    flags = struct.unpack("16sH", fcntl.ioctl(s, 0x8913, struct.pack("16sH", b"lo", 0)))[1]
    fcntl.ioctl(s, 0x8914, struct.pack("16sH", b"lo", flags | 1))


def relay(sock_path):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", PORT)); srv.listen(64)

    def pipe(a, b):
        try:
            while True:
                d = a.recv(16384)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass

    def serve():
        while True:
            c, _ = srv.accept()
            u = socket.socket(socket.AF_UNIX)
            try:
                u.connect(sock_path)
            except OSError:
                c.close(); continue
            threading.Thread(target=pipe, args=(c, u), daemon=True).start()
            threading.Thread(target=pipe, args=(u, c), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()


def main():
    url, sock_path, work, budget = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
    lo_up(); relay(sock_path)
    from playwright.sync_api import sync_playwright
    out = {"requested_url": url, "requests": [], "dialogs": [], "popups": 0, "downloads": 0, "console_errors": 0, "redirects": [], "error": None}
    t0 = time.time()
    with sync_playwright() as p:
        b = p.chromium.launch(headless=True, env={"HOME": work, "TMPDIR": work, "PATH": "/usr/bin:/bin"}, args=[
            *(["--no-sandbox"] if os.environ.get("SANDBOX_EXTERNAL_CONTAINMENT") == "1" else []), "--disable-gpu", "--disable-dev-shm-usage", "--disable-background-networking", "--no-first-run",
            "--disable-extensions", "--disable-sync", "--mute-audio", "--disable-component-update", "--disable-features=WebRtcHideLocalIpsWithMdns",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--webrtc-ip-handling-policy=disable_non_proxied_udp",
            f"--proxy-server=http://127.0.0.1:{PORT}", "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
            "--js-flags=--max-old-space-size=256"])
        ctx = b.new_context(accept_downloads=False, service_workers="block", java_script_enabled=True, ignore_https_errors=True,
                            viewport={"width": 1280, "height": 800}, permissions=[], locale="en-US",
                            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36")
        page = ctx.new_page()
        page.set_default_timeout(int(budget * 700))
        page.on("request", lambda r: out["requests"].append({"url": r.url[:300], "type": r.resource_type, "method": r.method}) if len(out["requests"]) < 400 else None)
        page.on("response", lambda r: out["redirects"].append({"from": r.url[:300], "status": r.status, "to": (r.headers.get("location") or "")[:300]}) if 300 <= r.status < 400 and len(out["redirects"]) < 30 else None)
        page.on("dialog", lambda d: (out["dialogs"].append({"type": d.type, "message": d.message[:200]}), d.dismiss()))
        page.on("popup", lambda pg: (out.__setitem__("popups", out["popups"] + 1), pg.close()))
        page.on("download", lambda d: out.__setitem__("downloads", out["downloads"] + 1))
        page.on("console", lambda m: out.__setitem__("console_errors", out["console_errors"] + 1) if m.type == "error" else None)
        if len(sys.argv) > 5:          # tests only: serve this HTML for the reserved host sandbox-test.example (all other requests still go out through the proxy)
            body = open(sys.argv[5], encoding="utf-8").read()
            page.route("http://sandbox-test.example/**", lambda r: r.fulfill(status=200, body=body, content_type="text/html"))
        try:
            page.goto(url, wait_until="load", timeout=int(budget * 700))
            page.wait_for_timeout(min(2500, max(500, int((budget - (time.time() - t0)) * 300))))   # let timers/redirects run
            # light interaction a kit may wait for (no clicks on links/buttons: nothing is submitted)
            page.mouse.move(200, 200); page.wait_for_timeout(300)
        except Exception as e:
            out["error"] = type(e).__name__ + ": " + str(e)[:160]
        try:
            out["final_url"] = page.url
            out["title"] = page.title()[:200]
            out["dom_html"] = page.content()[:1_500_000]
            out["cookies_set"] = len(ctx.cookies())
            out["dom_stats"] = page.evaluate("""() => ({forms: document.forms.length, pw: document.querySelectorAll('input[type=password]').length,
                iframes: document.querySelectorAll('iframe').length, scripts: document.scripts.length,
                hidden_iframes: [...document.querySelectorAll('iframe')].filter(f => { const r = f.getBoundingClientRect(); return r.width < 3 || r.height < 3 || getComputedStyle(f).visibility === 'hidden' }).length,
                fullscreen_overlay: [...document.querySelectorAll('div,iframe')].some(e => { const s = getComputedStyle(e); const r = e.getBoundingClientRect();
                    return (s.position === 'fixed' || s.position === 'absolute') && r.width >= innerWidth * 0.95 && r.height >= innerHeight * 0.95 && +s.zIndex > 100 }),
                body_text_len: (document.body && document.body.innerText || '').length})""")
        except Exception as e:
            out["error"] = out["error"] or ("read: " + type(e).__name__)
        b.close()
    out["seconds"] = round(time.time() - t0, 2)
    sys.stdout.write(json.dumps(out))


if __name__ == "__main__":
    main()
