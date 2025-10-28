#!/usr/bin/env python3
"""
Network Explorer Dashboard
- Shows hostname, local IP, public IP
- Checks a few websites with HEAD requests (status + response time)
- Reports TLS/SSL certificate expiry for a chosen host
"""
from __future__ import annotations
import socket
import ssl
import time
from datetime import datetime, timezone

# Try to use requests; gracefully fall back to urllib if unavailable.
try:
    import requests  # type: ignore
    HAVE_REQUESTS = True
except Exception:
    import urllib.request, urllib.error  # type: ignore
    HAVE_REQUESTS = False

TIMEOUT = 5  # seconds

def get_hostname() -> str:
    return socket.gethostname()

def get_local_ip() -> str:
    """
    More reliable than gethostbyname(gethostname()).
    Opens a UDP socket to a public IP (no traffic sent) to learn our interface IP.
    """
    ip = "unknown"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        pass
    return ip

def get_public_ip() -> str:
    try:
        if HAVE_REQUESTS:
            r = requests.get("https://api.ipify.org?format=json", timeout=TIMEOUT)
            r.raise_for_status()
            return r.json().get("ip", "unknown")
        else:
            with urllib.request.urlopen("https://api.ipify.org?format=json", timeout=TIMEOUT) as resp:
                import json as _json
                data = _json.loads(resp.read().decode("utf-8"))
                return data.get("ip", "unknown")
    except Exception:
        return "unknown"

def head_status(url: str) -> tuple[int | None, float | None, str | None]:
    """
    Returns (status_code, elapsed_ms, error_message)
    Uses HEAD to be polite; falls back to GET if the server disallows HEAD.
    """
    start = time.perf_counter()
    try:
        if HAVE_REQUESTS:
            try:
                resp = requests.head(url, timeout=TIMEOUT, allow_redirects=True)
                # Some sites return 405 for HEAD; fall back to GET.
                if resp.status_code == 405:
                    resp = requests.get(url, timeout=TIMEOUT, allow_redirects=True, stream=True)
                elapsed_ms = (time.perf_counter() - start) * 1000
                return resp.status_code, round(elapsed_ms, 1), None
            except requests.RequestException as e:
                elapsed_ms = (time.perf_counter() - start) * 1000
                return None, round(elapsed_ms, 1), str(e)
        else:
            # urllib fallback
            import urllib.request, urllib.error
            req = urllib.request.Request(url, method="HEAD")
            try:
                with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                    elapsed_ms = (time.perf_counter() - start) * 1000
                    return resp.getcode(), round(elapsed_ms, 1), None
            except urllib.error.HTTPError as e:
                # Fall back to GET if HEAD not allowed
                if e.code == 405:
                    req = urllib.request.Request(url, method="GET")
                    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                        elapsed_ms = (time.perf_counter() - start) * 1000
                        return resp.getcode(), round(elapsed_ms, 1), None
                elapsed_ms = (time.perf_counter() - start) * 1000
                return e.code, round(elapsed_ms, 1), str(e)
            except Exception as e:
                elapsed_ms = (time.perf_counter() - start) * 1000
                return None, round(elapsed_ms, 1), str(e)
    except Exception as e:
        elapsed_ms = (time.perf_counter() - start) * 1000
        return None, round(elapsed_ms, 1), str(e)

def ssl_expiry_days(hostname: str, port: int = 443) -> tuple[int | None, str | None]:
    """
    Returns (days_until_expiry, error_message)
    """
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter")
        if not_after is None:
            return None, "No notAfter in certificate"
        # Example format: 'Oct 15 12:00:00 2026 GMT'
        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        days = int((expires - now).total_seconds() // 86400)
        return days, None
    except Exception as e:
        return None, str(e)

def row(*cols: object, widths: tuple[int, ...] | None = None) -> str:
    s = []
    for i, c in enumerate(cols):
        w = widths[i] if widths and i < len(widths) else None
        txt = str(c) if c is not None else "-"
        if w:
            s.append(txt.ljust(w)[:w])
        else:
            s.append(txt)
    return " | ".join(s)

def main() -> None:
    print("=" * 72)
    print("Network Explorer Dashboard")
    print("=" * 72)
    print(f"Hostname : {get_hostname()}")
    print(f"Local IP : {get_local_ip()}")
    print(f"Public IP: {get_public_ip()}")
    print("-" * 72)

    urls = [
        "https://www.google.com",
        "https://www.github.com",
        "https://httpbin.org/status/204",
        "https://httpbin.org/status/404",
    ]
    print("Website checks (HEAD with fallback):")
    print(row("URL", "Status", "Time (ms)", "Error", widths=(34, 8, 10, 12)))
    print("-" * 72)
    for u in urls:
        status, ms, err = head_status(u)
        print(row(u, status, ms, (err[:12] + "…") if err and len(err) > 12 else (err or ""), widths=(34, 8, 10, 12)))

    print("-" * 72)
    host_for_tls = "github.com"
    days, err = ssl_expiry_days(host_for_tls)
    if days is not None:
        print(f"TLS cert for {host_for_tls} expires in ~{days} days.")
    else:
        print(f"TLS cert check for {host_for_tls} failed: {err}")
    print("=" * 72)

if __name__ == "__main__":
    main()
