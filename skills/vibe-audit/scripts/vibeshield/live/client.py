"""The gated HTTP client for live checks. This is the safety core of the live probe.

Everything the live probe does to a network target goes through here, and this
module exists to make unsafe probing hard:

  - No request is sent unless the caller passed authorized=True (the agent's
    assertion that the user confirmed they own or may test the target).
  - Only GET and HEAD. Never a method that changes state.
  - An SSRF guard resolves the host and refuses private, loopback-imitating,
    link-local, reserved and cloud-metadata addresses, so a target cannot point
    the probe at an internal service. Localhost is the one allowed loopback, for
    testing your own app.
  - A hard cap on the number of requests and a per-request timeout, so this can
    never become a flood.
  - Redirects are not followed automatically (a redirect could jump past the
    guard); they are reported instead.

Standard library only.
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse

MAX_REQUESTS = 40
TIMEOUT = 10
MAX_BODY = 20000
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class BlockedTarget(Exception):
    """The target is not allowed: missing authorization, bad scheme, or an address the SSRF guard refuses."""


class BudgetExhausted(Exception):
    """The request cap was reached."""


@dataclass
class Response:
    status: int
    headers: dict
    text: str
    url: str


def is_local_host(host: str) -> bool:
    host = (host or "").strip("[]").lower()
    return host in LOCAL_HOSTS or host.endswith((".localhost", ".test"))


def _resolved_ips(host: str) -> list:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise BlockedTarget(f"cannot resolve host '{host}': {exc}") from exc
    ips = []
    for info in infos:
        try:
            ips.append(ipaddress.ip_address(info[4][0].split("%")[0]))
        except ValueError:
            continue
    if not ips:
        raise BlockedTarget(f"host '{host}' did not resolve to an IP address")
    return ips


def validate_target(url: str, authorized: bool) -> str:
    """Return the normalized base URL, or raise BlockedTarget. Enforces the gate and the SSRF guard."""
    if not authorized:
        raise BlockedTarget(
            "live probing is off by default. Pass --i-am-authorized only for a target you own or are "
            "authorised to test, and confirm the host with the user first.")
    parsed = urlparse(url if "://" in url else "https://" + url)
    if parsed.scheme not in ("http", "https"):
        raise BlockedTarget(f"only http and https are allowed, not '{parsed.scheme}'")
    host = parsed.hostname
    if not host:
        raise BlockedTarget("no host in the target URL")
    base = f"{parsed.scheme}://{parsed.netloc}"
    # Decide by the ADDRESS the host actually resolves to, not by its name, so a
    # name that points at an internal IP cannot slip through. Loopback (your own
    # machine) is allowed; a public address is allowed with authorization; a
    # private, link-local, reserved, metadata or mixed result is refused.
    ips = _resolved_ips(host)
    if all(ip.is_loopback for ip in ips):
        return base
    for ip in ips:
        if ip.is_loopback or not ip.is_global or ip.is_multicast or ip.is_reserved:
            raise BlockedTarget(
                f"host '{host}' resolves to a non-public address ({ip}). The probe refuses private, loopback, "
                "link-local, reserved, cloud-metadata and mixed results to avoid reaching internal services. "
                "Use 'localhost' to test your own machine.")
    return base


class Client:
    """A read-only, budgeted HTTP client bound to one validated target."""

    def __init__(self, target: str, authorized: bool, max_requests: int = MAX_REQUESTS, timeout: int = TIMEOUT):
        self.base = validate_target(target, authorized).rstrip("/")
        self.host = urlparse(self.base).hostname
        self.authorized = authorized
        self.remaining = max_requests
        self.timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect())
        self.requests_made = 0

    def _request(self, method: str, path: str, headers: dict | None = None) -> Response:
        if method not in ("GET", "HEAD"):
            raise BlockedTarget(f"only GET and HEAD are allowed, not {method}")
        if self.remaining <= 0:
            raise BudgetExhausted(f"request cap ({MAX_REQUESTS}) reached")
        url = path if path.startswith(("http://", "https://")) else self.base + ("" if path.startswith("/") else "/") + path
        # re-validate: an absolute path or a caller mistake must not escape the guard
        if urlparse(url).hostname != self.host:
            raise BlockedTarget(f"refusing to follow a request to a different host ({urlparse(url).hostname})")
        self.remaining -= 1
        self.requests_made += 1
        hdrs = {"User-Agent": "VibeShield/0.2 (authorized security test)"}
        hdrs.update(headers or {})
        req = urllib.request.Request(url, method=method, headers=hdrs)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                body = "" if method == "HEAD" else resp.read(MAX_BODY).decode("utf-8", "replace")
                return Response(resp.status, {k.lower(): v for k, v in resp.headers.items()}, body, resp.url)
        except urllib.error.HTTPError as e:
            body = "" if method == "HEAD" else e.read(MAX_BODY).decode("utf-8", "replace")
            return Response(e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, body, url)
        except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as e:
            return Response(0, {}, f"request failed: {e}", url)

    def get(self, path: str = "/", headers: dict | None = None) -> Response:
        return self._request("GET", path, headers)

    def head(self, path: str = "/", headers: dict | None = None) -> Response:
        return self._request("HEAD", path, headers)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # do not follow; the guard must re-check every hop
