"""Web-layer security helpers: IP-aware rate limiting, safe host/URL resolution,
and media content-type sniffing for the aiohttp channel preview / ActivityPub server.
"""
import functools
import ipaddress
import logging
import mimetypes
import os
import re
import threading
import time

try:
    from aiohttp import web
except ImportError:
    web = None

import database

_rate_limit_lock = threading.Lock()
_rate_limits: dict[str, list[float]] = {}  # key -> [timestamps]
_TRUSTED_PROXIES = {"127.0.0.1", "::1", "localhost", "testclient"}
# More reverse proxies whose X-Forwarded-For and X-Ingress-Path are believed: WEB_TRUSTED_PROXIES in
# .env, comma-separated addresses (for example the Docker bridge gateway when the proxy reaches the
# container through the published port). Empty by default: only the local ones above.
_TRUSTED_PROXIES |= {a.strip() for a in os.environ.get("WEB_TRUSTED_PROXIES", "").split(",") if a.strip()}


def _peer_is_trusted_proxy(request) -> bool:
    peer_ip = getattr(request, "remote", None)
    peer_ip = peer_ip.strip() if isinstance(peer_ip, str) else "unknown"
    # "unknown" is a request without a peer address (test doubles)
    return peer_ip in _TRUSTED_PROXIES or peer_ip.startswith("127.") or peer_ip == "unknown"


def _get_client_ip(request) -> str:
    """Extract client IP, trusting X-Forwarded-For only from trusted local reverse proxies."""
    peer_ip = getattr(request, "remote", None)
    if isinstance(peer_ip, str):
        peer_ip = peer_ip.strip()
    else:
        peer_ip = "unknown"

    # Only trust X-Forwarded-For if incoming peer is a trusted local reverse proxy (Caddy / Nginx)
    # or if peer_ip is unknown (e.g. in test mock environments)
    if peer_ip in _TRUSTED_PROXIES or peer_ip.startswith("127.") or peer_ip == "unknown":
        forwarded = request.headers.get("X-Forwarded-For") if hasattr(request, "headers") else None
        if forwarded:
            client_ip = forwarded.split(",")[0].strip()
            if client_ip:
                return client_ip
    return peer_ip


# With docker-compose.yml the port is published on the host's loopback, so a proxy on the host reaches the bot
# from the Docker gateway, which is not a trusted proxy: all clients would share one bucket. With
# WEB_TRUST_DOCKER_GATEWAY the last X-Forwarded-For address of a request from the gateway picks the bucket
# (for rate limits only). Whether that proxy really sets the header is not known here, so all of them together
# still have a limit: GATEWAY_SHARED_FACTOR times that of one client.
_TRUST_DOCKER_GATEWAY = os.environ.get("WEB_TRUST_DOCKER_GATEWAY", "").strip().lower() in ("1", "true", "yes", "on")
GATEWAY_SHARED_FACTOR = 10
_logger = logging.getLogger("bouncer_bot.security")
_untrusted_forward_warned = False


def _default_gateway(route_table: str = "/proc/net/route") -> str | None:
    """The IPv4 default gateway (the Docker bridge, in a container)."""
    try:
        with open(route_table, encoding="ascii") as f:
            for line in f.readlines()[1:]:
                fields = line.split()
                if len(fields) > 2 and fields[1] == "00000000":
                    return str(ipaddress.ip_address(bytes.fromhex(fields[2])[::-1]))
    except (OSError, ValueError):
        pass
    return None


_DOCKER_GATEWAY = _default_gateway() if _TRUST_DOCKER_GATEWAY else None


def _address(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return None


def _bucket_address(client_ip: str) -> str:
    """One IPv6 subscriber has a whole /64: it is one client."""
    try:
        ip = ipaddress.ip_address(client_ip)
    except ValueError:
        return client_ip
    if ip.version == 6 and not ip.ipv4_mapped:
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return client_ip


def _rate_keys(request, bucket: str, max_requests: int) -> list[tuple[str, int]]:
    """[(bucket key, limit)] that a request counts against."""
    global _untrusted_forward_warned
    client_ip = _get_client_ip(request)
    headers = getattr(request, "headers", None)
    forwarded = headers.get("X-Forwarded-For") if headers is not None else None
    if isinstance(forwarded, str) and forwarded and not _peer_is_trusted_proxy(request):
        if _DOCKER_GATEWAY and client_ip == _DOCKER_GATEWAY:
            client = _address(forwarded.split(",")[-1])  # the one the proxy added itself
            if client:
                return [(f"{bucket}:{_bucket_address(client)}", max_requests),
                        (f"{bucket}:gateway", max_requests * GATEWAY_SHARED_FACTOR)]
        elif not _untrusted_forward_warned:
            _untrusted_forward_warned = True
            _logger.warning("Web: X-Forwarded-For from a peer that is not a trusted proxy is ignored, so its "
                            "clients share one rate limit. If it is your reverse proxy, add it to WEB_TRUSTED_PROXIES.")
    return [(f"{bucket}:{_bucket_address(client_ip)}", max_requests)]


def check_rate_limit(request, bucket: str, max_requests: int = 60, window_seconds: int = 60) -> bool:
    """In-memory sliding window rate limiter per client IP and bucket.
    Returns True if allowed, False if limit exceeded.
    """
    keys = _rate_keys(request, bucket, max_requests)
    now = time.time()
    cutoff = now - window_seconds

    with _rate_limit_lock:
        windows = []
        for key, limit in keys:
            timestamps = [ts for ts in _rate_limits.get(key, []) if ts > cutoff]
            _rate_limits[key] = timestamps
            if len(timestamps) >= limit:
                return False
            windows.append(timestamps)
        for timestamps in windows:
            timestamps.append(now)

        if len(_rate_limits) > 5000:
            keys_to_del = [k for k, v in _rate_limits.items() if not v or v[-1] <= cutoff]
            for k in keys_to_del:
                del _rate_limits[k]

    return True


def rate_limited(bucket: str, max_requests: int = 60, window_seconds: int = 60):
    """Decorator to apply sliding window rate limiting to an aiohttp handler."""
    def decorator(handler):
        @functools.wraps(handler)
        async def wrapped(request, *args, **kwargs):
            if not check_rate_limit(request, bucket, max_requests=max_requests, window_seconds=window_seconds):
                return web.Response(status=429, text="Too Many Requests", headers={"Retry-After": "60"})
            return await handler(request, *args, **kwargs)
        return wrapped
    return decorator


_EXTENSION_MIME_MAP = {
    ".webp": "image/webp",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".gif": "image/gif",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".mp3": "audio/mpeg",
    ".ogg": "audio/ogg",
    ".wav": "audio/wav",
    ".aac": "audio/aac",
    ".m4a": "audio/m4a",
    ".pdf": "application/pdf",
}

def _guess_media_content_type(filepath: str) -> str:
    if os.path.isfile(filepath):
        try:
            with open(filepath, "rb") as f:
                header = f.read(16)
            if header.startswith(b"RIFF") and len(header) >= 12 and header[8:12] == b"WEBP":
                return "image/webp"
            if header.startswith(b"\x89PNG\r\n\x1a\n"):
                return "image/png"
            if header.startswith(b"\xff\xd8\xff"):
                return "image/jpeg"
            if header.startswith(b"GIF87a") or header.startswith(b"GIF89a"):
                return "image/gif"
        except Exception:
            pass
    _, ext = os.path.splitext(filepath.lower())
    if ext in _EXTENSION_MIME_MAP:
        return _EXTENSION_MIME_MAP[ext]
    guessed, _ = mimetypes.guess_type(filepath)
    return guessed or "application/octet-stream"


SAFE_HOST_REGEX = re.compile(r'^[a-zA-Z0-9]([a-zA-Z0-9.\-]*[a-zA-Z0-9])?(:\d{1,5})?$')


_INGRESS_PATH_REGEX = re.compile(r"/[A-Za-z0-9._~/-]{0,200}")


def _get_ingress_path(request) -> str:
    """Accept only a short absolute path, including Home Assistant ingress paths, and only from a trusted
    proxy: from anybody else the header would change the links of the page and its cache key."""
    if not _peer_is_trusted_proxy(request):
        return ""
    path = request.headers.get("X-Ingress-Path", "")
    if (not isinstance(path, str) or not _INGRESS_PATH_REGEX.fullmatch(path)
            or "//" in path or any(part in (".", "..") for part in path.split("/"))):
        return ""
    return path


def _get_base_url(request) -> str:
    """Resolve the base URL for web handlers with safe host and scheme validation."""
    base_url = database.get_config("base_url") or os.getenv("BASE_URL") or ""
    if not base_url:
        scheme = request.headers.get("X-Forwarded-Proto", getattr(request, "scheme", "http"))
        if scheme not in ("http", "https"):
            scheme = "http"
        host = request.headers.get("X-Forwarded-Host")
        if not host:
            raw_host = getattr(request, "host", None)
            if isinstance(raw_host, str):
                host = raw_host
            else:
                host = request.headers.get("Host", "localhost")
        if not host or not SAFE_HOST_REGEX.match(str(host).strip()):
            host = "localhost"
        base_url = f"{scheme}://{str(host).strip()}"
    return base_url.strip().rstrip("/")


def channel_media_headers(filepath):
    content_type = _guess_media_content_type(filepath)
    allowed = (content_type in {"image/png", "image/jpeg", "image/gif", "image/webp", "image/avif"}
               or content_type.startswith(("audio/", "video/")))
    headers = {
        "Content-Type": content_type if allowed else "application/octet-stream",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "sandbox; default-src 'none'",
    }
    if not allowed:
        headers["Content-Disposition"] = "attachment"
    return headers
