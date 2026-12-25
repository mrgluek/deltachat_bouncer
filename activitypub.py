from __future__ import annotations

import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import html
import ipaddress
import json
import logging
import os
import re
import socket
import threading
import time
import typing
import uuid
from datetime import datetime, timezone
from email.utils import formatdate, parsedate_to_datetime
from urllib.parse import urlparse

try:
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import serialization, hashes
except ImportError:
    rsa = padding = serialization = hashes = None

try:
    import aiohttp as _aiohttp
except ImportError:
    _aiohttp = None

import database
from netutil import is_public_ip
from ttl_cache import TTLCache
from config import VERSION  # the bot's version in outgoing User-Agent headers

logger = logging.getLogger("bouncer_bot.activitypub")

# ==============================================================================
# 1. RSA Key Management
# ==============================================================================

def generate_actor_keypair() -> tuple[str, str]:
    """Generate RSA-2048 keypair. Returns (private_pem, public_pem)."""
    if rsa is None:
        raise ImportError("cryptography package is not available.")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode('utf-8')
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')
    return priv_pem, pub_pem

def get_or_create_actor_keys(token: str) -> tuple[str, str]:
    """Get existing keys from DB or generate new ones. Returns (private_pem, public_pem)."""
    existing = database.get_ap_actor_keys(token)
    if existing:
        return existing['private_key_pem'], existing['public_key_pem']
    priv_pem, pub_pem = generate_actor_keypair()
    database.save_ap_actor_keys(token, priv_pem, pub_pem)
    return priv_pem, pub_pem

# ==============================================================================
# 2. HTTP Signature Signing
# ==============================================================================

def sign_headers(method: str, url: str, body: bytes | None,
                 private_key_pem: str, key_id: str) -> dict[str, str]:
    """Build HTTP Signature headers for an outgoing request.
    
    For POST: signs (request-target) host date digest content-type
    For GET: signs (request-target) host date accept
    
    Returns dict of headers to add to the request.
    """
    if serialization is None:
        raise ImportError("cryptography package is not available.")
        
    parsed_url = urlparse(url)
    host = parsed_url.netloc
    path = parsed_url.path
    if parsed_url.query:
        path += "?" + parsed_url.query
    if not path:
        path = "/"
        
    date_str = formatdate(usegmt=True)
    headers_dict = {
        'host': host,
        'date': date_str,
    }
    
    if method.upper() == 'POST':
        digest_bytes = hashlib.sha256(body or b'').digest()
        digest_b64 = base64.b64encode(digest_bytes).decode('ascii')
        headers_dict['digest'] = f"SHA-256={digest_b64}"
        headers_dict['content-type'] = 'application/activity+json'
        headers_to_sign = ['(request-target)', 'host', 'date', 'digest', 'content-type']
    else:
        headers_dict['accept'] = 'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams"'
        headers_to_sign = ['(request-target)', 'host', 'date', 'accept']

    signing_lines = []
    for h in headers_to_sign:
        if h == '(request-target)':
            signing_lines.append(f"(request-target): {method.lower()} {path}")
        else:
            signing_lines.append(f"{h}: {headers_dict[h]}")
            
    signing_string = "\n".join(signing_lines).encode('utf-8')
    
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode('utf-8'),
        password=None
    )
    signature_bytes = private_key.sign(
        signing_string,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    signature_b64 = base64.b64encode(signature_bytes).decode('ascii')
    
    headers_str = " ".join(headers_to_sign)
    sig_header = f'keyId="{key_id}",algorithm="rsa-sha256",headers="{headers_str}",signature="{signature_b64}"'
    
    final_headers = {
        'Host': headers_dict['host'],
        'Date': headers_dict['date'],
        'Signature': sig_header
    }
    if 'digest' in headers_dict:
        final_headers['Digest'] = headers_dict['digest']
        final_headers['Content-Type'] = headers_dict['content-type']
    if 'accept' in headers_dict:
        final_headers['Accept'] = headers_dict['accept']
        
    return final_headers

# ==============================================================================
# 3. HTTP Signature Verification
# ==============================================================================

def parse_signature_header(sig_header: str) -> dict:
    """Parse HTTP Signature header into {keyId, algorithm, headers, signature}."""
    parsed = {}
    parts = sig_header.split(',')
    for part in parts:
        if '=' in part:
            k, v = part.split('=', 1)
            parsed[k.strip()] = v.strip().strip('"')
    return parsed

def extract_signature_info(headers: dict) -> dict:
    """Extract signature metadata from headers supporting both:
    1. Modern RFC 9421 HTTP Message Signatures (`Signature-Input` + `Signature: sig1=...`)
    2. Legacy Cavage / draft-cavage-http-signatures (`Signature: keyId="..."...`)
    """
    if not headers:
        return {}

    headers_lower = {k.lower(): str(v) for k, v in headers.items()}
    sig_input = headers_lower.get('signature-input')
    sig_header = headers_lower.get('signature')

    # If no Signature header, check Authorization: Signature ...
    if not sig_header:
        auth = headers_lower.get('authorization', '')
        if auth.lower().startswith('signature '):
            sig_header = auth[10:].strip()

    # Priority 1: RFC 9421 when Signature-Input is present
    if sig_input:
        first_input = sig_input.split('\n')[0].strip()
        m = re.match(r'^\s*([a-zA-Z0-9_-]+)\s*=\s*(.+)$', first_input)
        if m:
            label = m.group(1)
            params = m.group(2).strip()

            comp_m = re.search(r'\((.*?)\)', params)
            components = re.findall(r'"([^"]+)"', comp_m.group(1)) if comp_m else []

            keyid_m = re.search(r'keyid="([^"]+)"', params, re.IGNORECASE)
            key_id = keyid_m.group(1) if keyid_m else None

            alg_m = re.search(r'alg="?([a-zA-Z0-9_-]+)"?', params, re.IGNORECASE)
            alg = alg_m.group(1) if alg_m else "rsa-v1_5-sha256"

            created_m = re.search(r'created=(\d+)', params)
            created = int(created_m.group(1)) if created_m else None

            # Find signature bytes in Signature header
            sig_b64 = None
            if sig_header:
                sig_m = re.search(rf'{re.escape(label)}\s*=\s*:([^:]+):', sig_header)
                if not sig_m:
                    sig_m = re.search(rf'{re.escape(label)}\s*=\s*"([^"]+)"', sig_header)
                if not sig_m:
                    sig_m = re.search(r':([^:]+):', sig_header)
                if sig_m:
                    sig_b64 = sig_m.group(1).strip()

            if key_id or sig_b64:
                return {
                    "format": "rfc9421",
                    "key_id": key_id,
                    "algorithm": alg,
                    "signature_b64": sig_b64,
                    "headers": components,
                    "created": created,
                    "label": label,
                    "sig_params": params,
                    "raw_dict": {"Signature-Input": sig_input, "Signature": sig_header or ""}
                }

    # Priority 2: Cavage / draft-cavage-http-signatures
    if sig_header:
        sig_dict = parse_signature_header(sig_header)
        key_id = sig_dict.get('keyId')
        sig_b64 = sig_dict.get('signature')
        headers_str = sig_dict.get('headers', '')
        headers_list = headers_str.split(' ') if headers_str else []
        alg = sig_dict.get('algorithm', 'rsa-sha256')

        if key_id or sig_b64 or headers_str:
            return {
                "format": "cavage",
                "key_id": key_id,
                "algorithm": alg,
                "signature_b64": sig_b64,
                "headers": headers_list,
                "created": None,
                "label": None,
                "sig_params": None,
                "raw_dict": sig_dict
            }

    return {}

def verify_http_signature(method: str, path: str, headers: dict, body: bytes,
                          public_key_pem: str, target_uri: str | None = None) -> bool:
    """Verify HTTP Signature on an incoming request, supporting both RFC 9421 and Cavage."""
    if serialization is None:
        raise ImportError("cryptography package is not available.")

    headers_lower = {k.lower(): str(v) for k, v in headers.items()}
    sig_info = extract_signature_info(headers_lower)
    if not sig_info:
        return False

    covered, _ = _signature_covers_request(method, headers_lower, body, sig_info)
    if not covered:
        return False

    # Date / timestamp check
    created_ts = sig_info.get('created')
    now = datetime.now(timezone.utc)
    if created_ts is not None:
        if abs(now.timestamp() - created_ts) > 300:
            return False
    elif 'date' in headers_lower:
        try:
            date_dt = parsedate_to_datetime(headers_lower['date'])
            if date_dt.tzinfo is None:
                date_dt = date_dt.replace(tzinfo=timezone.utc)
            if abs((now - date_dt).total_seconds()) > 300:
                return False
        except Exception:
            return False

    else:
        return False

    # Digest check
    if method.upper() in ('POST', 'PUT'):
        digest_bytes = hashlib.sha256(body or b'').digest()
        digest_b64 = base64.b64encode(digest_bytes).decode('ascii')
        if 'digest' in headers_lower:
            expected_digest = f"SHA-256={digest_b64}"
            if headers_lower['digest'].lower() != expected_digest.lower():
                return False
        if 'content-digest' in headers_lower:
            expected_cd = f"sha-256=:{digest_b64}:"
            if headers_lower['content-digest'].lower() != expected_cd.lower():
                return False

    public_key = serialization.load_pem_public_key(public_key_pem.encode('utf-8'))

    def _verify_rfc9421(info: dict) -> bool:
        sig_b64 = info.get('signature_b64')
        if not sig_b64:
            return False
        signing_lines = []
        for comp in info.get('headers', []):
            comp_lower = comp.lower()
            if comp_lower == '@method':
                signing_lines.append(f'"@method": {method.upper()}')
            elif comp_lower == '@target-uri':
                uri = target_uri
                if not uri:
                    scheme = headers_lower.get('x-forwarded-proto') or 'https'
                    host = headers_lower.get('x-forwarded-host') or headers_lower.get('host') or 'localhost'
                    uri = f"{scheme}://{host}{path}"
                signing_lines.append(f'"@target-uri": {uri}')
            elif comp_lower == '@path':
                signing_lines.append(f'"@path": {path.split("?")[0]}')
            elif comp_lower == '@query':
                q = path.split("?")[1] if "?" in path else ""
                signing_lines.append(f'"@query": ?{q}' if q else '"@query": ')
            elif comp_lower == '@authority':
                auth = headers_lower.get('x-forwarded-host') or headers_lower.get('host') or ''
                signing_lines.append(f'"@authority": {auth}')
            elif comp_lower == '@request-target':
                signing_lines.append(f'"@request-target": {method.lower()} {path}')
            else:
                val = headers_lower.get(comp_lower, '')
                signing_lines.append(f'"{comp_lower}": {val}')
        signing_lines.append(f'"@signature-params": {info.get("sig_params", "")}')
        signing_string = "\n".join(signing_lines).encode('utf-8')

        sig_bytes = base64.b64decode(sig_b64)
        alg = (info.get('algorithm') or '').lower()
        if 'pss' in alg:
            h = hashes.SHA512() if 'sha512' in alg else hashes.SHA256()
            padding_algo = padding.PSS(mgf=padding.MGF1(h), salt_length=padding.PSS.MAX_LENGTH)
        else:
            h = hashes.SHA512() if 'sha512' in alg else hashes.SHA256()
            padding_algo = padding.PKCS1v15()

        public_key.verify(sig_bytes, signing_string, padding_algo, h)
        return True

    def _verify_cavage(info: dict) -> bool:
        sig_b64 = info.get('signature_b64')
        if not sig_b64:
            return False
        headers_to_sign = info.get('headers', [])
        signing_lines = []
        for h in headers_to_sign:
            if h == '(request-target)':
                signing_lines.append(f"(request-target): {method.lower()} {path}")
            else:
                val = headers_lower.get(h.lower(), '')
                signing_lines.append(f"{h}: {val}")
        signing_string = "\n".join(signing_lines).encode('utf-8')
        sig_bytes = base64.b64decode(sig_b64)
        hash_algo = hashes.SHA512() if 'sha512' in info.get('algorithm', '').lower() else hashes.SHA256()
        public_key.verify(sig_bytes, signing_string, padding.PKCS1v15(), hash_algo)
        return True

    # One format per request. There is no second try with other parameters of the same header: the
    # coverage check above and the replay cache saw only the ones verified here.
    try:
        if sig_info.get("format") == "rfc9421":
            return _verify_rfc9421(sig_info)
        return _verify_cavage(sig_info)
    except Exception as e:
        logger.debug(f"HTTP signature verification failed: {e}")
        return False

# ==============================================================================
# 4. Actor / Activity JSON Builders
# ==============================================================================

def build_actor_json(channel: dict, base_url: str, public_key_pem: str) -> dict:
    """Build ActivityStreams Actor object from channel data."""
    base_url = (base_url or "").strip().rstrip('/')
    token = channel['token']
    actor_url = f"{base_url}/c/{token}"
    return {
        "@context": [
            "https://www.w3.org/ns/activitystreams",
            "https://w3id.org/security/v1"
        ],
        "id": actor_url,
        "type": "Service",
        "preferredUsername": token,
        "name": channel.get('name') or 'Channel',
        "summary": f"<p>{html.escape(channel.get('description') or '')}</p>",
        "url": actor_url,
        "inbox": f"{actor_url}/inbox",
        "outbox": f"{actor_url}/outbox",
        "followers": f"{actor_url}/followers",
        "following": f"{actor_url}/following",
        "manuallyApprovesFollowers": False,
        "discoverable": True,
        "published": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "icon": {
            "type": "Image",
            "mediaType": "image/png",
            "url": f"{actor_url}/avatar.png"
        },
        "image": {
            "type": "Image",
            "mediaType": "image/jpeg",
            "url": f"{base_url}/background.jpg"
        },
        "publicKey": {
            "id": f"{actor_url}#main-key",
            "owner": actor_url,
            "publicKeyPem": public_key_pem
        },
        "endpoints": {
            "sharedInbox": f"{base_url}/inbox"
        }
    }

def build_note(channel: dict, post: dict, base_url: str) -> dict:
    """Build ActivityStreams Note object from a channel post."""
    base_url = (base_url or "").strip().rstrip('/')
    token = channel['token']
    actor_url = f"{base_url}/c/{token}"
    msg_id = post.get('msg_id') or post.get('id')
    post_url = f"{actor_url}/posts/{msg_id}"
    
    content_html = format_post_html(post.get('text', ''))
    
    note = {
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": post_url,
        "type": "Note",
        "attributedTo": actor_url,
        "published": datetime.fromtimestamp(post.get('timestamp', time.time()), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "to": ["https://www.w3.org/ns/activitystreams#Public"],
        "cc": [f"{actor_url}/followers"],
        "content": content_html,
        "url": post_url,
        "sensitive": False,
        "attachment": [],
        "tag": [],
    }
    
    media_fn = post.get('media_filename')
    media_type = post.get('media_type')
    if media_fn and msg_id:
        media_url = f"{base_url}/media/{token}/{msg_id}/{media_fn}"
        mime_map = {
            'image': 'image/webp' if media_fn.endswith('.webp') else 'image/jpeg',
            'video': 'video/mp4',
            'audio': 'audio/mpeg',
        }
        note['attachment'].append({
            "type": "Document",
            "mediaType": mime_map.get(media_type, 'application/octet-stream'),
            "url": media_url,
            "name": media_fn,
        })
    
    return note

def build_create_activity(actor_url: str, note: dict) -> dict:
    """Wrap a Note in a Create activity."""
    return {
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": f"{note['id']}/activity",
        "type": "Create",
        "actor": actor_url,
        "published": note['published'],
        "to": note['to'],
        "cc": note['cc'],
        "object": note,
    }

def build_accept_follow(actor_url: str, follow_activity: dict) -> dict:
    """Build Accept activity in response to a Follow."""
    accept = {
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": f"{actor_url}/activities/accept-{uuid.uuid4().hex[:12]}",
        "type": "Accept",
        "actor": actor_url,
        "object": follow_activity,
    }
    recipient = follow_activity.get("actor")
    if recipient:
        accept["to"] = [recipient]
    return accept

def build_ordered_collection(collection_id: str, total_items: int,
                             first: str | None = None, last: str | None = None) -> dict:
    """Build ActivityStreams OrderedCollection object."""
    coll = {
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": collection_id,
        "type": "OrderedCollection",
        "totalItems": total_items,
    }
    if first:
        coll["first"] = first
    if last:
        coll["last"] = last
    return coll

def build_ordered_collection_page(page_id: str, part_of: str, total_items: int,
                                  ordered_items: list, next_page: str | None = None,
                                  prev_page: str | None = None) -> dict:
    """Build ActivityStreams OrderedCollectionPage object."""
    page = {
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": page_id,
        "type": "OrderedCollectionPage",
        "partOf": part_of,
        "totalItems": total_items,
        "orderedItems": ordered_items,
    }
    if next_page:
        page["next"] = next_page
    if prev_page:
        page["prev"] = prev_page
    return page

def format_post_html(text: str) -> str:
    """Convert post text to simple HTML for ActivityPub content field.
    Lighter than the full format_markdown_html — just escape, linkify, and wrap in <p>.
    """
    if not text:
        return ""
    text = html.escape(text)
    # Autolink URLs
    text = re.sub(r'(https?://[^\s<>"]+)', r'<a href="\1" rel="nofollow noopener noreferrer" target="_blank">\1</a>', text)
    # Convert newlines to <br>
    paragraphs = text.split('\n\n')
    return ''.join(f'<p>{p.replace(chr(10), "<br>")}</p>' for p in paragraphs if p.strip())

# ==============================================================================
# 5. Delivery Worker
# ==============================================================================

_delivery_queue = None
_http_session = None
_web_loop = None
_fetch_semaphore = None
# Remote actor documents are small; a big limit times 1,024 cache entries was up to 256 MB (audit #5)
REMOTE_JSON_MAX_BYTES = int(os.environ.get("AP_ACTOR_MAX_BYTES", str(64 * 1024)))
# Delivery: inboxes are posted to AP_DELIVERY_CONCURRENCY at a time; connecting must take at most
# AP_CONNECT_TIMEOUT seconds and a whole delivery AP_DELIVERY_TIMEOUT; an inbox that failed
# AP_DROP_AFTER_FAILURES deliveries in a row loses its followers.
AP_DELIVERY_CONCURRENCY = int(os.environ.get("AP_DELIVERY_CONCURRENCY", "10"))
AP_CONNECT_TIMEOUT = float(os.environ.get("AP_CONNECT_TIMEOUT", "3"))
AP_DELIVERY_TIMEOUT = float(os.environ.get("AP_DELIVERY_TIMEOUT", "10"))
AP_DROP_AFTER_FAILURES = int(os.environ.get("AP_DROP_AFTER_FAILURES", "10"))
# ... and only when the failures have lasted this many days (a short outage of the other side keeps its followers)
AP_DROP_AFTER_DAYS = float(os.environ.get("AP_DROP_AFTER_DAYS", "7"))
# A delivery pass in which at least this share of more than one inbox failed is our own outage (DNS,
# egress, our actor URL unreachable): it is not counted against anybody.
AP_OUTAGE_FAIL_SHARE = 0.9
# A key or actor fetch that failed is not repeated for this many seconds
AP_FAILED_FETCH_TTL = int(os.environ.get("AP_FAILED_FETCH_TTL", "300"))
DNS_TIMEOUT = 5
_dns_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="ap-dns")


def _is_public_address(address: str) -> bool:
    return is_public_ip(address)


class PublicResolver:
    """Resolve once off the event loop; the connector uses only checked IPs."""
    async def resolve(self, host, port=0, family=socket.AF_UNSPEC):
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.run_in_executor(_dns_executor, lambda: socket.getaddrinfo(
                host, port, family=family, type=socket.SOCK_STREAM,
                proto=socket.IPPROTO_TCP)), timeout=DNS_TIMEOUT)
        if not infos or any(not _is_public_address(info[4][0]) for info in infos):
            raise OSError("Remote host resolves to a non-global address")
        return [dict(hostname=host, host=info[4][0], port=port,
                     family=info[0], proto=info[2], flags=socket.AI_NUMERICHOST)
                for info in infos]

    async def close(self):
        pass


def _get_fetch_semaphore():
    global _fetch_semaphore
    if _fetch_semaphore is None:
        _fetch_semaphore = asyncio.Semaphore(8)
    return _fetch_semaphore


_ACTIVITY_TYPES = ("application/activity+json", "application/ld+json")


async def _read_remote_json(response):
    # Actor and key documents are served with an ActivityPub content type
    content_type = getattr(response, "content_type", None)
    if isinstance(content_type, str) and content_type.lower() not in _ACTIVITY_TYPES:
        raise ValueError(f"Not an ActivityPub document: {content_type[:60]}")
    data = bytearray()
    async for chunk in response.content.iter_chunked(16384):
        data.extend(chunk)
        if len(data) > REMOTE_JSON_MAX_BYTES:
            raise ValueError("Remote JSON exceeds size limit")
    return json.loads(data)

async def init_delivery_worker(loop: asyncio.AbstractEventLoop):
    """Initialize delivery queue and HTTP session. Called from _run_web_server."""
    global _delivery_queue, _http_session, _web_loop
    if _aiohttp is None:
        logger.warning("aiohttp not available, delivery worker cannot be started.")
        return
        
    _web_loop = loop
    _delivery_queue = asyncio.Queue(maxsize=2000)
    _http_session = _aiohttp.ClientSession(
        connector=_aiohttp.TCPConnector(resolver=PublicResolver(), use_dns_cache=False,
                                        limit=max(20, AP_DELIVERY_CONCURRENCY * 4), limit_per_host=4),
        timeout=_aiohttp.ClientTimeout(total=15),
        headers={"User-Agent": f"BouncerBot/{VERSION} (+https://dc.gluek.info)"}
    )
    asyncio.create_task(_delivery_loop())
    logger.info("ActivityPub delivery worker started.")

async def _delivery_loop():
    """Background loop processing post delivery to follower inboxes."""
    while True:
        try:
            token, post_data, base_url = await _delivery_queue.get()
            await _deliver_post(token, post_data, base_url)
        except Exception as e:
            logger.error(f"AP delivery loop error: {e}")
        finally:
            _delivery_queue.task_done()

async def _deliver_post(token: str, post_data: dict, base_url: str):
    """Deliver a Create(Note) to all follower inboxes for a channel."""
    base_url = (base_url or "").strip().rstrip('/')
    channel = database.get_web_channel_by_token(token)
    if not channel:
        return
    
    inboxes = database.get_ap_follower_inboxes(token)
    if not inboxes:
        return
    
    priv_pem, pub_pem = get_or_create_actor_keys(token)
    actor_url = f"{base_url}/c/{token}"
    key_id = f"{actor_url}#main-key"
    
    note = build_note(channel, post_data, base_url)
    activity = build_create_activity(actor_url, note)
    body = json.dumps(activity, ensure_ascii=False).encode('utf-8')
    
    # Deduplicate: prefer shared_inbox
    targets = list(dict.fromkeys(
        info.get('follower_shared_inbox') or info['follower_inbox'] for info in inboxes))

    # Concurrent, at most AP_DELIVERY_CONCURRENCY at a time (a single slow inbox used to hold the
    # whole loop, every other channel's delivery waiting behind it)
    semaphore = asyncio.Semaphore(max(1, AP_DELIVERY_CONCURRENCY))

    async def one(inbox_url):
        async with semaphore:
            try:
                return inbox_url, (await deliver_to_inbox(inbox_url, body, priv_pem, key_id)) is not False
            except Exception as e:
                logger.warning(f"AP delivery failed to {inbox_url}: {e}")
                return inbox_url, False

    results = await asyncio.gather(*(one(url) for url in targets))
    ok = [url for url, good in results if good]
    failed = [url for url, good in results if not good]
    if len(targets) > 1 and len(failed) >= AP_OUTAGE_FAIL_SHARE * len(targets):
        logger.warning(f"AP: {len(failed)} of {len(targets)} inboxes failed for one post: counted as our own "
                       f"outage, no failure is recorded")
        failed = []
    try:
        # One transaction for the whole post; followers of an inbox that has failed for days are dropped
        dropped = await asyncio.to_thread(database.record_ap_delivery_results, ok, failed, AP_DROP_AFTER_FAILURES,
                                          AP_DROP_AFTER_DAYS * 86400)
        if dropped:
            logger.info(f"AP: dropped {dropped} follower(s) of inboxes that kept failing")
    except Exception as e:
        logger.warning(f"AP: could not record delivery results: {e}")

async def deliver_to_inbox(inbox_url: str, body: bytes, private_key_pem: str, key_id: str):
    """Send signed HTTP POST to a single inbox. True if the inbox accepted it."""
    if _http_session is None:
        return False
        
    safe, reason = is_safe_url(inbox_url)
    if not safe:
        logger.warning(f"Blocked delivery to unsafe inbox URL {inbox_url}: {reason}")
        return False
        
    headers = sign_headers('POST', inbox_url, body, private_key_pem, key_id)
    headers['Content-Type'] = 'application/activity+json'
    try:
        timeout = _aiohttp.ClientTimeout(total=AP_DELIVERY_TIMEOUT, sock_connect=AP_CONNECT_TIMEOUT)
        async with _http_session.post(inbox_url, data=body, headers=headers, allow_redirects=False,
                                      timeout=timeout) as resp:
            if resp.status >= 400:
                resp_text = (await resp.content.read(200)).decode("utf-8", errors="replace")
                logger.warning(f"AP POST {inbox_url} returned {resp.status}: {resp_text[:200]}")
                return False
            logger.info(f"AP delivered to {inbox_url}: {resp.status}")
            return True
    except Exception as e:
        logger.warning(f"AP POST {inbox_url} exception: {e}")
        return False

async def deliver_backfill_posts(token: str, target_inbox: str, base_url: str, limit: int = 10):
    """Deliver recent channel posts to a new follower's inbox in chronological order."""
    channel = database.get_web_channel_by_token(token)
    if not channel or channel.get('is_deleted'):
        return

    chat_id = channel.get('chat_id')
    if not chat_id:
        return

    posts = database.get_channel_posts(chat_id, limit=limit)
    if not posts:
        return

    base_url = (base_url or "").strip().rstrip('/')
    actor_url = f"{base_url}/c/{token}"
    key_id = f"{actor_url}#main-key"
    priv_pem, _ = get_or_create_actor_keys(token)

    # Deliver oldest to newest so they appear in correct chronological order
    for post in reversed(posts):
        try:
            note = build_note(channel, post, base_url)
            create_act = build_create_activity(actor_url, note)
            body = json.dumps(create_act, ensure_ascii=False).encode('utf-8')
            await deliver_to_inbox(target_inbox, body, priv_pem, key_id)
        except Exception as e:
            logger.warning(f"Failed to deliver backfilled post to {target_inbox}: {e}")

def queue_post_delivery(token: str, post_data: dict, base_url: str):
    """Thread-safe: queue a post for AP delivery. Called from _ingest_channel_post (sync context)."""
    if _web_loop is None or _delivery_queue is None:
        return
    base_url = (base_url or "").strip().rstrip('/')
    try:
        def enqueue():
            if _delivery_queue.full():
                _delivery_queue.get_nowait()
                _delivery_queue.task_done()
                logger.warning("AP delivery queue full; dropped oldest post")
            _delivery_queue.put_nowait((token, post_data, base_url))
        _web_loop.call_soon_threadsafe(enqueue)
    except Exception as e:
        logger.warning(f"Failed to queue AP delivery: {e}")

# ==============================================================================
# 6. Remote Actor Fetching
# ==============================================================================

_remote_actor_cache = TTLCache(max_entries=1024)  # actor_id -> (expires_at, actor_json)
REMOTE_ACTOR_CACHE_TTL = 3600  # 1 hour

def _get_default_signing_info() -> tuple[str, str] | None:
    try:
        # The key id of a signed request names the channel's web address, so the other server learns it:
        # only a channel that is listed and on the web anyway, never an unlisted or a pending one
        channels = [c for c in database.get_all_catalog_channels(public_only=True, web_only=True)
                    if (c.get('status') or 'approved') == 'approved' and c.get('token')]
        if not channels:
            return None
        token = channels[0]['token']
        base_url = (database.get_config("base_url") or os.getenv("BASE_URL") or "https://dc.gluek.info").strip().rstrip('/')
        return token, base_url
    except Exception:
        return None

def is_safe_url(url: str) -> tuple[bool, str]:
    """Check URL syntax/literal IPs; PublicResolver checks DNS at connection time."""
    if not url or not isinstance(url, str):
        return False, "Empty or invalid URL"
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        parsed.port  # Reject malformed ports before making a request.
        if parsed.scheme not in ("http", "https") or not hostname:
            return False, "Invalid HTTP URL"
        if parsed.username is not None or parsed.password is not None:
            return False, "URL credentials are forbidden"
        if (hostname in ("localhost", "localhost.localdomain") or
                hostname.endswith((".local", ".internal", ".lan", ".home.arpa"))):
            return False, "Local hostname is forbidden"
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            return True, "OK"
        if not _is_public_address(hostname):
            return False, "Non-global IP address is forbidden"
    except (ValueError, TypeError) as e:
        return False, f"Invalid URL: {e}"
    return True, "OK"


def url_netloc(url) -> str | None:
    """Host[:port] of a URL in lower case; None when it cannot be parsed."""
    try:
        return urlparse(url).netloc.lower()
    except (ValueError, TypeError, AttributeError):
        return None


def is_own_inbox(inbox_url, actor_netloc) -> bool:
    """A safe inbox URL on the actor's own host."""
    return (isinstance(inbox_url, str) and bool(actor_netloc) and is_safe_url(inbox_url)[0]
            and url_netloc(inbox_url) == actor_netloc)


def _hostname_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").rstrip(".")
    except ValueError:
        return ""


def _registered_domain(host: str, rules) -> str:
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    import whoislookup
    return whoislookup.registered_domain(host, rules) or host


_psl_tried_at = 0.0  # a list that cannot be downloaded is not asked for with every Follow


async def site_of(url: str) -> str:
    """The registered domain of a URL's host (a.evil.example and evil.example:8443 are one), by the Public
    Suffix List /whois uses, loaded off the event loop."""
    global _psl_tried_at
    import state
    import whoislookup
    if state._whois_psl or time.time() - _psl_tried_at > 3600:
        _psl_tried_at = time.time()
        rules = await asyncio.to_thread(whoislookup._load_psl)
    else:
        rules = None
    return _registered_domain(_hostname_of(url), rules)


def _fetch_site(url: str) -> str:
    """site_of() for the fetch limits, with the list only if it is loaded already (the last two labels
    otherwise): the limits must not start a download."""
    import state
    loaded = state._whois_psl
    return _registered_domain(_hostname_of(url), loaded[1] if loaded else None)


def _signature_covers_request(method, headers, body, info):
    components = {h.lower() for h in info.get('headers', [])}
    if info.get('format') == 'rfc9421':
        target = ('@request-target' in components or
                  ('@method' in components and ('@target-uri' in components or
                   ('@path' in components and '@query' in components))))
        host = bool(components & {'host', '@authority', '@target-uri'})
        fresh = 'date' in components or info.get('created') is not None
    else:
        target = '(request-target)' in components
        host = 'host' in components
        fresh = 'date' in components
    if not target or not host or not fresh:
        return False, "Signature must cover request target, host and date/created"
    if method.upper() in ('POST', 'PUT') or body:
        digest = base64.b64encode(hashlib.sha256(body or b'').digest()).decode('ascii')
        signed_digest = False
        for name, expected in (('digest', f'SHA-256={digest}'),
                               ('content-digest', f'sha-256=:{digest}:')):
            value = headers.get(name)
            if value is not None:
                # Base64 is case sensitive, even though the algorithm name is not.
                algorithm, sep, encoded = value.partition('=')
                expected_algorithm, _, expected_encoded = expected.partition('=')
                if not sep or algorithm.lower() != expected_algorithm.lower() or encoded != expected_encoded:
                    return False, "Digest header does not match body SHA-256"
                if name in components:
                    signed_digest = True
        if not signed_digest:
            return False, "Signature must cover a body digest"
    return True, "OK"


def validate_signature_cheap(method: str, headers: dict, body: bytes) -> tuple[bool, str]:
    """Perform fast, non-cryptographic validation of HTTP Signature and headers
    before attempting outbound remote key fetches (SSRF & DoS mitigation).
    Supports both RFC 9421 and Cavage.
    Returns (is_valid, error_reason).
    """
    headers_lower = {k.lower(): str(v) for k, v in headers.items()}
    sig_header = headers_lower.get('signature')
    sig_input = headers_lower.get('signature-input')
    auth_header = headers_lower.get('authorization', '')

    if not sig_header and not sig_input and not auth_header.lower().startswith('signature '):
        return False, "Missing Signature header"

    sig_info = extract_signature_info(headers_lower)
    if not sig_info:
        return False, "Missing Signature header"

    if not sig_info.get('key_id'):
        return False, "Missing keyId in Signature header"
    if not sig_info.get('signature_b64'):
        return False, "Missing signature data in Signature header"
    if not sig_info.get('headers'):
        return False, "Missing headers list in Signature header"

    covered, reason = _signature_covers_request(method, headers_lower, body, sig_info)
    if not covered:
        return False, reason

    # 1. Date header / created timestamp freshness verification (±300s)
    created_ts = sig_info.get('created')
    now = datetime.now(timezone.utc)
    date_header = headers_lower.get('date')

    if created_ts is not None:
        if abs(now.timestamp() - created_ts) > 300:
            return False, "Signature created timestamp outside allowed 300s window"
        if date_header:
            try:
                date_dt = parsedate_to_datetime(date_header)
                if date_dt.tzinfo is None:
                    date_dt = date_dt.replace(tzinfo=timezone.utc)
                if abs((now - date_dt).total_seconds()) > 300:
                    return False, "Date header outside allowed 300s window"
            except Exception:
                return False, "Malformed Date header"
    elif date_header:
        try:
            date_dt = parsedate_to_datetime(date_header)
            if date_dt.tzinfo is None:
                date_dt = date_dt.replace(tzinfo=timezone.utc)
            if abs((now - date_dt).total_seconds()) > 300:
                return False, "Date header outside allowed 300s window"
        except Exception:
            return False, "Malformed Date header"
    else:
        return False, "Missing Date header"

    # 2. Digest header verification for requests with bodies (e.g. POST)
    if method.upper() in ('POST', 'PUT'):
        digest_bytes = hashlib.sha256(body or b'').digest()
        digest_b64 = base64.b64encode(digest_bytes).decode('ascii')

        # Check standard Cavage Digest: SHA-256=<base64>
        digest_header = headers_lower.get('digest')
        if digest_header:
            expected_digest = f"SHA-256={digest_b64}"
            if digest_header.lower() != expected_digest.lower():
                return False, "Digest header does not match body SHA-256"

        # Check RFC 9530 Content-Digest: sha-256=:<base64>:
        content_digest_header = headers_lower.get('content-digest')
        if content_digest_header:
            expected_cd = f"sha-256=:{digest_b64}:"
            if content_digest_header.lower() != expected_cd.lower():
                return False, "Content-Digest header does not match body SHA-256"

    # 3. KeyId URL safety verification (SSRF prevention)
    is_safe, reason = is_safe_url(sig_info['key_id'])
    if not is_safe:
        return False, f"Unsafe keyId URL: {reason}"

    # 4. Anti-replay verification
    sig_raw = sig_info.get('signature_b64') or ""
    if sig_raw and not check_and_record_signature_replay(sig_raw):
        return False, "Replay detected: duplicate request signature"

    return True, "OK"


_recent_signatures = TTLCache(max_entries=8192)
_replay_lock = threading.Lock()


def check_and_record_signature_replay(sig_identifier: str, window_seconds: float = 300.0) -> bool:
    """Anti-replay check: returns True if allowed (first time seen), False if replay detected."""
    if not sig_identifier:
        return True
    now = time.time()
    sig_hash = hashlib.sha256(sig_identifier.encode('utf-8')).hexdigest()
    with _replay_lock:
        if sig_hash in _recent_signatures:
            return False
        # The cache evicts the oldest marker when full: failing closed would let an
        # unauthenticated flood of distinct signatures block all inbound traffic.
        # A future-dated signature can remain acceptable for twice the skew window.
        _recent_signatures[sig_hash] = (now + max(601.0, window_seconds),)
        return True


def reset_signature_replay_cache():
    """Reset signature replay cache (for test suite isolation)."""
    with _replay_lock:
        _recent_signatures.clear()


_last_fetch_status = TTLCache(max_entries=2048)

def get_last_fetch_status(url: str) -> int | None:
    """Return the HTTP status code of the most recent fetch attempt for this URL."""
    if not url:
        return None
    hit = _last_fetch_status.get(url) or _last_fetch_status.get(url.split('#')[0])
    return hit[1] if hit else None


_failed_fetches = TTLCache(max_entries=2048)  # actor url without fragment -> (expires_at, status)
# Only these answers are cached: the actor's own server said it is suspended, deleted or unknown.
# A 5xx, another status, a timeout or a connection error is transient and is asked again next time.
DEFINITIVE_FAILURE_STATUSES = (403, 404, 410)


def _cached_failure_status(actor_id: str) -> int | None:
    """Definitive HTTP status of a recent failed fetch of this actor URL, if one is cached."""
    if AP_FAILED_FETCH_TTL <= 0:
        return None
    hit = _failed_fetches.get(actor_id.split('#')[0])
    return hit[1] if hit else None


# Inbox requests name the host the bot fetches from, and there are 8 fetch slots. One site gets at most
# AP_FETCH_PER_HOST of them, and one that did not answer (timeout, connection error)
# AP_HOST_FAILURES_BEFORE_PAUSE times in a row is left alone for AP_HOST_PAUSE_SECONDS.
AP_FETCH_PER_HOST = 2
AP_HOST_FAILURES_BEFORE_PAUSE = 3
AP_HOST_PAUSE_SECONDS = 30
_host_failures = TTLCache(max_entries=2048)  # site -> (expires_at, failures in a row)
_host_slots: dict = {}  # site -> [semaphore, users]; an idle entry is dropped


def _host_paused(site: str) -> bool:
    hit = _host_failures.get(site)
    return bool(hit) and hit[1] >= AP_HOST_FAILURES_BEFORE_PAUSE


def _note_host_result(site: str, answered: bool):
    if answered:
        _host_failures.pop(site, None)
        return
    hit = _host_failures.get(site)
    _host_failures[site] = (time.time() + AP_HOST_PAUSE_SECONDS, (hit[1] if hit else 0) + 1)


async def fetch_remote_actor(actor_id: str, use_cache: bool = True,
                             sign_as_token: str | None = None,
                             base_url: str | None = None) -> dict | None:
    # A 403, 404 or 410 is not asked again for AP_FAILED_FETCH_TTL seconds: a forged signature naming
    # such an actor used to make two or three signed GETs every time it was sent. The fragment of a
    # keyId is not sent, so "actor" and "actor#main-key" are one entry.
    if use_cache and _cached_failure_status(actor_id) is not None:
        return None
    # The status below must be the answer to this very request, not one left from an earlier fetch
    _last_fetch_status.pop(actor_id, None)
    _last_fetch_status.pop(actor_id.split('#')[0], None)
    if use_cache:
        cached = _remote_actor_cache.get(actor_id)
        if cached and time.time() < cached[0]:
            return cached[1]
    site = _fetch_site(actor_id)
    if _host_paused(site):
        return None
    slot = _host_slots.setdefault(site, [asyncio.Semaphore(AP_FETCH_PER_HOST), 0])
    slot[1] += 1
    try:
        async with slot[0]:
            if _host_paused(site):  # the requests before this one found it dead
                return None
            async with _get_fetch_semaphore():
                data = await _fetch_remote_actor(actor_id, use_cache, sign_as_token, base_url)
    finally:
        slot[1] -= 1
        if not slot[1]:
            _host_slots.pop(site, None)
    if data is None and use_cache and AP_FAILED_FETCH_TTL > 0:
        status = get_last_fetch_status(actor_id)
        if status in DEFINITIVE_FAILURE_STATUSES:
            _failed_fetches[actor_id.split('#')[0]] = (time.time() + AP_FAILED_FETCH_TTL, status)
    return data


async def _fetch_remote_actor(actor_id: str, use_cache: bool = True,
                             sign_as_token: str | None = None,
                             base_url: str | None = None) -> dict | None:
    """Fetch and cache a remote actor JSON for Follow verification and key retrieval.
    Supports Authorized Fetch (HTTP Signatures on GET) for instances like GoToSocial/Akkoma."""
    if _http_session is None:
        return None

    safe, reason = is_safe_url(actor_id)
    if not safe:
        logger.warning(f"Blocked unsafe remote actor fetch to {actor_id}: {reason}")
        return None

    if use_cache:
        cached = _remote_actor_cache.get(actor_id)
        if cached and time.time() < cached[0]:
            return cached[1]

    headers = {
        'Accept': 'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams"',
        'User-Agent': f'BouncerBot/{VERSION} (+https://dc.gluek.info)',
    }

    if sign_as_token and base_url and serialization is not None:
        try:
            priv_pem, _ = get_or_create_actor_keys(sign_as_token)
            key_id = f"{base_url.rstrip('/')}/c/{sign_as_token}#main-key"
            headers.update(sign_headers('GET', actor_id, None, priv_pem, key_id))
        except Exception as e:
            logger.warning(f"Error signing GET request for {actor_id}: {e}")

    try:
        async with _http_session.get(actor_id, headers=headers, timeout=_aiohttp.ClientTimeout(total=10), allow_redirects=False) as resp:
            fetch_url = actor_id.split('#')[0]
            _note_host_result(_fetch_site(actor_id), True)
            _last_fetch_status[actor_id] = (time.time() + 3600, resp.status)
            _last_fetch_status[fetch_url] = (time.time() + 3600, resp.status)

            # Handle Authorized Fetch (401/403) by retrying with signature from default channel if not signed yet
            if resp.status in (401, 403) and not (sign_as_token and base_url):
                signing = _get_default_signing_info()
                if signing and serialization is not None:
                    s_tok, s_base = signing
                    try:
                        priv_pem, _ = get_or_create_actor_keys(s_tok)
                        key_id = f"{s_base}/c/{s_tok}#main-key"
                        auth_headers = {
                            'Accept': 'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams"',
                            'User-Agent': f'BouncerBot/{VERSION} (+https://dc.gluek.info)',
                        }
                        auth_headers.update(sign_headers('GET', actor_id, None, priv_pem, key_id))
                        async with _http_session.get(actor_id, headers=auth_headers, timeout=_aiohttp.ClientTimeout(total=10), allow_redirects=False) as resp2:
                            _last_fetch_status[actor_id] = (time.time() + 3600, resp2.status)
                            _last_fetch_status[fetch_url] = (time.time() + 3600, resp2.status)
                            if resp2.status == 200:
                                actor_data = await _read_remote_json(resp2)
                                _remote_actor_cache[actor_id] = (time.time() + REMOTE_ACTOR_CACHE_TTL, actor_data)
                                return actor_data
                            elif resp2.status in (403, 404, 410):
                                logger.info(f"Signed GET for {actor_id} returned HTTP {resp2.status} (deleted or unavailable)")
                                return None
                            else:
                                logger.warning(f"Signed GET for {actor_id} returned {resp2.status}")
                                return None
                    except Exception as e:
                        logger.warning(f"Error retrying signed GET for {actor_id}: {e}")
                        # The retry gave no answer: the first status is not definitive any more
                        _last_fetch_status.pop(actor_id, None)
                        _last_fetch_status.pop(fetch_url, None)
                        return None

            if resp.status != 200:
                if resp.status in (403, 404, 410):
                    logger.info(f"Fetch remote actor {actor_id} returned HTTP {resp.status} (deleted or unavailable)")
                else:
                    logger.warning(f"Failed to fetch actor {actor_id}: {resp.status}")
                return None
            actor_data = await _read_remote_json(resp)
            _remote_actor_cache[actor_id] = (time.time() + REMOTE_ACTOR_CACHE_TTL, actor_data)
            return actor_data
    except Exception as e:
        logger.warning(f"Error fetching remote actor {actor_id}: {e}")
        no_answer = isinstance(e, (OSError, asyncio.TimeoutError)) or (
            _aiohttp is not None and isinstance(e, _aiohttp.ClientConnectionError))
        if no_answer:
            _note_host_result(_fetch_site(actor_id), False)
        return None


def _pem_body(pem) -> str:
    return "".join(pem.split()) if isinstance(pem, str) else ""


async def actor_confirms_key(key_id: str, public_key_pem: str, actor: str,
                             sign_as_token: str | None = None, base_url: str | None = None) -> bool:
    """A key read from the actor's own document is the actor's. A key from another URL (GoToSocial's
    /main-key, say) counts only when the actor's document lists it too: the "owner" of a key document
    alone does not say that."""
    def address(url):
        return url.split('#')[0].rstrip('/')

    if key_id and address(key_id) == address(actor):
        return True
    doc = await fetch_remote_actor(actor.split('#')[0], sign_as_token=sign_as_token, base_url=base_url)
    if not isinstance(doc, dict) or not isinstance(doc.get("id"), str) or address(doc["id"]) != address(actor):
        return False
    keys = doc.get("publicKey")
    return any(isinstance(k, dict) and _pem_body(k.get("publicKeyPem")) == _pem_body(public_key_pem)
               for k in (keys if isinstance(keys, list) else [keys]))


def delete_targets_actor(actor_id: str, deleted_object=None) -> bool:
    """True when a Delete from actor_id is a Delete of that actor itself (not of some other object)."""
    if isinstance(deleted_object, dict):
        deleted_object = deleted_object.get('id') or deleted_object.get('url')
    return deleted_object in (None, '', actor_id)


async def is_actor_gone(actor_id: str, deleted_object=None) -> bool:
    """True when the actor deleted itself and its own server answers HTTP 410 Gone for it.

    A Delete from a deleted or suspended account cannot be verified by signature (its key is
    gone too). So that nobody can remove another actor's followers with a forged Delete, the
    answer is not taken from the sender's key URL but from our own request for the actor URL:
    a live actor answers 200 (or 403 / 404 / 5xx), and then nothing is removed."""
    if not delete_targets_actor(actor_id, deleted_object):
        return False  # a Delete of some other object proves nothing about the actor
    actor_id = actor_id.split('#')[0]
    cached = _cached_failure_status(actor_id)
    if cached is not None:
        # Our own answer from the last AP_FAILED_FETCH_TTL seconds: no new request for a repeated Delete
        _last_fetch_status[actor_id] = (time.time() + 3600, cached)
        return cached == 410
    _last_fetch_status.pop(actor_id, None)  # only the answer to this very request counts
    await fetch_remote_actor(actor_id, use_cache=False)
    return get_last_fetch_status(actor_id) == 410


async def resolve_public_key(key_id: str, sign_as_token: str | None = None,
                             base_url: str | None = None) -> tuple[str | None, dict | None]:
    """Resolve public key PEM from a keyId URL.
    Returns (public_key_pem, actor_or_key_doc).
    Handles:
    - Cached follower public keys in database
    - Key endpoints returning publicKeyPem directly (e.g. GoToSocial /main-key)
    - Actor endpoints returning publicKey dict (e.g. Mastodon /users/alice#main-key)
    - Remote servers enforcing Authorized Fetch
    """
    if not key_id:
        return None, None

    actor_id = key_id.split('#')[0]
    try:
        cached_pk = database.get_follower_public_key(actor_id)
        if cached_pk:
            return cached_pk, {"id": actor_id, "owner": actor_id, "publicKey": {"id": key_id, "publicKeyPem": cached_pk, "owner": actor_id}}
    except Exception as e:
        logger.debug(f"DB follower public key lookup error for {actor_id}: {e}")

    safe, reason = is_safe_url(key_id)
    if not safe:
        logger.warning(f"Blocked unsafe keyId URL {key_id}: {reason}")
        return None, None

    # Try fetching key_id directly (without fragment)
    fetch_url = actor_id
    data = await fetch_remote_actor(fetch_url, sign_as_token=sign_as_token, base_url=base_url)
    # The same URL answered 403/404/410 a moment ago: asking again for "#main-key" is the same GET
    if not data and fetch_url != key_id and _cached_failure_status(fetch_url) is None:
        data = await fetch_remote_actor(key_id, sign_as_token=sign_as_token, base_url=base_url)

    if not data or not isinstance(data, dict):
        return None, None

    # Case 1: Standalone key object (GoToSocial, etc.)
    if "publicKeyPem" in data and isinstance(data["publicKeyPem"], str):
        return data["publicKeyPem"], data

    # Case 2: Actor object with embedded publicKey dict
    pk = data.get("publicKey")
    if isinstance(pk, dict) and "publicKeyPem" in pk:
        return pk["publicKeyPem"], data

    # Case 3: Actor object with publicKey list
    if isinstance(pk, list):
        for item in pk:
            if isinstance(item, dict) and item.get("publicKeyPem"):
                if item.get("id") == key_id or len(pk) == 1:
                    return item["publicKeyPem"], data

    # Case 4: If key_id has a fragment and data didn't have the key, try fetching key_id directly if different
    if fetch_url != key_id:
        key_data = await fetch_remote_actor(key_id, sign_as_token=sign_as_token, base_url=base_url)
        if isinstance(key_data, dict):
            if "publicKeyPem" in key_data:
                return key_data["publicKeyPem"], key_data
            pk2 = key_data.get("publicKey")
            if isinstance(pk2, dict) and "publicKeyPem" in pk2:
                return pk2["publicKeyPem"], key_data

    return None, data


def is_key_owned_by_actor(key_id: str | None, key_doc: typing.Any, actor: str | None) -> bool:
    """Verify that a signing public key belongs to the claiming actor.
    Prevents cross-account signature forgery within the same domain.
    """
    if not actor:
        return False
    actor_norm = actor.strip().rstrip("/")
    if not actor_norm:
        return False

    # 1. If key_doc provides an explicit owner, verify it
    if isinstance(key_doc, dict):
        # Case A: Standalone key document {"id": "...", "owner": "...", "publicKeyPem": "..."}
        owner = key_doc.get("owner")
        if isinstance(owner, str):
            if owner.strip().rstrip("/") != actor_norm:
                return False
            return True

        # Case B: Embedded publicKey {"id": "...", "publicKey": {"owner": "...", ...}}
        pk = key_doc.get("publicKey")
        if isinstance(pk, dict):
            pk_owner = pk.get("owner")
            if isinstance(pk_owner, str):
                if pk_owner.strip().rstrip("/") != actor_norm:
                    return False
                return True
        elif isinstance(pk, list):
            for item in pk:
                if isinstance(item, dict) and (item.get("id") == key_id or len(pk) == 1):
                    pk_owner = item.get("owner")
                    if isinstance(pk_owner, str):
                        if pk_owner.strip().rstrip("/") != actor_norm:
                            return False
                        return True

        # Case C: Actor document with canonical 'id' and aliases
        doc_id = key_doc.get("id")
        if isinstance(doc_id, str):
            doc_id_norm = doc_id.strip().rstrip("/")
            if doc_id_norm == actor_norm:
                return True
            url_val = key_doc.get("url")
            if isinstance(url_val, str) and url_val.strip().rstrip("/") == actor_norm:
                return True
            aliases = key_doc.get("alsoKnownAs") or key_doc.get("aliases") or []
            if isinstance(aliases, list) and any(isinstance(a, str) and a.strip().rstrip("/") == actor_norm for a in aliases):
                return True
            # If doc_id is an Actor object of standard type and does NOT match actor, it's a mismatch
            if key_doc.get("type") in ("Person", "Service", "Application", "Group", "Organization"):
                return False

    # 2. Check canonical key_id URI: actor URI + fragment (e.g. https://domain/users/alice#main-key)
    if key_id and "#" in key_id:
        key_actor = key_id.split("#")[0].strip().rstrip("/")
        if key_actor == actor_norm:
            return True

    # 3. Fallback for dict with matching doc_id
    if isinstance(key_doc, dict):
        doc_id = key_doc.get("id")
        if isinstance(doc_id, str) and doc_id.strip().rstrip("/") == actor_norm:
            return True

    return False
