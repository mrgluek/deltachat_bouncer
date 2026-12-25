"""Fake outbound HTTP session for the ActivityPub actor fetch, and a burst of inbox POSTs.

Used by tests/test_audit_load.py and scripts/measure_ap_failed_fetch.py: both count the GETs that
leave for the network (FakeSession.calls), not only the answers. No network is used.
"""
import asyncio
import base64
import email.utils
import hashlib
import json
from contextlib import ExitStack
from unittest.mock import AsyncMock, MagicMock, patch

ACTOR_JSON = {"id": "x", "publicKey": {"id": "x#main-key", "publicKeyPem": "PEM"}}


class _Content:
    def __init__(self, data):
        self._data = data

    async def iter_chunked(self, n):
        yield self._data


class _Response:
    def __init__(self, status, payload):
        self.status = status
        self.content = _Content(json.dumps(payload).encode())


class _Get:
    def __init__(self, behaviour, url):
        self.behaviour, self.url = behaviour, url

    async def __aenter__(self):
        b = self.behaviour
        if b == "timeout":
            raise asyncio.TimeoutError()
        if b == "conn":
            raise ConnectionResetError("connection reset")
        if b == 200:
            return _Response(200, dict(ACTOR_JSON, id=self.url.split("#")[0]))
        return _Response(b, {})

    async def __aexit__(self, *exc):
        return False


class FakeSession:
    """behaviours: {url without fragment: 403 | 404 | 410 | 500 | 200 | "timeout" | "conn"}.
    A list value is consumed one entry per GET (the last entry repeats)."""

    def __init__(self, behaviours):
        self.behaviours = behaviours
        self.calls = []  # every GET that would have left for the network, by URL

    def get(self, url, **kwargs):
        self.calls.append(url)
        b = self.behaviours[url.split("#")[0]]
        if isinstance(b, list):
            b = b.pop(0) if len(b) > 1 else b[0]
        return _Get(b, url)


def patched(session, signed=False):
    """Context managers that make activitypub use the fake session. signed=False: no default signing
    key, so a 401/403 answer is not retried. signed=True: production, where the shared inbox has a
    default channel key and a 401/403 answer is retried once with a signed GET."""
    import activitypub
    activitypub._failed_fetches.clear()
    activitypub._last_fetch_status.clear()
    activitypub._remote_actor_cache.clear()
    activitypub._host_failures.clear()
    activitypub._host_slots.clear()
    activitypub._fetch_semaphore = None
    if not signed:
        return (patch.object(activitypub, "_http_session", session),
                patch.object(activitypub, "_get_default_signing_info", return_value=None))
    both = ExitStack()
    both.enter_context(patch.object(activitypub, "_get_default_signing_info",
                                    return_value=("tok", "https://dc.gluek.info")))
    both.enter_context(patch.object(activitypub, "get_or_create_actor_keys", return_value=("PRIV", "PUB")))
    both.enter_context(patch.object(activitypub, "sign_headers", return_value={"Signature": "s"}))
    return patch.object(activitypub, "_http_session", session), both


def make_request(actor_id, act_type="Delete", obj=None, n=0):
    """An inbox POST (shared inbox) signed with keyId actor#main-key; the signature is never valid."""
    body = json.dumps({"id": f"{actor_id}#act{n}", "type": act_type, "actor": actor_id,
                       "object": actor_id if obj is None else obj}).encode()
    digest = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
    req = MagicMock()
    req.match_info = {}
    req.path = req.raw_path = "/inbox"
    req.method = "POST"
    req.headers = {
        "Host": "dc.gluek.info", "Date": email.utils.formatdate(usegmt=True), "Digest": f"SHA-256={digest}",
        "Signature": f'keyId="{actor_id}#main-key",algorithm="rsa-sha256",'
                     f'headers="(request-target) host date digest",signature="x{n}"'}
    req.read = AsyncMock(return_value=body)
    return req


async def post(actor_id, **kw):
    """One POST through the real inbox handler (rate limit decorator skipped); returns the status."""
    import activitypub
    from web import ap_routes
    activitypub.reset_signature_replay_cache()
    resp = await ap_routes.handle_ap_inbox.__wrapped__(make_request(actor_id, **kw))
    return resp.status


def burst(actors=150, posts=3, act_type="Delete", kinds=None, signed=False):
    """`actors` distinct actors, half answering a definitive failure (403/404/410 in turn) and half a
    transient one (500, timeout, connection error in turn); `posts` POSTs from each.
    Returns (gets per POST round, statuses seen, session calls total)."""
    definitive = [403, 404, 410]
    transient = [500, "timeout", "conn"]
    behaviours = {}
    for i in range(actors):
        if kinds:
            behaviours[f"https://h{i}.example/users/a"] = kinds
            continue
        kind = definitive if i % 2 == 0 else transient
        behaviours[f"https://h{i}.example/users/a"] = kind[(i // 2) % 3]
    session = FakeSession(behaviours)
    cm1, cm2 = patched(session, signed=signed)
    statuses = []
    per_round = []
    with cm1, cm2:
        async def run():
            for _ in range(posts):
                before = len(session.calls)
                for url in behaviours:
                    statuses.append(await post(url, act_type=act_type))
                per_round.append(len(session.calls) - before)
        asyncio.run(run())
    return per_round, statuses, len(session.calls), session
