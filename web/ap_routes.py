"""ActivityPub federation routes: actor, inbox, outbox, followers/following,
individual posts, WebFinger, NodeInfo, and the Mastodon-compatible instance stub.
"""
import asyncio
import json
import re
import time
import urllib.parse

try:
    from aiohttp import web
except ImportError:
    web = None

import activitypub
import config
import database
import security

_ap_backfill_semaphore: asyncio.Semaphore | None = None
_channel_last_backfill: dict[str, float] = {}

def _get_ap_backfill_semaphore() -> asyncio.Semaphore:
    global _ap_backfill_semaphore
    if _ap_backfill_semaphore is None:
        _ap_backfill_semaphore = asyncio.Semaphore(2)
    return _ap_backfill_semaphore


@security.rate_limited("ap_read", max_requests=120, window_seconds=60)
async def handle_ap_actor(request):
    """GET /c/{token} with Accept: application/activity+json -> Actor JSON."""
    token = request.match_info.get('token')
    channel = database.get_web_channel_by_token(token)
    if not channel or channel.get('is_deleted'):
        return web.Response(
            status=404,
            text=json.dumps({"error": "Channel not found"}),
            content_type="application/activity+json",
            charset="utf-8"
        )
    base_url = security._get_base_url(request)
    try:
        priv_pem, pub_pem = activitypub.get_or_create_actor_keys(token)
        actor_json = activitypub.build_actor_json(channel, base_url, pub_pem)
        return web.Response(
            text=json.dumps(actor_json, ensure_ascii=False),
            content_type="application/activity+json",
            charset="utf-8",
            headers={"Cache-Control": "public, max-age=300"}
        )
    except Exception as e:
        config.logger.error(f"Error building actor JSON for {token}: {e}")
        return web.Response(status=500, text="Internal server error")


def _extract_channel_token_from_activity(activity: dict) -> str | None:
    """Extract channel token from ActivityStreams activity object/target field."""
    if not isinstance(activity, dict):
        return None

    obj = activity.get("object")
    target_str = None
    if isinstance(obj, str):
        target_str = obj
    elif isinstance(obj, dict):
        # In Undo(Follow), obj is the Follow activity whose object is the channel actor
        inner_obj = obj.get("object")
        if isinstance(inner_obj, str):
            target_str = inner_obj
        elif isinstance(inner_obj, dict):
            target_str = inner_obj.get("id") or inner_obj.get("url")
        else:
            target_str = obj.get("id") or obj.get("url")

    if not target_str and isinstance(activity.get("target"), str):
        target_str = activity.get("target")

    if target_str:
        m = re.search(r'/c/([a-zA-Z0-9]{12})', target_str)
        if m:
            return m.group(1)
    return None


_cap_warned: set = set()  # (channel token, cap name): warned once per process, not for every Follow


def _warn_cap_once(token, cap_name, limit, host=None):
    key = (token, cap_name)
    if key in _cap_warned:
        return
    _cap_warned.add(key)
    where = f" from {host}" if host else ""
    config.logger.warning(f"AP: channel {token} reached {cap_name}={limit}{where}; new Follows are refused "
                          f"without an Accept (raise the limit in .env if this is real use)")


@security.rate_limited("inbox", max_requests=60, window_seconds=60)
async def handle_ap_inbox(request):
    """POST /c/{token}/inbox or POST /inbox (sharedInbox) — receive Follow/Undo/Delete activities."""
    body = await request.read()
    if not body:
        return web.Response(status=400, text="Empty request body")

    if len(body) > 65536:
        return web.Response(status=413, text="Payload Too Large")

    try:
        activity = json.loads(body.decode("utf-8"))
    except Exception:
        return web.Response(status=400, text="Invalid JSON body")
    if not isinstance(activity, dict):
        return web.Response(status=400, text="Activity must be a JSON object")

    base_url = security._get_base_url(request)

    # Determine channel token from route match_info or from activity object
    token = request.match_info.get('token')
    if not token:
        token = _extract_channel_token_from_activity(activity)

    act_type = activity.get("type")
    if token:
        channel = database.get_web_channel_by_token(token)
        if not channel or channel.get('is_deleted'):
            return web.Response(status=404, text="Channel not found")
    elif act_type not in ("Delete",):
        # Type and actor only: the body is sent by anybody and can be 64 KB
        actor = activity.get("actor") if isinstance(activity.get("actor"), str) else ""
        config.logger.warning(f"Could not resolve target channel token from AP activity: "
                              f"type={str(act_type)[:40]!r} actor={actor[:200]!r}")
        return web.Response(status=404, text="Target channel not found")

    # Fast preliminary verification (Date freshness, Digest match, KeyId URL safety) before remote fetch
    req_headers = dict(request.headers)
    is_valid, reason = activitypub.validate_signature_cheap(request.method, req_headers, body)
    if not is_valid:
        config.logger.warning(f"AP inbox signature preliminary check failed: {reason}")
        return web.Response(status=401, text=reason)

    sig_info = activitypub.extract_signature_info(req_headers)
    key_id = sig_info.get("key_id") if sig_info else None

    # Verify KeyId <-> Actor origin binding
    activity_actor = activity.get("actor")
    if isinstance(activity_actor, dict):
        activity_actor = activity_actor.get("id") or activity_actor.get("url")
    if not isinstance(activity_actor, str) or not activity_actor:
        return web.Response(status=401, text="Missing activity actor")
    if key_id:
        actor_host = activitypub.url_netloc(activity_actor)
        key_host = activitypub.url_netloc(key_id)
        if actor_host is None or key_host is None:
            return web.Response(status=401, text="Invalid actor or keyId URL")
        if actor_host and key_host and actor_host != key_host:
            config.logger.warning(f"AP signature KeyId/Actor origin mismatch: key_id={key_id}, actor={activity_actor}")
            return web.Response(status=401, text="KeyId and actor origin mismatch")

    # Fetch remote public key with Authorized Fetch support
    pub_pem, key_doc = await activitypub.resolve_public_key(key_id, sign_as_token=token, base_url=base_url)
    if not pub_pem:
        # A deleted or suspended account sends its Delete signed with a key that is gone too.
        # Followers are removed only when the actor's own server confirms it with 410 Gone.
        if act_type == "Delete" and await activitypub.is_actor_gone(activity_actor, activity.get("object")):
            removed = database.remove_ap_followers_by_actor(activity_actor)
            config.logger.info(f"Delete from gone AP actor {activity_actor} (HTTP 410), "
                               f"removed {removed} follower record(s)")
            return web.Response(status=202, text="Accepted")
        # Mastodon answers 403 for a suspended account and for one that is being deleted, and then sends
        # its Delete anyway. Accept and ignore it so that the sender stops retrying; nothing is removed
        # (only 410 proves the account is gone). Any other unverifiable activity stays 401.
        actor_status = activitypub.get_last_fetch_status(activity_actor.split('#')[0])
        if (act_type == "Delete" and actor_status in (403, 404)
                and activitypub.delete_targets_actor(activity_actor, activity.get("object"))):
            config.logger.info(f"Delete from unavailable AP actor {activity_actor} (HTTP {actor_status}), "
                               f"not verifiable: accepted and ignored, no data removed")
            return web.Response(status=202, text="Accepted")
        config.logger.warning(f"Could not resolve remote actor public key for {key_id}")
        return web.Response(status=401, text="Could not resolve remote actor public key")

    # Verify key ownership by actor (prevent cross-actor signature forgery on same host)
    if activity_actor and not activitypub.is_key_owned_by_actor(key_id, key_doc, activity_actor):
        config.logger.warning(
            f"AP signature key ownership mismatch: key_id={key_id}, "
            f"key_owner={key_doc.get('owner') if isinstance(key_doc, dict) else None}, "
            f"actor={activity_actor}"
        )
        return web.Response(status=401, text="Key owner does not match activity actor")

    # ... and the actor's own document must list it: a key file elsewhere on the host is not enough
    if not await activitypub.actor_confirms_key(key_id, pub_pem, activity_actor, sign_as_token=token,
                                                base_url=base_url):
        config.logger.warning(f"AP signature key is not listed by the actor: key_id={key_id}, actor={activity_actor}")
        return web.Response(status=401, text="Actor does not list this key")

    req_path = getattr(request, 'raw_path', None) or getattr(request, 'path_qs', None) or request.path
    target_uri = f"{base_url.rstrip('/')}{req_path}" if base_url else str(request.url)
    if not activitypub.verify_http_signature(request.method, req_path, req_headers, body, pub_pem, target_uri=target_uri):
        config.logger.warning(f"AP signature verification failed for {key_id} on {req_path}")
        return web.Response(status=401, text="Invalid signature")

    actor_url = f"{base_url}/c/{token}" if token else ""

    if act_type == "Follow":
        follower_id = activity_actor
        if token:
            follower_actor = await activitypub.fetch_remote_actor(follower_id, sign_as_token=token, base_url=base_url)
            if isinstance(follower_actor, dict):
                # Both inboxes must be on the actor's own host, checked before anything is stored: a stored
                # inbox gets every post of the channel from this server
                follower_host = activitypub.url_netloc(follower_id)
                inbox = follower_actor.get("inbox")
                endpoints = follower_actor.get("endpoints")
                shared_inbox = endpoints.get("sharedInbox") if isinstance(endpoints, dict) else None
                if shared_inbox and not activitypub.is_own_inbox(shared_inbox, follower_host):
                    config.logger.warning(f"AP: shared inbox of {follower_id} is not on its host, not used")
                    shared_inbox = None
                if inbox and not activitypub.is_own_inbox(inbox, follower_host):
                    config.logger.warning(f"AP: inbox of {follower_id} is not on its host, Follow not stored")
                    return web.Response(status=202, text="Accepted")
                if inbox or shared_inbox:
                    follower_pk = None
                    pk_obj = follower_actor.get("publicKey")
                    if isinstance(pk_obj, dict):
                        follower_pk = pk_obj.get("publicKeyPem")
                    elif isinstance(pk_obj, list):
                        for item in pk_obj:
                            if isinstance(item, dict) and item.get("publicKeyPem"):
                                follower_pk = item["publicKeyPem"]
                                break
                    # Caps (audit #5): a channel takes at most AP_MAX_FOLLOWERS_PER_CHANNEL followers and at
                    # most AP_MAX_FOLLOWERS_PER_HOST from one host; a follower already stored may refresh
                    if not database.has_ap_follower(token, follower_id):
                        follower_site = await activitypub.site_of(follower_id)
                        if database.get_ap_followers_count(token) >= config.AP_MAX_FOLLOWERS_PER_CHANNEL:
                            _warn_cap_once(token, "AP_MAX_FOLLOWERS_PER_CHANNEL", config.AP_MAX_FOLLOWERS_PER_CHANNEL)
                            return web.Response(status=202, text="Accepted")
                        if database.count_ap_followers_of_host(token, follower_site) >= config.AP_MAX_FOLLOWERS_PER_HOST:
                            _warn_cap_once(token, "AP_MAX_FOLLOWERS_PER_HOST", config.AP_MAX_FOLLOWERS_PER_HOST,
                                           follower_site)
                            return web.Response(status=202, text="Accepted")
                    database.add_ap_follower(
                        token, follower_id, inbox or shared_inbox, shared_inbox,
                        follower_public_key=follower_pk
                    )
                    config.logger.info(f"New AP follower for channel {token}: {follower_id}")
                    # Build and send Accept activity, followed by backfilling recent posts
                    priv_pem, _ = activitypub.get_or_create_actor_keys(token)
                    accept_act = activitypub.build_accept_follow(actor_url, activity)
                    accept_body = json.dumps(accept_act, ensure_ascii=False).encode("utf-8")
                    target_inbox = inbox or shared_inbox

                    async def _accept_and_backfill(t_inbox, a_body, p_pem, k_id, t_token, b_url):
                        await activitypub.deliver_to_inbox(t_inbox, a_body, p_pem, k_id)
                        now = time.time()
                        last_bf = _channel_last_backfill.get(t_token, 0)
                        if now - last_bf < 10.0:
                            config.logger.info(f"Skipping AP backfill for channel {t_token}: backfill cooldown active")
                            return
                        _channel_last_backfill[t_token] = now
                        sem = _get_ap_backfill_semaphore()
                        async with sem:
                            await activitypub.deliver_backfill_posts(t_token, t_inbox, b_url, limit=10)

                    asyncio.create_task(_accept_and_backfill(
                        target_inbox, accept_body, priv_pem, f"{actor_url}#main-key", token, base_url
                    ))
                else:
                    config.logger.warning(f"Follower {follower_id} has no inbox or sharedInbox")
            else:
                config.logger.warning(f"Could not fetch follower actor {follower_id}")
        return web.Response(status=202, text="Accepted")

    elif act_type == "Undo":
        obj = activity.get("object")
        is_undo_follow = False
        if isinstance(obj, dict) and obj.get("type") == "Follow":
            is_undo_follow = True
        elif isinstance(obj, str):
            is_undo_follow = True
        if is_undo_follow:
            follower_id = activity_actor
            if token:
                database.remove_ap_follower(token, follower_id)
                config.logger.info(f"Removed AP follower for channel {token}: {follower_id}")
        return web.Response(status=202, text="Accepted")

    elif act_type == "Delete":
        # Only a Delete of the actor itself ends its follows, not the Delete of a post
        if activitypub.delete_targets_actor(activity_actor, activity.get("object")):
            database.remove_ap_followers_by_actor(activity_actor)
            config.logger.info(f"Removed deleted AP actor: {activity_actor}")
        return web.Response(status=202, text="Accepted")

    return web.Response(status=202, text="Accepted")


@security.rate_limited("ap_read", max_requests=120, window_seconds=60)
async def handle_ap_outbox(request):
    """GET /c/{token}/outbox -> OrderedCollection or OrderedCollectionPage."""
    token = request.match_info.get('token')
    channel = database.get_web_channel_by_token(token)
    if not channel or channel.get('is_deleted'):
        return web.Response(status=404, text="Channel not found")

    base_url = security._get_base_url(request)
    outbox_url = f"{base_url}/c/{token}/outbox"
    actor_url = f"{base_url}/c/{token}"

    posts = database.get_channel_posts(channel['chat_id'], limit=50)
    ordered_items = []
    for p in posts:
        note = activitypub.build_note(channel, p, base_url)
        ordered_items.append(activitypub.build_create_activity(actor_url, note))

    is_page = "page" in request.query or request.query.get("page") in ("true", "1")

    if is_page:
        page_url = f"{outbox_url}?page=true"
        collection_page = activitypub.build_ordered_collection_page(
            page_id=page_url,
            part_of=outbox_url,
            total_items=len(ordered_items),
            ordered_items=ordered_items
        )
        return web.Response(
            text=json.dumps(collection_page, ensure_ascii=False),
            content_type="application/activity+json",
            charset="utf-8",
            headers={"Cache-Control": "public, max-age=60"}
        )

    # Root OrderedCollection with pointer to first page
    first_url = f"{outbox_url}?page=true" if ordered_items else None
    collection = activitypub.build_ordered_collection(outbox_url, len(ordered_items), first=first_url, last=first_url)
    collection["orderedItems"] = ordered_items

    return web.Response(
        text=json.dumps(collection, ensure_ascii=False),
        content_type="application/activity+json",
        charset="utf-8",
        headers={"Cache-Control": "public, max-age=60"}
    )


@security.rate_limited("ap_read", max_requests=120, window_seconds=60)
async def handle_ap_followers(request):
    """GET /c/{token}/followers -> OrderedCollection (count only)."""
    token = request.match_info.get('token')
    channel = database.get_web_channel_by_token(token)
    if not channel or channel.get('is_deleted'):
        return web.Response(status=404, text="Channel not found")

    base_url = security._get_base_url(request)
    followers_url = f"{base_url}/c/{token}/followers"
    count = database.get_ap_followers_count(token)

    collection = activitypub.build_ordered_collection(followers_url, count)
    return web.Response(
        text=json.dumps(collection, ensure_ascii=False),
        content_type="application/activity+json",
        charset="utf-8",
        headers={"Cache-Control": "public, max-age=60"}
    )


@security.rate_limited("ap_read", max_requests=120, window_seconds=60)
async def handle_ap_following(request):
    """GET /c/{token}/following -> OrderedCollection (empty, count 0)."""
    token = request.match_info.get('token')
    channel = database.get_web_channel_by_token(token)
    if not channel or channel.get('is_deleted'):
        return web.Response(status=404, text="Channel not found")

    base_url = security._get_base_url(request)
    following_url = f"{base_url}/c/{token}/following"

    collection = activitypub.build_ordered_collection(following_url, 0)
    return web.Response(
        text=json.dumps(collection, ensure_ascii=False),
        content_type="application/activity+json",
        charset="utf-8",
        headers={"Cache-Control": "public, max-age=300"}
    )


@security.rate_limited("ap_read", max_requests=120, window_seconds=60)
async def handle_ap_post(request):
    """GET /c/{token}/posts/{msg_id} -> Note object."""
    token = request.match_info.get('token')
    msg_id_str = request.match_info.get('msg_id')
    try:
        msg_id = int(msg_id_str)
    except (ValueError, TypeError):
        return web.Response(status=400, text="Invalid message ID")

    channel = database.get_web_channel_by_token(token)
    if not channel or channel.get('is_deleted'):
        return web.Response(status=404, text="Channel not found")

    posts = database.get_channel_posts(channel['chat_id'], limit=100)
    found_post = None
    for p in posts:
        if p.get('msg_id') == msg_id or p.get('id') == msg_id:
            found_post = p
            break

    if not found_post:
        return web.Response(status=404, text="Post not found")

    base_url = security._get_base_url(request)
    note = activitypub.build_note(channel, found_post, base_url)
    return web.Response(
        text=json.dumps(note, ensure_ascii=False),
        content_type="application/activity+json",
        charset="utf-8",
        headers={"Cache-Control": "public, max-age=300"}
    )


@security.rate_limited("ap_meta", max_requests=120, window_seconds=60)
async def handle_webfinger(request):
    """GET /.well-known/webfinger?resource=acct:{token}@{domain} -> JRD JSON."""
    resource = request.query.get("resource", "").strip()
    if not resource.startswith("acct:"):
        return web.Response(status=400, text="Bad Request: Missing or invalid resource query param")

    user_host = resource[5:]
    username = user_host.split("@")[0]

    channel = database.get_web_channel_by_token(username)
    if not channel or channel.get("is_deleted"):
        return web.Response(status=404, text="User not found")

    base_url = security._get_base_url(request)
    actor_url = f"{base_url}/c/{username}"

    data = {
        "subject": resource,
        "aliases": [actor_url],
        "links": [
            {
                "rel": "self",
                "type": "application/activity+json",
                "href": actor_url
            },
            {
                "rel": "http://webfinger.net/rel/profile-page",
                "type": "text/html",
                "href": actor_url
            }
        ]
    }
    return web.Response(
        text=json.dumps(data, ensure_ascii=False),
        content_type="application/jrd+json",
        charset="utf-8",
        headers={"Cache-Control": "public, max-age=3600"}
    )


@security.rate_limited("ap_meta", max_requests=120, window_seconds=60)
async def handle_nodeinfo_discovery(request):
    """GET /.well-known/nodeinfo -> nodeinfo discovery document."""
    base_url = security._get_base_url(request)
    data = {
        "links": [
            {
                "rel": "http://nodeinfo.diaspora.software/ns/schema/2.0",
                "href": f"{base_url}/nodeinfo/2.0"
            }
        ]
    }
    return web.json_response(data)


@security.rate_limited("ap_meta", max_requests=120, window_seconds=60)
async def handle_nodeinfo(request):
    """GET /nodeinfo/2.0 -> NodeInfo 2.0 metadata."""
    channels = database.get_all_catalog_channels(include_deleted=False)
    data = {
        "version": "2.0",
        "software": {
            "name": "deltachat-bouncer",
            "version": config.VERSION
        },
        "protocols": ["activitypub"],
        "services": {
            "inbound": [],
            "outbound": []
        },
        "openRegistrations": False,
        "usage": {
            "users": {
                "total": len(channels)
            }
        },
        "metadata": {
            "nodeName": "Delta Chat Bouncer Channel Relay",
            "nodeDescription": "Delta Chat channel broadcast to ActivityPub"
        }
    }
    return web.json_response(
        data,
        content_type="application/json; profile=\"http://nodeinfo.diaspora.software/ns/schema/2.0#\""
    )


@security.rate_limited("ap_meta", max_requests=120, window_seconds=60)
async def handle_api_v1_instance(request):
    """GET /api/v1/instance -> Mastodon-compatible v1 instance metadata."""
    base_url = security._get_base_url(request)
    parsed = urllib.parse.urlparse(base_url)
    domain = parsed.netloc or getattr(request, "host", "") or "localhost"
    channels = database.get_all_catalog_channels(include_deleted=False)
    posts_count = database.get_total_channel_posts_count()
    # The contact address of the instance: empty unless INSTANCE_CONTACT_EMAIL is set in .env. It used
    # to be the admin's own Delta Chat address, given to anybody who asked.
    contact_email = config.INSTANCE_CONTACT_EMAIL

    data = {
        "uri": domain,
        "title": "Delta Chat Bouncer Channel Relay",
        "short_description": "Delta Chat channel broadcast to the Fediverse (ActivityPub)",
        "description": f"Delta Chat channel broadcast to the Fediverse (ActivityPub). Follow channels as @<token>@{domain}",
        "email": contact_email,
        "version": f"{config.VERSION} (compatible; DeltaChatBouncer)",
        "urls": {
            "streaming_api": ""
        },
        "stats": {
            "user_count": len(channels),
            "status_count": posts_count,
            "domain_count": 0
        },
        "thumbnail": f"{base_url}/background.jpg",
        "languages": ["en"],
        "registrations": False,
        "approval_required": False,
        "invites_enabled": False,
        "configuration": {
            "statuses": {
                "max_characters": 5000,
                "max_media_attachments": 4
            }
        },
        "contact_account": None,
        "rules": []
    }
    return web.json_response(data, headers={"Cache-Control": "public, max-age=300"})


