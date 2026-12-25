import asyncio
import base64
import hashlib
import json
import os
import shutil
import sys
import time
import unittest
import email.utils
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

# Setup test environment
TEST_DB = "test_activitypub.db"
os.environ["DB_PATH"] = TEST_DB

# Mock packages if not installed
try:
    import deltachat2
except ImportError:
    mock_deltachat2 = MagicMock()
    class MsgData:
        def __init__(self, text="", file="", override_sender_name=None):
            self.text = text
            self.file = file
            self.override_sender_name = override_sender_name
    mock_deltachat2.MsgData = MsgData
    class SystemMessageType:
        MEMBER_ADDED_TO_GROUP = 1
        MEMBER_REMOVED_FROM_GROUP = 2
        GROUP_NAME_CHANGED = 3
        GROUP_IMAGE_CHANGED = 4
    mock_deltachat2.SystemMessageType = SystemMessageType
    sys.modules['deltachat2'] = mock_deltachat2

try:
    import deltabot_cli
except ImportError:
    class MockBotCli:
        def __init__(self, *args, **kwargs):
            pass
        def on(self, *args, **kwargs):
            return lambda func: func
        def on_init(self, func):
            return func
        def on_start(self, func):
            return func
        def start(self):
            pass
    mock_deltabot_cli = MagicMock()
    mock_deltabot_cli.BotCli = MockBotCli
    sys.modules['deltabot_cli'] = mock_deltabot_cli

try:
    import aiohttp
    from aiohttp import web
except ImportError:
    mock_aiohttp = MagicMock()
    mock_web = MagicMock()
    class MockResponse:
        def __init__(self, text="", body=None, status=200, content_type="text/plain", headers=None, charset=None):
            self.text = text
            self.body = body or (text.encode('utf-8') if text else b"")
            self.status = status
            self.content_type = content_type
            self.charset = charset
            self.headers = headers or {}
    def mock_json_response(data, status=200, headers=None, content_type="application/json"):
        text = json.dumps(data)
        return MockResponse(text=text, status=status, headers=headers, content_type=content_type)
    class MockFileResponse:
        def __init__(self, path, headers=None, status=200):
            self.path = path
            self.headers = headers or {}
            self.status = status
    mock_web.Response = MockResponse
    mock_web.json_response = mock_json_response
    mock_web.FileResponse = MockFileResponse
    mock_aiohttp.web = mock_web
    sys.modules['aiohttp'] = mock_aiohttp
    sys.modules['aiohttp.web'] = mock_web

try:
    import qrcode
except ImportError:
    mock_qrcode = MagicMock()
    def fake_save(buf, *args, **kwargs):
        buf.write(b"fake_qr_data")
    mock_img = MagicMock()
    mock_img.save.side_effect = fake_save
    mock_qr_instance = MagicMock()
    mock_qr_instance.make_image.return_value = mock_img
    mock_qrcode.QRCode.return_value = mock_qr_instance
    sys.modules['qrcode'] = mock_qrcode

# Add parent directory to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database
import activitypub
import bot
import security
import state
import web.ap_routes as pw_ap_routes
import web.routes as pw_routes

if security.web is None:
    security.web = sys.modules.get('aiohttp.web', MagicMock())
if pw_routes.web is None:
    pw_routes.web = sys.modules.get('aiohttp.web', MagicMock())
if pw_ap_routes.web is None:
    pw_ap_routes.web = sys.modules.get('aiohttp.web', MagicMock())


class TestActivityPub(unittest.TestCase):
    def setUp(self):
        database.close_db()
        database.DB_PATH = TEST_DB
        database.init_db()
        state.CHANNEL_MEDIA_DIR = "test_media_dir"
        state.index_page_html_cache = None
        psl = patch.object(state, "_whois_psl", (time.time(), {"social", "example"}))  # no download
        psl.start()
        self.addCleanup(psl.stop)
        if os.path.exists(state.CHANNEL_MEDIA_DIR):
            shutil.rmtree(state.CHANNEL_MEDIA_DIR, ignore_errors=True)

    def tearDown(self):
        database.close_db()
        if os.path.exists(TEST_DB):
            try:
                os.remove(TEST_DB)
            except Exception:
                pass
        for ext in ("-wal", "-shm"):
            if os.path.exists(TEST_DB + ext):
                try:
                    os.remove(TEST_DB + ext)
                except Exception:
                    pass
        if os.path.exists("test_media_dir"):
            shutil.rmtree("test_media_dir", ignore_errors=True)

    # ==========================================================================
    # 1. Key Management Tests
    # ==========================================================================

    def test_generate_actor_keypair(self):
        priv_pem, pub_pem = activitypub.generate_actor_keypair()
        self.assertTrue(priv_pem.startswith("-----BEGIN PRIVATE KEY-----"))
        self.assertTrue(pub_pem.startswith("-----BEGIN PUBLIC KEY-----"))
        self.assertIn("-----END PRIVATE KEY-----", priv_pem)
        self.assertIn("-----END PUBLIC KEY-----", pub_pem)

    def test_get_or_create_actor_keys(self):
        token = "testtoken123"
        # First call generates and saves keys
        priv1, pub1 = activitypub.get_or_create_actor_keys(token)
        self.assertTrue(priv1.startswith("-----BEGIN PRIVATE KEY-----"))
        self.assertTrue(pub1.startswith("-----BEGIN PUBLIC KEY-----"))

        # Second call returns the exact same keys from DB
        priv2, pub2 = activitypub.get_or_create_actor_keys(token)
        self.assertEqual(priv1, priv2)
        self.assertEqual(pub1, pub2)

    def test_database_actor_keys_crud(self):
        token = "tokencrud123"
        self.assertIsNone(database.get_ap_actor_keys(token))

        database.save_ap_actor_keys(token, "fake_priv", "fake_pub")
        keys = database.get_ap_actor_keys(token)
        self.assertIsNotNone(keys)
        self.assertEqual(keys["private_key_pem"], "fake_priv")
        self.assertEqual(keys["public_key_pem"], "fake_pub")

        self.assertTrue(database.delete_ap_actor_keys(token))
        self.assertIsNone(database.get_ap_actor_keys(token))

    # ==========================================================================
    # 2. HTTP Signatures Signing and Verification
    # ==========================================================================

    def test_sign_post_request(self):
        priv_pem, pub_pem = activitypub.generate_actor_keypair()
        url = "https://remote.social/inbox"
        body = b'{"type":"Create"}'
        key_id = "https://local.instance/c/testtoken#main-key"

        headers = activitypub.sign_headers("POST", url, body, priv_pem, key_id)
        self.assertIn("Host", headers)
        self.assertEqual(headers["Host"], "remote.social")
        self.assertIn("Date", headers)
        self.assertIn("Digest", headers)
        self.assertTrue(headers["Digest"].startswith("SHA-256="))
        self.assertIn("Signature", headers)
        self.assertIn(f'keyId="{key_id}"', headers["Signature"])
        self.assertIn('algorithm="rsa-sha256"', headers["Signature"])
        self.assertIn('(request-target) host date digest content-type', headers["Signature"])

    def test_sign_get_request(self):
        priv_pem, pub_pem = activitypub.generate_actor_keypair()
        url = "https://remote.social/users/alice"
        key_id = "https://local.instance/c/testtoken#main-key"

        headers = activitypub.sign_headers("GET", url, None, priv_pem, key_id)
        self.assertIn("Host", headers)
        self.assertIn("Date", headers)
        self.assertIn("Accept", headers)
        self.assertIn("Signature", headers)
        self.assertIn('(request-target) host date accept', headers["Signature"])

    def test_signature_roundtrip_verification(self):
        priv_pem, pub_pem = activitypub.generate_actor_keypair()
        url = "https://remote.social/inbox"
        path = "/inbox"
        body = b'{"type":"Follow","actor":"https://remote.social/users/alice"}'
        key_id = "https://remote.social/users/alice#main-key"

        headers = activitypub.sign_headers("POST", url, body, priv_pem, key_id)

        # Verification
        verified = activitypub.verify_http_signature("POST", path, headers, body, pub_pem)
        self.assertTrue(verified)

    def test_signature_verification_tampered_body(self):
        priv_pem, pub_pem = activitypub.generate_actor_keypair()
        url = "https://remote.social/inbox"
        path = "/inbox"
        body = b'{"type":"Follow"}'
        key_id = "https://remote.social/users/alice#main-key"

        headers = activitypub.sign_headers("POST", url, body, priv_pem, key_id)

        # Tampered body should fail digest check
        tampered_body = b'{"type":"Follow","tampered":true}'
        verified = activitypub.verify_http_signature("POST", path, headers, tampered_body, pub_pem)
        self.assertFalse(verified)

    def test_signature_verification_tampered_header(self):
        priv_pem, pub_pem = activitypub.generate_actor_keypair()
        url = "https://remote.social/inbox"
        path = "/inbox"
        body = b'{"type":"Follow"}'
        key_id = "https://remote.social/users/alice#main-key"

        headers = activitypub.sign_headers("POST", url, body, priv_pem, key_id)
        headers["Host"] = "evil.com"

        verified = activitypub.verify_http_signature("POST", path, headers, body, pub_pem)
        self.assertFalse(verified)

    def test_signature_verification_expired_date(self):
        priv_pem, pub_pem = activitypub.generate_actor_keypair()
        url = "https://remote.social/inbox"
        path = "/inbox"
        body = b'{"type":"Follow"}'
        key_id = "https://remote.social/users/alice#main-key"

        headers = activitypub.sign_headers("POST", url, body, priv_pem, key_id)
        # Set date to 10 minutes ago (> 300 seconds)
        headers["Date"] = "Tue, 15 Sep 2020 12:00:00 GMT"

        verified = activitypub.verify_http_signature("POST", path, headers, body, pub_pem)
        self.assertFalse(verified)

    def test_parse_signature_header(self):
        sig = 'keyId="https://example.com/actor#main-key",algorithm="rsa-sha256",headers="(request-target) host date",signature="abc123xyz=="'
        parsed = activitypub.parse_signature_header(sig)
        self.assertEqual(parsed["keyId"], "https://example.com/actor#main-key")
        self.assertEqual(parsed["algorithm"], "rsa-sha256")
        self.assertEqual(parsed["headers"], "(request-target) host date")
        self.assertEqual(parsed["signature"], "abc123xyz==")

    # ==========================================================================
    # 3. JSON Builders
    # ==========================================================================

    def test_build_actor_json(self):
        channel = {
            "token": "tokentest123",
            "name": "My Channel",
            "description": "A wonderful channel",
        }
        base_url = "https://dc.gluek.info"
        pub_pem = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----"

        actor = activitypub.build_actor_json(channel, base_url, pub_pem)
        self.assertEqual(actor["id"], "https://dc.gluek.info/c/tokentest123")
        self.assertEqual(actor["type"], "Service")
        self.assertEqual(actor["preferredUsername"], "tokentest123")
        self.assertEqual(actor["name"], "My Channel")
        self.assertIn("A wonderful channel", actor["summary"])
        self.assertEqual(actor["inbox"], "https://dc.gluek.info/c/tokentest123/inbox")
        self.assertEqual(actor["outbox"], "https://dc.gluek.info/c/tokentest123/outbox")
        self.assertEqual(actor["followers"], "https://dc.gluek.info/c/tokentest123/followers")
        self.assertEqual(actor["icon"]["url"], "https://dc.gluek.info/c/tokentest123/avatar.png")
        self.assertEqual(actor["publicKey"]["id"], "https://dc.gluek.info/c/tokentest123#main-key")
        self.assertEqual(actor["publicKey"]["publicKeyPem"], pub_pem)

    def test_build_note(self):
        channel = {"token": "tokentest123"}
        post = {
            "msg_id": 42,
            "text": "Hello Fediverse! Check https://example.com",
            "timestamp": 1700000000,
        }
        base_url = "https://dc.gluek.info"

        note = activitypub.build_note(channel, post, base_url)
        self.assertEqual(note["id"], "https://dc.gluek.info/c/tokentest123/posts/42")
        self.assertEqual(note["type"], "Note")
        self.assertEqual(note["attributedTo"], "https://dc.gluek.info/c/tokentest123")
        self.assertIn("https://www.w3.org/ns/activitystreams#Public", note["to"])
        self.assertIn("https://dc.gluek.info/c/tokentest123/followers", note["cc"])
        self.assertIn("<a href=\"https://example.com\"", note["content"])
        self.assertEqual(len(note["attachment"]), 0)

    def test_build_note_with_media(self):
        channel = {"token": "tokentest123"}
        post = {
            "msg_id": 99,
            "text": "Photo post",
            "media_type": "image",
            "media_filename": "photo.webp",
            "timestamp": 1700000000,
        }
        base_url = "https://dc.gluek.info"

        note = activitypub.build_note(channel, post, base_url)
        self.assertEqual(len(note["attachment"]), 1)
        att = note["attachment"][0]
        self.assertEqual(att["type"], "Document")
        self.assertEqual(att["mediaType"], "image/webp")
        self.assertEqual(att["url"], "https://dc.gluek.info/media/tokentest123/99/photo.webp")

    def test_build_create_activity(self):
        actor_url = "https://dc.gluek.info/c/tokentest123"
        note = {
            "id": f"{actor_url}/posts/1",
            "type": "Note",
            "published": "2026-09-15T00:00:00Z",
            "to": ["https://www.w3.org/ns/activitystreams#Public"],
            "cc": [f"{actor_url}/followers"],
        }
        activity = activitypub.build_create_activity(actor_url, note)
        self.assertEqual(activity["type"], "Create")
        self.assertEqual(activity["actor"], actor_url)
        self.assertEqual(activity["object"], note)

    def test_build_accept_follow(self):
        actor_url = "https://dc.gluek.info/c/tokentest123"
        follow = {
            "id": "https://remote.social/follows/1",
            "type": "Follow",
            "actor": "https://remote.social/users/alice",
            "object": actor_url,
        }
        accept = activitypub.build_accept_follow(actor_url, follow)
        self.assertEqual(accept["type"], "Accept")
        self.assertEqual(accept["actor"], actor_url)
        self.assertEqual(accept["object"], follow)

    def test_format_post_html(self):
        text = "Line 1\nLine 2\n\nParagraph 2 with https://deltachat.org link."
        formatted = activitypub.format_post_html(text)
        self.assertTrue(formatted.startswith("<p>Line 1<br>Line 2</p>"))
        self.assertIn("<a href=\"https://deltachat.org\"", formatted)

    # ==========================================================================
    # 4. Database Followers CRUD Tests
    # ==========================================================================

    def test_followers_crud(self):
        token = "chanfollower1"
        self.assertEqual(database.get_ap_followers_count(token), 0)
        self.assertEqual(len(database.get_ap_followers(token)), 0)

        # Add follower 1
        database.add_ap_follower(token, "https://mastodon.social/users/alice", "https://mastodon.social/users/alice/inbox", "https://mastodon.social/inbox")
        self.assertEqual(database.get_ap_followers_count(token), 1)

        # Add follower 2
        database.add_ap_follower(token, "https://pleroma.site/users/bob", "https://pleroma.site/users/bob/inbox")
        self.assertEqual(database.get_ap_followers_count(token), 2)

        # Update follower 1 inbox (ON CONFLICT DO UPDATE)
        database.add_ap_follower(token, "https://mastodon.social/users/alice", "https://mastodon.social/users/alice/new_inbox", "https://mastodon.social/inbox")
        self.assertEqual(database.get_ap_followers_count(token), 2)
        followers = database.get_ap_followers(token)
        alice = [f for f in followers if f["follower_actor_id"] == "https://mastodon.social/users/alice"][0]
        self.assertEqual(alice["follower_inbox"], "https://mastodon.social/users/alice/new_inbox")

        # Inboxes query
        inboxes = database.get_ap_follower_inboxes(token)
        self.assertEqual(len(inboxes), 2)

        # Remove follower 1
        self.assertTrue(database.remove_ap_follower(token, "https://mastodon.social/users/alice"))
        self.assertEqual(database.get_ap_followers_count(token), 1)

        # Remove across all channels by actor id
        database.add_ap_follower("anotherchan", "https://pleroma.site/users/bob", "https://pleroma.site/users/bob/inbox")
        removed_count = database.remove_ap_followers_by_actor("https://pleroma.site/users/bob")
        self.assertEqual(removed_count, 2)
        self.assertEqual(database.get_ap_followers_count(token), 0)

    def test_delete_followers_for_channel(self):
        token = "candeletereq"
        database.add_ap_follower(token, "https://fedi.net/u/1", "https://fedi.net/u/1/inbox")
        database.add_ap_follower(token, "https://fedi.net/u/2", "https://fedi.net/u/2/inbox")
        self.assertEqual(database.get_ap_followers_count(token), 2)

        deleted = database.delete_ap_followers_for_channel(token)
        self.assertEqual(deleted, 2)
        self.assertEqual(database.get_ap_followers_count(token), 0)

    # ==========================================================================
    # 5. Web Endpoints Tests
    # ==========================================================================

    def test_webfinger_endpoint(self):
        token = "webfingertok"
        database.add_catalog_channel(chat_id=101, name="Webfinger Channel", description="Test", member_count=5, invite_link="", token=token)
        database.set_config("base_url", "https://dc.gluek.info")

        # Valid request
        req = MagicMock()
        req.query = {"resource": f"acct:{token}@dc.gluek.info"}
        req.headers = {}
        resp = asyncio.run(pw_ap_routes.handle_webfinger(req))
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.content_type, "application/jrd+json")
        data = json.loads(resp.text)
        self.assertEqual(data["subject"], f"acct:{token}@dc.gluek.info")
        self.assertEqual(data["links"][0]["href"], f"https://dc.gluek.info/c/{token}")
        self.assertEqual(data["links"][0]["rel"], "self")

        # Missing resource query param
        req.query = {}
        resp = asyncio.run(pw_ap_routes.handle_webfinger(req))
        self.assertEqual(resp.status, 400)

        # Unknown user
        req.query = {"resource": "acct:unknownuser@dc.gluek.info"}
        resp = asyncio.run(pw_ap_routes.handle_webfinger(req))
        self.assertEqual(resp.status, 404)

        # Soft-deleted channel
        database.remove_catalog_channel(101)
        req.query = {"resource": f"acct:{token}@dc.gluek.info"}
        resp = asyncio.run(pw_ap_routes.handle_webfinger(req))
        self.assertEqual(resp.status, 404)

    def test_handle_ap_actor(self):
        token = "actortoken12"
        database.add_catalog_channel(chat_id=102, name="Actor Channel", description="Testing Actor", member_count=10, invite_link="", token=token)
        database.set_config("base_url", "https://dc.gluek.info")

        req = MagicMock()
        req.match_info = {"token": token}
        req.headers = {}
        resp = asyncio.run(pw_ap_routes.handle_ap_actor(req))
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.content_type, "application/activity+json")
        actor = json.loads(resp.text)
        self.assertEqual(actor["type"], "Service")
        self.assertEqual(actor["preferredUsername"], token)
        self.assertEqual(actor["name"], "Actor Channel")
        self.assertIn("publicKey", actor)

    def test_content_negotiation_channel_preview(self):
        token = "contentneg12"
        database.add_catalog_channel(chat_id=103, name="Neg Channel", description="Content Neg", member_count=3, invite_link="", token=token)
        database.set_config("base_url", "https://dc.gluek.info")

        # HTML request
        req_html = MagicMock()
        req_html.match_info = {"token": token}
        req_html.headers = {"Accept": "text/html,application/xhtml+xml"}
        resp_html = asyncio.run(pw_routes.handle_channel_preview(req_html))
        self.assertEqual(resp_html.status, 200)
        self.assertEqual(resp_html.content_type, "text/html")

        # ActivityPub request
        req_ap = MagicMock()
        req_ap.match_info = {"token": token}
        req_ap.headers = {"Accept": "application/activity+json, application/ld+json"}
        resp_ap = asyncio.run(pw_routes.handle_channel_preview(req_ap))
        self.assertEqual(resp_ap.status, 200)
        self.assertEqual(resp_ap.content_type, "application/activity+json")
        data = json.loads(resp_ap.text)
        self.assertEqual(data["type"], "Service")

    def test_handle_ap_outbox(self):
        token = "outboxtoken1"
        database.add_catalog_channel(chat_id=104, name="Outbox Chan", description="Testing Outbox", member_count=2, invite_link="", token=token)
        database.save_channel_post(chat_id=104, msg_id=501, text="Post #1", timestamp=time.time())
        database.save_channel_post(chat_id=104, msg_id=502, text="Post #2", timestamp=time.time() + 1)
        database.set_config("base_url", "https://dc.gluek.info")

        req = MagicMock()
        req.match_info = {"token": token}
        req.query = {}
        req.headers = {}
        resp = asyncio.run(pw_ap_routes.handle_ap_outbox(req))
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.content_type, "application/activity+json")
        outbox = json.loads(resp.text)
        self.assertEqual(outbox["type"], "OrderedCollection")
        self.assertEqual(outbox["totalItems"], 2)
        self.assertEqual(outbox["first"], f"https://dc.gluek.info/c/{token}/outbox?page=true")
        self.assertEqual(len(outbox["orderedItems"]), 2)

        # Paginated request (?page=true)
        req_page = MagicMock()
        req_page.match_info = {"token": token}
        req_page.query = {"page": "true"}
        req_page.headers = {}
        resp_page = asyncio.run(pw_ap_routes.handle_ap_outbox(req_page))
        self.assertEqual(resp_page.status, 200)
        page = json.loads(resp_page.text)
        self.assertEqual(page["type"], "OrderedCollectionPage")
        self.assertEqual(page["partOf"], f"https://dc.gluek.info/c/{token}/outbox")
        self.assertEqual(page["totalItems"], 2)
        self.assertEqual(len(page["orderedItems"]), 2)

    def test_handle_ap_followers(self):
        token = "followerstok"
        database.add_catalog_channel(chat_id=105, name="Followers Chan", description="", member_count=1, invite_link="", token=token)
        database.add_ap_follower(token, "https://mastodon.social/users/user1", "https://mastodon.social/inbox")
        database.set_config("base_url", "https://dc.gluek.info")

        req = MagicMock()
        req.match_info = {"token": token}
        req.headers = {}
        resp = asyncio.run(pw_ap_routes.handle_ap_followers(req))
        self.assertEqual(resp.status, 200)
        data = json.loads(resp.text)
        self.assertEqual(data["type"], "OrderedCollection")
        self.assertEqual(data["totalItems"], 1)

    def test_handle_ap_post(self):
        token = "singlepost12"
        database.add_catalog_channel(chat_id=106, name="Post Chan", description="", member_count=1, invite_link="", token=token)
        database.save_channel_post(chat_id=106, msg_id=777, text="Special note", timestamp=time.time())
        database.set_config("base_url", "https://dc.gluek.info")

        # Existing post
        req = MagicMock()
        req.match_info = {"token": token, "msg_id": "777"}
        req.headers = {}
        resp = asyncio.run(pw_ap_routes.handle_ap_post(req))
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.content_type, "application/activity+json")
        note = json.loads(resp.text)
        self.assertEqual(note["type"], "Note")
        self.assertIn("Special note", note["content"])

        # Non-existing post
        req.match_info = {"token": token, "msg_id": "999"}
        resp = asyncio.run(pw_ap_routes.handle_ap_post(req))
        self.assertEqual(resp.status, 404)

    def test_nodeinfo_endpoints(self):
        database.set_config("base_url", "https://dc.gluek.info")
        req = MagicMock()
        req.headers = {}

        # Discovery
        resp_disc = asyncio.run(pw_ap_routes.handle_nodeinfo_discovery(req))
        self.assertEqual(resp_disc.status, 200)
        data = json.loads(resp_disc.text)
        self.assertEqual(data["links"][0]["href"], "https://dc.gluek.info/nodeinfo/2.0")

        # Nodeinfo 2.0
        resp_ni = asyncio.run(pw_ap_routes.handle_nodeinfo(req))
        self.assertEqual(resp_ni.status, 200)
        ni_data = json.loads(resp_ni.text)
        self.assertEqual(ni_data["version"], "2.0")
        self.assertIn("activitypub", ni_data["protocols"])

    def test_handle_ap_following(self):
        token = "followingtok"
        database.add_catalog_channel(chat_id=107, name="Following Chan", description="", member_count=1, invite_link="", token=token)
        database.set_config("base_url", "https://dc.gluek.info")

        req = MagicMock()
        req.match_info = {"token": token}
        req.headers = {}
        resp = asyncio.run(pw_ap_routes.handle_ap_following(req))
        self.assertEqual(resp.status, 200)
        data = json.loads(resp.text)
        self.assertEqual(data["type"], "OrderedCollection")
        self.assertEqual(data["totalItems"], 0)

    def test_resolve_public_key(self):
        # 1. Standalone key object (GoToSocial)
        with patch("activitypub.fetch_remote_actor", new_callable=AsyncMock) as mock_fetch:
            mock_fetch.return_value = {
                "id": "https://so.example/users/bob/main-key",
                "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nFAKESTANDALONE\n-----END PUBLIC KEY-----"
            }
            pem, doc = asyncio.run(activitypub.resolve_public_key("https://so.example/users/bob/main-key"))
            self.assertEqual(pem, "-----BEGIN PUBLIC KEY-----\nFAKESTANDALONE\n-----END PUBLIC KEY-----")
            self.assertIsNotNone(doc)

        # 2. Embedded publicKey object (Mastodon)
        with patch("activitypub.fetch_remote_actor", new_callable=AsyncMock) as mock_fetch:
            mock_fetch.return_value = {
                "id": "https://mastodon.example/users/alice",
                "publicKey": {
                    "id": "https://mastodon.example/users/alice#main-key",
                    "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nFAKEEMBEDDED\n-----END PUBLIC KEY-----"
                }
            }
            pem, doc = asyncio.run(activitypub.resolve_public_key("https://mastodon.example/users/alice#main-key"))
            self.assertEqual(pem, "-----BEGIN PUBLIC KEY-----\nFAKEEMBEDDED\n-----END PUBLIC KEY-----")
            self.assertIsNotNone(doc)

    def test_handle_ap_inbox_follow_and_shared_inbox(self):
        token = "inboxtok1234"
        database.add_catalog_channel(chat_id=108, name="Inbox Chan", description="", member_count=1, invite_link="", token=token)
        database.set_config("base_url", "https://dc.gluek.info")

        # Generate remote keypair for testing incoming signed requests
        remote_priv, remote_pub = activitypub.generate_actor_keypair()
        remote_actor_id = "https://remote.social/users/carol"
        remote_key_id = "https://remote.social/users/carol/main-key"

        # 1. Direct inbox POST: /c/{token}/inbox
        follow_act = {
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": "https://remote.social/activities/1",
            "type": "Follow",
            "actor": remote_actor_id,
            "object": f"https://dc.gluek.info/c/{token}",
        }
        body_bytes = json.dumps(follow_act).encode("utf-8")
        headers = activitypub.sign_headers("POST", f"https://dc.gluek.info/c/{token}/inbox", body_bytes, remote_priv, remote_key_id)

        req_direct = MagicMock()
        req_direct.match_info = {"token": token}
        req_direct.path = f"/c/{token}/inbox"
        req_direct.raw_path = f"/c/{token}/inbox"
        req_direct.headers = headers
        req_direct.method = "POST"
        req_direct.read = AsyncMock(return_value=body_bytes)

        with patch("activitypub.resolve_public_key", new_callable=AsyncMock) as mock_resolve, \
             patch("activitypub.fetch_remote_actor", new_callable=AsyncMock) as mock_fetch, \
             patch("activitypub.deliver_to_inbox", new_callable=AsyncMock) as mock_deliver:

            mock_resolve.return_value = (remote_pub, {"id": remote_actor_id})
            mock_fetch.return_value = {
                "id": remote_actor_id,
                "publicKey": {"id": remote_key_id, "publicKeyPem": remote_pub},
                "inbox": "https://remote.social/users/carol/inbox",
                "endpoints": {"sharedInbox": "https://remote.social/inbox"}
            }

            resp = asyncio.run(pw_ap_routes.handle_ap_inbox(req_direct))
            self.assertEqual(resp.status, 202)
            followers = database.get_ap_followers(token)
            self.assertEqual(len(followers), 1)
            self.assertEqual(followers[0]["follower_actor_id"], remote_actor_id)

        # 2. Shared inbox POST: /inbox (no token in match_info, extracted from object)
        database.remove_ap_follower(token, remote_actor_id)
        self.assertEqual(database.get_ap_followers_count(token), 0)

        shared_headers = activitypub.sign_headers("POST", "https://dc.gluek.info/inbox", body_bytes, remote_priv, remote_key_id)
        req_shared = MagicMock()
        req_shared.match_info = {}
        req_shared.path = "/inbox"
        req_shared.raw_path = "/inbox"
        req_shared.headers = shared_headers
        req_shared.method = "POST"
        req_shared.read = AsyncMock(return_value=body_bytes)

        with patch("activitypub.resolve_public_key", new_callable=AsyncMock) as mock_resolve, \
             patch("activitypub.fetch_remote_actor", new_callable=AsyncMock) as mock_fetch, \
             patch("activitypub.deliver_to_inbox", new_callable=AsyncMock) as mock_deliver:

            mock_resolve.return_value = (remote_pub, {"id": remote_actor_id})
            mock_fetch.return_value = {
                "id": remote_actor_id,
                "publicKey": {"id": remote_key_id, "publicKeyPem": remote_pub},
                "inbox": "https://remote.social/users/carol/inbox",
                "endpoints": {"sharedInbox": "https://remote.social/inbox"}
            }

            resp = asyncio.run(pw_ap_routes.handle_ap_inbox(req_shared))
            self.assertEqual(resp.status, 202)
            followers = database.get_ap_followers(token)
            self.assertEqual(len(followers), 1)
            self.assertEqual(followers[0]["follower_actor_id"], remote_actor_id)

        # 3. Undo(Follow) via shared /inbox
        undo_act = {
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": "https://remote.social/activities/2",
            "type": "Undo",
            "actor": remote_actor_id,
            "object": follow_act
        }
        undo_bytes = json.dumps(undo_act).encode("utf-8")
        undo_headers = activitypub.sign_headers("POST", "https://dc.gluek.info/inbox", undo_bytes, remote_priv, remote_key_id)
        req_undo = MagicMock()
        req_undo.match_info = {}
        req_undo.path = "/inbox"
        req_undo.raw_path = "/inbox"
        req_undo.headers = undo_headers
        req_undo.method = "POST"
        req_undo.read = AsyncMock(return_value=undo_bytes)

        with patch("activitypub.resolve_public_key", new_callable=AsyncMock) as mock_resolve, \
             patch("activitypub.fetch_remote_actor", new_callable=AsyncMock) as mock_fetch:
            mock_resolve.return_value = (remote_pub, {"id": remote_actor_id})
            mock_fetch.return_value = {"id": remote_actor_id,
                                       "publicKey": {"id": remote_key_id, "publicKeyPem": remote_pub}}
            resp = asyncio.run(pw_ap_routes.handle_ap_inbox(req_undo))
            self.assertEqual(resp.status, 202)
            self.assertEqual(database.get_ap_followers_count(token), 0)

    def test_robots_txt_gotosocial(self):
        req = MagicMock()
        resp = asyncio.run(pw_routes.handle_robots_txt(req))
        self.assertEqual(resp.status, 200)
        self.assertIn("User-agent: GPTBot", resp.text)
        self.assertIn("User-agent: ClaudeBot", resp.text)
        self.assertIn("Allow: /c/", resp.text)
        self.assertIn("Allow: /media/", resp.text)
        self.assertIn("Disallow: /.well-known/webfinger", resp.text)

    def test_multislash_route_and_base_url_cleanup(self):
        token = "cleanurltok1"
        database.add_catalog_channel(chat_id=109, name="Clean Chan", description="", member_count=1, invite_link="", token=token)
        priv, pub = activitypub.get_or_create_actor_keys(token)

        # 1. build_actor_json strips trailing slash
        actor = activitypub.build_actor_json({"token": token, "name": "Clean Chan"}, "https://dc.gluek.info///", pub)
        self.assertEqual(actor["id"], f"https://dc.gluek.info/c/{token}")
        self.assertEqual(actor["publicKey"]["id"], f"https://dc.gluek.info/c/{token}#main-key")
        self.assertEqual(actor["endpoints"]["sharedInbox"], "https://dc.gluek.info/inbox")

        # 2. build_note strips trailing slash
        note = activitypub.build_note({"token": token}, {"id": 123, "text": "Hi"}, "https://dc.gluek.info/")
        self.assertEqual(note["attributedTo"], f"https://dc.gluek.info/c/{token}")
        self.assertNotIn("//c/", note["attributedTo"])

        # 3. security._get_base_url strips trailing slashes and whitespace
        database.set_config("base_url", "  https://dc.gluek.info///  ")
        req = MagicMock()
        req.headers = {}
        self.assertEqual(security._get_base_url(req), "https://dc.gluek.info")

    def test_actor_header_banner_image(self):
        token = "bannertok123"
        database.add_catalog_channel(chat_id=110, name="Banner Chan", description="", member_count=1, invite_link="", token=token)
        _, pub = activitypub.get_or_create_actor_keys(token)
        actor = activitypub.build_actor_json({"token": token, "name": "Banner Chan"}, "https://dc.gluek.info", pub)
        self.assertIn("image", actor)
        self.assertEqual(actor["image"]["type"], "Image")
        self.assertEqual(actor["image"]["mediaType"], "image/jpeg")
        self.assertEqual(actor["image"]["url"], "https://dc.gluek.info/background.jpg")

    def test_build_note_context(self):
        token = "contexttok12"
        channel = {"token": token}
        post = {"id": 456, "text": "Testing context"}
        note = activitypub.build_note(channel, post, "https://dc.gluek.info")
        self.assertIn("@context", note)
        self.assertEqual(note["@context"], "https://www.w3.org/ns/activitystreams")
        self.assertEqual(note["type"], "Note")

    def test_deliver_backfill_posts(self):
        token = "backfilltok1"
        chat_id = 111
        database.add_catalog_channel(chat_id=chat_id, name="Backfill Chan", description="", member_count=1, invite_link="", token=token)
        database.save_channel_post(chat_id=chat_id, msg_id=1, text="Post 1", timestamp=100)
        database.save_channel_post(chat_id=chat_id, msg_id=2, text="Post 2", timestamp=200)
        database.save_channel_post(chat_id=chat_id, msg_id=3, text="Post 3", timestamp=300)

        delivered = []
        async def fake_deliver(inbox_url, body, priv_pem, key_id):
            delivered.append(json.loads(body.decode("utf-8")))

        with patch("activitypub.deliver_to_inbox", side_effect=fake_deliver):
            asyncio.run(activitypub.deliver_backfill_posts(token, "https://remote.social/inbox", "https://dc.gluek.info", limit=10))

        self.assertEqual(len(delivered), 3)
        # Verify oldest to newest order
        self.assertEqual(delivered[0]["object"]["content"], "<p>Post 1</p>")
        self.assertEqual(delivered[1]["object"]["content"], "<p>Post 2</p>")
        self.assertEqual(delivered[2]["object"]["content"], "<p>Post 3</p>")

    def test_get_total_channel_posts_count(self):
        chat_id = 112
        count_before = database.get_total_channel_posts_count()
        database.save_channel_post(chat_id=chat_id, msg_id=10, text="P1", timestamp=100)
        database.save_channel_post(chat_id=chat_id, msg_id=11, text="P2", timestamp=200)
        count_after = database.get_total_channel_posts_count()
        self.assertEqual(count_after, count_before + 2)

    def test_api_v1_instance_endpoint(self):
        database.set_config("base_url", "https://dc.gluek.info")
        req = MagicMock()
        req.headers = {}
        resp = asyncio.run(pw_ap_routes.handle_api_v1_instance(req))
        self.assertEqual(resp.status, 200)
        data = json.loads(resp.text)
        self.assertEqual(data["uri"], "dc.gluek.info")
        self.assertIn("title", data)
        self.assertIn("version", data)
        self.assertIn("DeltaChatBouncer", data["version"])
        self.assertIn("stats", data)
        self.assertIn("user_count", data["stats"])
        self.assertIn("status_count", data["stats"])
        self.assertEqual(data["thumbnail"], "https://dc.gluek.info/background.jpg")

    def test_extract_signature_info_formats(self):
        # 1. RFC 9421 format
        rfc_headers = {
            "Signature-Input": 'sig1=("@method" "@target-uri" "date" "digest");created=1726488438;keyid="https://remote.social/users/alice#main-key";alg="rsa-v1_5-sha256"',
            "Signature": "sig1=:aW52YWxpZHNpZw==:",
            "Date": "Wed, 16 Sep 2026 12:00:00 GMT"
        }
        info = activitypub.extract_signature_info(rfc_headers)
        self.assertEqual(info["format"], "rfc9421")
        self.assertEqual(info["key_id"], "https://remote.social/users/alice#main-key")
        self.assertEqual(info["algorithm"], "rsa-v1_5-sha256")
        self.assertEqual(info["signature_b64"], "aW52YWxpZHNpZw==")
        self.assertEqual(info["headers"], ["@method", "@target-uri", "date", "digest"])
        self.assertEqual(info["created"], 1726488438)

        # 2. Cavage format
        cavage_headers = {
            "Signature": 'keyId="https://remote.social/users/bob#main-key",algorithm="rsa-sha256",headers="(request-target) host date digest",signature="bXlzaWc="'
        }
        info2 = activitypub.extract_signature_info(cavage_headers)
        self.assertEqual(info2["format"], "cavage")
        self.assertEqual(info2["key_id"], "https://remote.social/users/bob#main-key")
        self.assertEqual(info2["algorithm"], "rsa-sha256")
        self.assertEqual(info2["signature_b64"], "bXlzaWc=")
        self.assertEqual(info2["headers"], ["(request-target)", "host", "date", "digest"])

        # 3. Empty headers
        self.assertEqual(activitypub.extract_signature_info({}), {})

    def test_rfc9421_signature_verification(self):
        priv_pem, pub_pem = activitypub.generate_actor_keypair()
        key_id = "https://remote.social/users/alice#main-key"
        body = b'{"type":"Delete","actor":"https://remote.social/users/alice"}'
        digest_bytes = hashlib.sha256(body).digest()
        digest_b64 = base64.b64encode(digest_bytes).decode('ascii')
        created_ts = int(time.time())
        target_uri = "https://dc.gluek.info/inbox"
        method = "POST"
        path = "/inbox"

        sig_params = f'("@method" "@target-uri" "digest");created={created_ts};keyid="{key_id}";alg="rsa-v1_5-sha256"'
        signing_lines = [
            f'"@method": {method}',
            f'"@target-uri": {target_uri}',
            f'"digest": SHA-256={digest_b64}',
            f'"@signature-params": {sig_params}'
        ]
        signing_string = "\n".join(signing_lines).encode("utf-8")

        from cryptography.hazmat.primitives import serialization, hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        private_key = serialization.load_pem_private_key(priv_pem.encode("utf-8"), password=None)
        sig_bytes = private_key.sign(signing_string, padding.PKCS1v15(), hashes.SHA256())
        sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

        headers = {
            "Host": "dc.gluek.info",
            "Digest": f"SHA-256={digest_b64}",
            "Signature-Input": f"sig1={sig_params}",
            "Signature": f"sig1=:{sig_b64}:"
        }

        # Cheap check passes
        valid, reason = activitypub.validate_signature_cheap(method, headers, body)
        self.assertTrue(valid, f"Expected cheap check valid, got {reason}")

        # Verification passes
        self.assertTrue(activitypub.verify_http_signature(method, path, headers, body, pub_pem, target_uri=target_uri))

        # Tampered body fails verification
        tampered_body = b'{"type":"Delete","actor":"https://remote.social/users/eve"}'
        self.assertFalse(activitypub.verify_http_signature(method, path, headers, tampered_body, pub_pem, target_uri=target_uri))

    def test_cached_follower_public_key_resolution(self):
        token = "cachedkeychan"
        actor_id = "https://remote.social/users/david"
        key_id = f"{actor_id}#main-key"
        _, pub_pem = activitypub.generate_actor_keypair()

        # Add follower with public key
        database.add_ap_follower(token, actor_id, f"{actor_id}/inbox", follower_public_key=pub_pem)

        # resolve_public_key should return cached key without outbound HTTP fetch
        with patch("activitypub.fetch_remote_actor", new_callable=AsyncMock) as mock_fetch:
            res_key, doc = asyncio.run(activitypub.resolve_public_key(key_id))
            self.assertEqual(res_key, pub_pem)
            self.assertEqual(doc["id"], actor_id)
            mock_fetch.assert_not_called()

    def test_handle_ap_inbox_delete_gone_or_suspended_actor(self):
        for name in ("_last_fetch_status", "_recent_signatures"):
            p = patch.object(activitypub, name, activitypub.TTLCache())
            p.start()
            self.addCleanup(p.stop)
        token = "deltok123456"
        database.add_catalog_channel(chat_id=115, name="Delete Chan", description="", member_count=1, invite_link="", token=token)

        actor_id = "https://remote.social/ap/users/116395919712956015"
        key_id = f"{actor_id}#main-key"
        database.add_ap_follower(token, actor_id, f"{actor_id}/inbox")
        self.assertEqual(database.get_ap_followers_count(token), 1)

        delete_act = {
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": f"{actor_id}#delete",
            "type": "Delete",
            "actor": actor_id,
            "to": ["https://www.w3.org/ns/activitystreams#Public"],
            "object": actor_id
        }
        body_bytes = json.dumps(delete_act).encode("utf-8")
        digest_b64 = base64.b64encode(hashlib.sha256(body_bytes).digest()).decode("ascii")

        req = MagicMock()
        req.match_info = {}
        req.path = "/inbox"
        req.raw_path = "/inbox"
        req.method = "POST"
        req.headers = {
            "Host": "dc.gluek.info",
            "Date": email.utils.formatdate(usegmt=True),
            "Digest": f"SHA-256={digest_b64}",
            "Signature": f'keyId="{key_id}",algorithm="rsa-sha256",headers="(request-target) host date digest",signature="dummy_signature"'
        }
        req.read = AsyncMock(return_value=body_bytes)

        def actor_answers(status):
            async def fetch(actor, use_cache=True, **kwargs):
                activitypub._last_fetch_status[actor] = (time.time() + 3600, status)
                return None
            return fetch

        # The sender's key URL says "gone": that alone proves nothing
        for status in (403, 404, 410):
            with self.subTest(key_status=status):
                activitypub.reset_signature_replay_cache()
                activitypub._last_fetch_status[key_id] = (time.time() + 3600, status)
                with patch("activitypub.resolve_public_key", new_callable=AsyncMock) as mock_resolve, \
                        patch("activitypub.fetch_remote_actor", new=actor_answers(200)):
                    mock_resolve.return_value = (None, None)
                    resp = asyncio.run(pw_ap_routes.handle_ap_inbox(req))
                    self.assertEqual(resp.status, 401)
                    self.assertEqual(database.get_ap_followers_count(token), 1)

        # Our own request for the actor: only 410 Gone from the actor's server removes followers.
        # 403/404 are accepted and ignored (202, follower stays), anything else is not verifiable (401)
        for status, expected in ((200, 401), (403, 202), (404, 202), (500, 401)):
            with self.subTest(actor_status=status):
                activitypub.reset_signature_replay_cache()
                with patch("activitypub.resolve_public_key", new_callable=AsyncMock) as mock_resolve, \
                        patch("activitypub.fetch_remote_actor", new=actor_answers(status)):
                    mock_resolve.return_value = (None, None)
                    resp = asyncio.run(pw_ap_routes.handle_ap_inbox(req))
                    self.assertEqual(resp.status, expected)
                    self.assertEqual(database.get_ap_followers_count(token), 1)

        # No answer at all (unsafe URL, no session, timeout): a stale status must not count
        activitypub._last_fetch_status[actor_id] = (time.time() + 3600, 410)
        activitypub.reset_signature_replay_cache()
        with patch("activitypub.resolve_public_key", new_callable=AsyncMock) as mock_resolve, \
                patch("activitypub.fetch_remote_actor", new_callable=AsyncMock) as mock_fetch:
            mock_resolve.return_value = (None, None)
            mock_fetch.return_value = None
            resp = asyncio.run(pw_ap_routes.handle_ap_inbox(req))
            self.assertEqual(resp.status, 401)
            self.assertEqual(database.get_ap_followers_count(token), 1)

        # 410 Gone from the actor's own server: its followers are removed
        activitypub.reset_signature_replay_cache()
        with patch("activitypub.resolve_public_key", new_callable=AsyncMock) as mock_resolve, \
                patch("activitypub.fetch_remote_actor", new=actor_answers(410)):
            mock_resolve.return_value = (None, None)
            resp = asyncio.run(pw_ap_routes.handle_ap_inbox(req))
            self.assertEqual(resp.status, 202)
            self.assertEqual(database.get_ap_followers_count(token), 0)

    def _signed_post(self, actor_id, act_type="Delete", obj=None, target=None):
        from tests import apfetchkit as k
        req = k.make_request(actor_id, act_type=act_type, obj=obj)
        if target:
            body = json.dumps({"id": f"{actor_id}#f", "type": act_type, "actor": actor_id,
                               "object": f"https://dc.gluek.info/c/{target}"}).encode()
            digest = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
            req.headers["Digest"] = f"SHA-256={digest}"
            req.read = AsyncMock(return_value=body)
        return req

    def test_delete_from_403_or_404_actor_is_accepted_and_ignored(self):
        """Mastodon answers 403 for a suspended or being-deleted account and still delivers its Delete:
        202 so that the sender stops retrying; nothing is removed (only 410 proves it), logged at INFO."""
        from tests import apfetchkit as k
        activitypub.reset_signature_replay_cache()
        token = "deltok403403"
        database.add_catalog_channel(chat_id=116, name="Del403", description="", member_count=1, invite_link="", token=token)
        for status in (403, 404):
            with self.subTest(status=status):
                activitypub.reset_signature_replay_cache()
                actor_id = f"https://mastodon.example/users/s{status}"
                database.add_ap_follower(token, actor_id, f"{actor_id}/inbox")
                before = database.get_ap_followers_count(token)
                session = k.FakeSession({actor_id: status})
                cm1, cm2 = k.patched(session)
                with cm1, cm2, patch.object(pw_ap_routes.config.logger, "warning") as warn, \
                        patch.object(pw_ap_routes.config.logger, "info") as info:
                    resp = asyncio.run(pw_ap_routes.handle_ap_inbox.__wrapped__(k.make_request(actor_id)))
                self.assertEqual(resp.status, 202)
                self.assertEqual(database.get_ap_followers_count(token), before)
                self.assertFalse([c for c in warn.call_args_list if "Could not resolve" in str(c)])
                self.assertTrue([c for c in info.call_args_list
                                 if "unavailable AP actor" in str(c) and "accepted and ignored" in str(c)])

    def test_unverifiable_activity_from_403_actor_still_gets_401(self):
        from tests import apfetchkit as k
        activitypub.reset_signature_replay_cache()
        token = "follow40303"[:12].ljust(12, "x")
        database.add_catalog_channel(chat_id=117, name="Fol403", description="", member_count=1, invite_link="", token=token)
        actor_id = "https://mastodon.example/users/suspended2"
        # Follow, Undo and a Delete of some other object are all refused
        for act_type, obj in (("Follow", None), ("Undo", None), ("Delete", "https://mastodon.example/users/other")):
            with self.subTest(type=act_type, obj=obj):
                activitypub.reset_signature_replay_cache()
                session = k.FakeSession({actor_id: 403})
                cm1, cm2 = k.patched(session)
                req = self._signed_post(actor_id, act_type=act_type, obj=obj, target=token if obj is None else None)
                with cm1, cm2:
                    resp = asyncio.run(pw_ap_routes.handle_ap_inbox.__wrapped__(req))
                self.assertEqual(resp.status, 401)

    def test_delete_whose_fetch_failed_transiently_still_gets_401(self):
        from tests import apfetchkit as k
        for answer in (500, 503, 429, "timeout", "conn"):
            with self.subTest(answer=answer):
                activitypub.reset_signature_replay_cache()
                actor_id = f"https://flaky.example/users/{answer}"
                session = k.FakeSession({actor_id: answer})
                cm1, cm2 = k.patched(session)
                with cm1, cm2:
                    resp = asyncio.run(pw_ap_routes.handle_ap_inbox.__wrapped__(k.make_request(actor_id)))
                self.assertEqual(resp.status, 401)

    def test_stale_403_does_not_turn_a_later_timeout_into_202(self):
        """The status of an earlier fetch must not count when this POST's fetch gave no answer."""
        from tests import apfetchkit as k
        actor_id = "https://flaky.example/users/stale"
        session = k.FakeSession({actor_id: "timeout"})
        cm1, cm2 = k.patched(session)
        with cm1, cm2:
            activitypub._last_fetch_status[actor_id] = (time.time() + 3600, 403)
            resp = asyncio.run(pw_ap_routes.handle_ap_inbox.__wrapped__(k.make_request(actor_id)))
        self.assertEqual(resp.status, 401)

    def test_repeated_delete_from_410_actor_removes_followers_without_a_new_fetch(self):
        from tests import apfetchkit as k
        token = "deltok410410"
        database.add_catalog_channel(chat_id=118, name="Del410", description="", member_count=1, invite_link="", token=token)
        actor_id = "https://gone.example/users/g"
        database.add_ap_follower(token, actor_id, f"{actor_id}/inbox")
        session = k.FakeSession({actor_id: 410})
        cm1, cm2 = k.patched(session)
        activitypub.reset_signature_replay_cache()
        with cm1, cm2:
            first = asyncio.run(pw_ap_routes.handle_ap_inbox.__wrapped__(k.make_request(actor_id)))
            self.assertEqual(database.get_ap_followers_count(token), 0)
            n = len(session.calls)
            database.add_ap_follower(token, actor_id, f"{actor_id}/inbox")
            activitypub.reset_signature_replay_cache()
            second = asyncio.run(pw_ap_routes.handle_ap_inbox.__wrapped__(k.make_request(actor_id, n=1)))
        self.assertEqual((first.status, second.status), (202, 202))
        self.assertEqual(len(session.calls), n)
        self.assertEqual(database.get_ap_followers_count(token), 0)

    def test_delete_of_another_object_never_removes_followers(self):
        actor_id = "https://remote.social/ap/users/1"
        with patch("activitypub.fetch_remote_actor", new_callable=AsyncMock) as mock_fetch:
            self.assertFalse(asyncio.run(activitypub.is_actor_gone(actor_id, "https://remote.social/ap/users/2")))
            self.assertFalse(asyncio.run(activitypub.is_actor_gone(actor_id, {"id": "https://remote.social/notes/1"})))
            mock_fetch.assert_not_called()

    def test_signature_requires_signed_target_and_body_digest(self):
        from cryptography.hazmat.primitives import serialization, hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        private, public = activitypub.generate_actor_keypair()
        key = serialization.load_pem_private_key(private.encode(), password=None)
        body = b'{"type":"Follow"}'
        url = 'https://dc.gluek.info/inbox'
        for components, include_digest in (
                (['(request-target)', 'host', 'date'], False),
                (['(request-target)', 'host', 'date'], True),
                (['host', 'date', 'digest'], True)):
            with self.subTest(components=components, include_digest=include_digest):
                headers = activitypub.sign_headers('POST', url, body, private, 'https://actor.test/key')
                values = {name.lower(): value for name, value in headers.items()}
                lines = [f'{name}: post /inbox' if name == '(request-target)' else f'{name}: {values[name]}'
                         for name in components]
                signature = base64.b64encode(key.sign('\n'.join(lines).encode(), padding.PKCS1v15(), hashes.SHA256())).decode()
                headers['Signature'] = f'keyId="https://actor.test/key",headers="{" ".join(components)}",signature="{signature}"'
                if not include_digest:
                    del headers['Digest']
                self.assertFalse(activitypub.validate_signature_cheap('POST', headers, body)[0])
                self.assertFalse(activitypub.verify_http_signature('POST', '/inbox', headers, body, public))

    def test_rfc9421_requires_signed_target_and_body_digest(self):
        from cryptography.hazmat.primitives import serialization, hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        private, public = activitypub.generate_actor_keypair()
        key = serialization.load_pem_private_key(private.encode(), password=None)
        body = b'{"type":"Follow"}'
        digest = 'sha-256=:' + base64.b64encode(hashlib.sha256(body).digest()).decode() + ':'
        for components, include_digest in (
                (['@method', '@target-uri', 'host'], False),
                (['@method', '@target-uri', 'host'], True),
                (['host', 'content-digest'], True),
                (['@target-uri', 'host', 'content-digest'], True),
                (['@method', 'host', 'content-digest'], True)):
            with self.subTest(components=components, include_digest=include_digest):
                params = '(' + ' '.join(f'"{name}"' for name in components) + f');created={int(time.time())};keyid="https://actor.test/key"'
                values = {'@method': 'POST', '@target-uri': 'https://dc.gluek.info/inbox',
                          'host': 'dc.gluek.info', 'content-digest': digest}
                lines = [f'"{name}": {values[name]}' for name in components]
                lines.append(f'"@signature-params": {params}')
                signature = base64.b64encode(key.sign('\n'.join(lines).encode(), padding.PKCS1v15(), hashes.SHA256())).decode()
                headers = {'Host': values['host'], 'Signature-Input': f'sig1={params}', 'Signature': f'sig1=:{signature}:'}
                if include_digest:
                    headers['Content-Digest'] = digest
                self.assertFalse(activitypub.validate_signature_cheap('POST', headers, body)[0])
                self.assertFalse(activitypub.verify_http_signature('POST', '/inbox', headers, body, public))

    def test_dns_resolver_rejects_private_answers_for_all_hosts(self):
        import socket
        import threading
        async def check():
            for host in ('example.com', 'actor.test', 'actor.example', 'remote.social', 'ordinary.org'):
                def lookup(*args, **kwargs):
                    self.assertNotEqual(threading.get_ident(), main_thread)
                    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', 443))]
                with patch('activitypub.socket.getaddrinfo', side_effect=lookup):
                    with self.assertRaises(OSError):
                        await activitypub.PublicResolver().resolve(host, 443)
        main_thread = threading.get_ident()
        asyncio.run(check())

    def test_dns_resolver_timeout_keeps_loop_responsive(self):
        import threading
        release = threading.Event()
        def lookup(*args, **kwargs):
            release.wait(1)
            return []
        async def check():
            with patch('activitypub.socket.getaddrinfo', side_effect=lookup), patch('activitypub.DNS_TIMEOUT', 0.02):
                try:
                    with self.assertRaises(asyncio.TimeoutError):
                        await activitypub.PublicResolver().resolve('actor.test', 443)
                finally:
                    release.set()
        asyncio.run(check())

    def test_remote_fetch_pins_dns_preserves_host_and_refuses_redirects(self):
        import socket
        from aiohttp import web, ClientSession, TCPConnector
        async def check():
            requests = []
            async def handler(request):
                requests.append((request.host, request.path))
                if request.path == '/redirect':
                    raise web.HTTPFound('/internal')
                return web.json_response({'id': 'https://actor.test/actor'}, content_type='application/activity+json')
            app = web.Application()
            app.router.add_get('/{name}', handler)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, '127.0.0.1', 0)
            await site.start()
            port = site._server.sockets[0].getsockname()[1]
            try:
                async with ClientSession(connector=TCPConnector(resolver=activitypub.PublicResolver(), use_dns_cache=False, force_close=True)) as session:
                    activitypub._fetch_semaphore = None
                    # Test-only injection allows the local fixture; production rejects it.
                    with patch('activitypub._http_session', session), patch('activitypub._is_public_address', return_value=True), \
                         patch('activitypub.socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', port))]) as lookup:
                        result = await activitypub.fetch_remote_actor(f'http://actor.test:{port}/actor', use_cache=False)
                        self.assertIsNotNone(result)
                        self.assertEqual(lookup.call_count, 1)
                        self.assertEqual(requests, [(f'actor.test:{port}', '/actor')])
                        result = await activitypub.fetch_remote_actor(f'http://actor.test:{port}/redirect', use_cache=False)
                        self.assertIsNone(result)
                        self.assertEqual([path for _, path in requests], ['/actor', '/redirect'])
            finally:
                await runner.cleanup()
        asyncio.run(check())

    def test_remote_json_size_cap(self):
        async def chunks():
            for _ in range(17):
                yield b' ' * 16384
        response = MagicMock()
        response.content.iter_chunked.return_value = chunks()
        async def check():
            with self.assertRaises(ValueError):
                await activitypub._read_remote_json(response)
        asyncio.run(check())

    def test_remote_fetch_concurrency_is_bounded(self):
        async def check():
            active = 0
            maximum = 0
            gate = asyncio.Event()
            async def fetch(*args):
                nonlocal active, maximum
                active += 1
                maximum = max(maximum, active)
                await gate.wait()
                active -= 1
            activitypub._fetch_semaphore = None
            with patch('activitypub._fetch_remote_actor', side_effect=fetch):
                tasks = [asyncio.create_task(activitypub.fetch_remote_actor(f'https://actor{i}.test'))
                         for i in range(12)]
                await asyncio.sleep(0)
                self.assertEqual(maximum, 8)
                gate.set()
                await asyncio.gather(*tasks)
        asyncio.run(check())
        activitypub._fetch_semaphore = None

    def test_delivery_queue_drops_oldest_when_full(self):
        async def check():
            def discard(coro):
                coro.close()
            with patch('activitypub._aiohttp.ClientSession'), patch('activitypub.asyncio.create_task', side_effect=discard):
                await activitypub.init_delivery_worker(asyncio.get_running_loop())
            try:
                for i in range(2001):
                    activitypub.queue_post_delivery('token', {'msg_id': i}, 'https://bot.test')
                await asyncio.sleep(0)
                self.assertEqual(activitypub._delivery_queue.qsize(), 2000)
                self.assertEqual(activitypub._delivery_queue.get_nowait()[1]['msg_id'], 1)
            finally:
                activitypub._delivery_queue = None
                activitypub._http_session = None
                activitypub._web_loop = None
        asyncio.run(check())


    def test_actor_fetch_disables_automatic_redirects(self):
        response = MagicMock(status=302)
        session = MagicMock()
        session.get.return_value.__aenter__ = AsyncMock(return_value=response)
        async def check():
            with patch('activitypub._http_session', session):
                self.assertIsNone(await activitypub.fetch_remote_actor('https://actor.test/redirect', use_cache=False))
                self.assertIs(session.get.call_args.kwargs.get('allow_redirects'), False)
        asyncio.run(check())

    def test_actor_fetch_rejects_oversized_json(self):
        async def chunks():
            yield b' ' * (256 * 1024 + 1)
        response = MagicMock(status=200)
        response.content.iter_chunked.return_value = chunks()
        response.json = AsyncMock(return_value={'id': 'oversized'})
        session = MagicMock()
        session.get.return_value.__aenter__ = AsyncMock(return_value=response)
        async def check():
            with patch('activitypub._http_session', session):
                self.assertIsNone(await activitypub.fetch_remote_actor('https://actor.test/huge', use_cache=False))
        asyncio.run(check())


if __name__ == "__main__":
    unittest.main()

