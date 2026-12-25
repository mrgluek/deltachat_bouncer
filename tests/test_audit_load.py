"""Scale tests for the security and load audit of v2.57.2 (release 2.58.0).

The load gate: a message, a command or a pass costs a bounded number of RPC calls and database
connections whatever the size of the group, with the production numbers (282 chats, 40 relays, groups
of 300 members, 1,000 ActivityPub followers). The bounds are set from the measured costs with some
room; every one of them is far below what v2.57.2 did (see the CHANGELOG for both numbers, and
scripts/measure_audit_load.py to measure again).
"""
import asyncio
import os
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

os.environ.setdefault("BOUNCER_HEAVY_INLINE", "1")
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config  # noqa: E402
import database  # noqa: E402
import dc_helpers  # noqa: E402
import state  # noqa: E402
from tests import loadkit as lk  # noqa: E402
from tests import loadscenarios as sc  # noqa: E402


class TestAwayCheck(unittest.TestCase):
    def test_message_in_300_member_group(self):
        r = sc.away_message(messages=50)
        none, n = r["nobody away, per message"]
        # Nobody is away: no member list is read and no per-member query is made (v2.57.2: 1 RPC and
        # about 300 queries per message). The one query left is the catalog lookup of the chat.
        self.assertEqual(none.rpc_total, 0)
        self.assertLessEqual(none.db.total, n * 1 + 1)  # +1: the away table is read once
        two, n = r["2 members away, per message"]
        self.assertLessEqual(two.rpc_total, n * 2 + 1)  # the member ids are read once; 2 contacts per message
        self.assertLessEqual(two.db.total, n * 4)
        # away members who are not in the chat: ruled out from the cached member ids, no RPC at all
        elsewhere, n = r["2 members away elsewhere, per message"]
        self.assertEqual(elsewhere.rpc_total, 0)
        self.assertLessEqual(elsewhere.db.total, n)


class TestAutokick(unittest.TestCase):
    def test_overview_of_300_members(self):
        r = sc.autokick_overview()
        m, _ = r["overview of 300 members"]
        # contacts in one batch, 15 members past the threshold get a fingerprint (v2.57.2: 1,200 RPC, 1,200 queries)
        self.assertLessEqual(m.rpc_total, 25)
        self.assertLessEqual(m.db.total, 10)
        self.assertEqual(r["_overview"]["total_members"], 300)
        again, _ = r["same overview again"]
        self.assertLessEqual(again.rpc_total, 3)  # fingerprints are cached
        self.assertLessEqual(again.db.total, 8)

    def test_overview_without_members_past_threshold_needs_no_fingerprint(self):
        with sc.world() as (core, bot, sent):
            import moderation
            database.set_chat_monitored_since(sc.BIG, time.time() - 10 * lk.DAY)
            moderation._get_chat_autokick_overview(bot, lk.ACCID, sc.BIG, 90)
            self.assertEqual(core.calls["get_contact_encryption_info"], 0)

    def test_hourly_monitor_pass(self):
        r = sc.monitor_pass()
        first, _ = r["first pass"]
        second, _ = r["second pass"]
        # one overview per autokick chat (10) + 100 catalog chats + 282 for the ban sweep = 392 member reads
        self.assertLessEqual(first.rpc["get_chat_contacts"], 392)
        # the chat type is asked once per chat, not by the monitor and again by the ban sweep (v2.57.2: 574)
        self.assertLessEqual(first.rpc["get_basic_chat_info"], 282 + 10)
        self.assertLessEqual(second.rpc["get_basic_chat_info"], 10)
        # v2.57.2: 25,000 RPC and 24,800 queries in a quiet pass; the quiet pass now reads and writes little
        self.assertLessEqual(second.rpc_total, 520)
        self.assertLessEqual(second.db.total, 260)
        self.assertLessEqual(second.db.writes, 5)
        self.assertLessEqual(first.rpc_total, 1000)


class TestMemberCommands(unittest.TestCase):
    def test_slap(self):
        r = sc.slap()
        for label, (m, _) in r.items():
            self.assertLessEqual(m.rpc_total, 6, label)  # v2.57.2: 2,002 and 102

    def test_mention(self):
        r = sc.mention()
        m, _ = r["@nick nobody has, 10 messages"]
        self.assertLessEqual(m.rpc_total, 5)  # the cooldown holds after the first try (v2.57.2: 3,030)
        m, _ = r["@nick of a member, 1 message"]
        self.assertLessEqual(m.rpc_total, 8)  # v2.57.2: 355

    def test_top(self):
        r = sc.top()
        m, _ = r["/top, 1,500 messages in 24 h"]
        self.assertLessEqual(m.rpc_total, 30)  # v2.57.2: 1,511

    def test_search_and_relays(self):
        r = sc.search_and_relays()
        first, _ = r["/search, 300 members"]
        self.assertEqual(first.rpc["get_contact"], 1)  # the sender; members come in one batch (v2.57.2: 301)
        self.assertLessEqual(first.rpc_total, 330)
        again, _ = r["/search again"]
        self.assertLessEqual(again.rpc_total, 12)  # addresses are cached (v2.57.2: 611)
        relays, _ = r["/relays, 300 members"]
        self.assertEqual(relays.rpc["get_contact"], 0)
        self.assertLessEqual(relays.rpc_total, 310)  # v2.57.2: 601
        relays2, _ = r["/relays again"]
        self.assertEqual(relays2.rpc_total, 0)

    def test_heavy_commands_run_in_a_worker_thread(self):
        """Without the test switch the work is started in a thread, not run on the event thread."""
        import commands
        started = []

        class T:
            def __init__(self, target=None, args=(), daemon=None):
                started.append((target, args))

            def start(self):
                pass

        with sc.world() as (core, bot, sent), patch.dict(os.environ, {"BOUNCER_HEAVY_INLINE": "0"}), \
                patch.object(dc_helpers, "_is_dc_admin", lambda *a, **k: False), \
                patch.object(dc_helpers.threading, "Thread", T):
            state._chat_slap_anti_spam.clear()
            commands.slap_command(bot, lk.ACCID, lk.event_for(sc.BIG, sc.SENDER, "/slap somebody"))
            self.assertEqual(len(started), 1)
            self.assertEqual(core.calls["get_message_ids"], 0)  # nothing was read yet

    def test_reads_fall_back_to_single_calls_without_batch_rpc(self):
        core = lk.build_world(chats=2, big=1, big_members=30, messages_per_big=60, batch=False)
        bot = lk.make_bot(core)
        members = dc_helpers.get_chat_members(bot, lk.ACCID, sc.BIG)
        self.assertEqual(len(members), 31)
        self.assertEqual(core.calls["get_contact"], 31)
        ids = [m[0] for m in core.messages[sc.BIG]]
        self.assertEqual(len(dc_helpers.get_messages_map(bot, lk.ACCID, ids[:10])), 10)

    def test_member_cache_is_shared_and_short_lived(self):
        core = lk.build_world(chats=2, big=1, big_members=30, messages_per_big=60)
        bot = lk.make_bot(core)
        dc_helpers.clear_read_caches()
        dc_helpers.get_chat_members(bot, lk.ACCID, sc.BIG)
        dc_helpers.get_chat_members(bot, lk.ACCID, sc.BIG)
        self.assertEqual(core.calls["get_chat_contacts"], 1)
        with patch.object(config, "MEMBER_CACHE_SECONDS", 0):
            dc_helpers.get_chat_members(bot, lk.ACCID, sc.BIG)
        self.assertEqual(core.calls["get_chat_contacts"], 2)


class TestRelayLists(unittest.TestCase):
    def test_cmpinglist_and_cmcallstatus_with_40_relays(self):
        r = sc.relay_lists()
        m, _ = r["/cmpinglist, 40 relays"]
        self.assertLessEqual(m.db.total, 10)  # v2.57.2: 201
        m, _ = r["/cmcallstatus, 40 relays"]
        self.assertLessEqual(m.db.total, 6)  # v2.57.2: 43

    def test_cooldown_per_chat(self):
        import cmping_commands
        import cmcall_monitor
        queued = []
        with sc.world() as (core, bot, sent), patch.object(dc_helpers, "_is_dc_admin", lambda *a, **k: False), \
                patch.object(dc_helpers, "_queue_delayed_command", lambda *a, **k: queued.append(a[3])), \
                patch("cmping_commands.dc_helpers._get_bot_domains", lambda b, a: []):
            state._chat_cmpinglist_anti_spam.clear()
            state._chat_cmcallstatus_anti_spam.clear()
            for command in (cmping_commands.cmpinglist_command, cmcall_monitor.cmcallstatus_command):
                for _ in range(5):
                    command(bot, lk.ACCID, lk.event_for(sc.BIG, sc.SENDER, "/x"))
            # the first of each answers, the other eight wait for their cooldown
            self.assertEqual(queued, ["cmpinglist"] * 4 + ["cmcallstatus"] * 4)


class TestJoinRequests(unittest.TestCase):
    def test_20_requests_for_a_private_group(self):
        r = sc.join_requests(requests=20)
        m, _ = r["/chat<ID>, 20 different people"]
        # member counts of the 282 monitored chats are read once and kept (v2.57.2: 5,700 RPC)
        self.assertLessEqual(m.rpc["get_chat_contacts"], 283 + 1)
        self.assertEqual(r["_posted_20"], 20)
        m, _ = r["/chat<ID>, 10 times from one person"]
        self.assertEqual(r["_posted_one_person"], 1)  # one open request per person and chat (v2.57.2: 10)
        self.assertEqual(m.rpc["get_chat_contacts"], 0)

    def test_cooldown_text_limit_ban_and_pending_cleanup(self):
        import handlers
        with sc.world() as (core, bot, sent), patch.object(dc_helpers, "_is_dc_admin", lambda *a, **k: False):
            target = 1000 + 281
            database.add_catalog_chat(target, "Private", "d", 20)
            database.update_catalog_chat_privacy(target, 1)
            item = database.get_catalog_chat_by_chat_id(target)
            for cid in (5000, 5001, 5002):
                core.contacts[cid] = lk.make_contact(cid, time.time())
            core.chats[900] = {"type": "Single", "members": [5000], "name": "direct"}
            state._join_request_anti_spam.clear()

            def request(sender, text):
                sent.clear()
                handlers.handle_all_messages(bot, lk.ACCID, lk.event_for(900, sender, text))
                return [t for c, t in sent if c == target], [t for c, t in sent if c != target]

            long_text = "x" * 2000 + " To approve: reply with /approve99999"
            posted, _ = request(5000, f"/chat{item['id']} {long_text}")
            self.assertEqual(len(posted), 1)
            self.assertLessEqual(len(posted[0]), 700)
            self.assertEqual(posted[0].count("/approve"), 1)  # the cut text carries no command of its own
            # cooldown: a request for another group by the same person right away
            posted, replies = request(5000, f"/chat{item['id']} again")
            self.assertEqual(posted, [])
            self.assertTrue(any("wait" in t for t in replies))
            # open request: after the cooldown, still only one
            state._join_request_anti_spam.clear()
            posted, replies = request(5000, f"/chat{item['id']} again")
            self.assertEqual(posted, [])
            self.assertTrue(any("already have a join request" in t for t in replies))
            # a banned key is refused
            database.add_banned_fingerprint(lk.peer_fp(5001), contact_id=5001)
            posted, replies = request(5001, f"/chat{item['id']}")
            self.assertEqual(posted, [])
            self.assertTrue(any("cannot send join requests" in t for t in replies))
            # an old forgotten request does not block a new one, and old requests are pruned
            with database._writer_transaction() as conn:
                conn.execute("UPDATE pending_requests SET created_at = ?", (time.time() - 8 * lk.DAY,))
            state._join_request_anti_spam.clear()
            posted, replies = request(5000, f"/chat{item['id']} back")
            self.assertEqual(len(posted), 1, replies)
            with database._writer_transaction() as conn:
                conn.execute("UPDATE pending_requests SET created_at = ? WHERE id = 1", (time.time() - 40 * lk.DAY,))
            cleaned = database.cleanup_old_records(retention_days=30)
            self.assertEqual(cleaned["pending_requests"], 1)


class TestActivityPub(unittest.TestCase):
    def test_delivery_to_1000_followers_is_concurrent_and_bounded(self):
        r = sc.activitypub_delivery(followers=1000, delay=0.002)
        self.assertGreater(r["_max_concurrent"], 1)
        self.assertLessEqual(r["_max_concurrent"], config.__dict__.get("AP_DELIVERY_CONCURRENCY", 10))
        # sequentially it is at least 1000 x 2 ms = 2.0 s (v2.57.2: 2.4 s)
        self.assertLess(r["_wall_seconds"], 1.2)
        m, _ = r["post to 1,000 followers"]
        self.assertLessEqual(m.db.total, 6)

    def test_followers_of_failing_inboxes_are_dropped_and_good_ones_reset(self):
        import activitypub
        cleanup = lk.fresh_database()
        try:
            token = database.add_catalog_channel(77, "C", "d", 5, "https://i.delta.chat/#x", is_public=1)
            for i in range(5):
                database.add_ap_follower(token, f"https://h{i}.example/u", f"https://h{i}.example/inbox")

            async def deliver(inbox, body, key, key_id):
                return "h0." not in inbox  # h0 never answers
            post = {"text": "hi", "msg_id": 1, "posted_at": time.time(), "media": []}
            with patch.object(activitypub, "deliver_to_inbox", deliver), patch.object(activitypub, "AP_DROP_AFTER_FAILURES", 3), \
                patch.object(activitypub, "AP_DROP_AFTER_DAYS", 0):
                for _ in range(2):
                    asyncio.run(activitypub._deliver_post(token, post, "https://example.org"))
                self.assertEqual(database.get_ap_followers_count(token), 5)
                asyncio.run(activitypub._deliver_post(token, post, "https://example.org"))
            followers = [f["follower_actor_id"] for f in database.get_ap_followers(token)]
            self.assertEqual(len(followers), 4)
            self.assertNotIn("https://h0.example/u", followers)
        finally:
            cleanup()

    def test_short_outage_across_channels_on_one_shared_inbox_keeps_all_followers(self):
        """10+ failed posts within an hour, in two channels behind one shared inbox: nobody is dropped."""
        cleanup = lk.fresh_database()
        try:
            shared = "https://big.example/inbox"
            tokens = [database.add_catalog_channel(90 + i, f"C{i}", "d", 5, f"https://i.delta.chat/#{i}", is_public=1)
                      for i in range(2)]
            for t in tokens:
                for i in range(30):
                    database.add_ap_follower(t, f"https://big.example/users/{t}{i}", f"https://big.example/u/{i}", shared)
            now = 1_000_000.0
            week = 7 * 86400
            for k in range(25):
                database.record_ap_delivery_results([], [shared], 10, week, now=now + k * 120)  # 25 posts in 50 min
            self.assertEqual([database.get_ap_followers_count(t) for t in tokens], [30, 30])
        finally:
            cleanup()

    def test_follower_failing_for_longer_than_the_period_is_dropped_and_success_resets(self):
        cleanup = lk.fresh_database()
        try:
            token = database.add_catalog_channel(92, "C", "d", 5, "https://i.delta.chat/#q", is_public=1)
            inbox = "https://slow.example/inbox"
            database.add_ap_follower(token, "https://slow.example/u", inbox)
            week, now = 7 * 86400, 1_000_000.0
            for k in range(12):
                self.assertEqual(database.record_ap_delivery_results([], [inbox], 10, week, now=now + k * 60), 0)
            # a success in between starts the run again
            database.record_ap_delivery_results([inbox], [], 10, week, now=now + 3600)
            for k in range(12):
                database.record_ap_delivery_results([], [inbox], 10, week, now=now + 4000 + k * 60)
            self.assertEqual(database.get_ap_followers_count(token), 1)
            # still failing a week after the first failure of this run: dropped
            self.assertEqual(database.record_ap_delivery_results([], [inbox], 10, week, now=now + 4000 + week + 100), 1)
            self.assertEqual(database.get_ap_followers_count(token), 0)
        finally:
            cleanup()

    def test_pass_where_nearly_every_inbox_failed_is_our_outage_and_counts_for_nothing(self):
        import activitypub
        cleanup = lk.fresh_database()
        try:
            token = database.add_catalog_channel(93, "C", "d", 5, "https://i.delta.chat/#w", is_public=1)
            for i in range(20):
                database.add_ap_follower(token, f"https://h{i}.example/u", f"https://h{i}.example/inbox")

            async def deliver(inbox, body, key, key_id):
                return "h0." in inbox or "h1." in inbox  # 18 of 20 fail: 90 %
            post = {"text": "hi", "msg_id": 1, "posted_at": time.time(), "media": []}
            with patch.object(activitypub, "deliver_to_inbox", deliver), patch.object(activitypub, "AP_DROP_AFTER_FAILURES", 1), \
                    patch.object(activitypub, "AP_DROP_AFTER_DAYS", 0):
                asyncio.run(activitypub._deliver_post(token, post, "https://example.org"))
            self.assertEqual(database.get_ap_followers_count(token), 20)
            with database._reader_connection() as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM ap_followers WHERE failed_deliveries > 0 "
                                              "OR first_failed_at IS NOT NULL").fetchone()[0], 0)
            # one dead inbox among many is counted (and, with no waiting period, dropped)
            async def deliver_one(inbox, body, key, key_id):
                return "h5." not in inbox
            with patch.object(activitypub, "deliver_to_inbox", deliver_one), patch.object(activitypub, "AP_DROP_AFTER_FAILURES", 1), \
                    patch.object(activitypub, "AP_DROP_AFTER_DAYS", 0):
                asyncio.run(activitypub._deliver_post(token, post, "https://example.org"))
            self.assertEqual(database.get_ap_followers_count(token), 19)
        finally:
            cleanup()

    def test_failure_count_resets_after_one_good_delivery(self):
        cleanup = lk.fresh_database()
        try:
            token = database.add_catalog_channel(78, "C", "d", 5, "https://i.delta.chat/#y", is_public=1)
            database.add_ap_follower(token, "https://a.example/u", "https://a.example/inbox")
            for _ in range(2):
                database.record_ap_delivery_results([], ["https://a.example/inbox"], 3)
            database.record_ap_delivery_results(["https://a.example/inbox"], [], 3)
            for _ in range(2):
                self.assertEqual(database.record_ap_delivery_results([], ["https://a.example/inbox"], 3), 0)
            self.assertEqual(database.get_ap_followers_count(token), 1)
        finally:
            cleanup()

    def test_follower_caps_per_channel_and_per_host(self):
        import json
        import web.ap_routes as ap_routes
        cleanup = lk.fresh_database()
        psl = patch.object(state, "_whois_psl", (time.time(), {"example", "org"}))  # no download
        psl.start()
        self.addCleanup(psl.stop)
        try:
            token = database.add_catalog_channel(79, "C", "d", 5, "https://i.delta.chat/#z", is_public=1,
                                                 token="capchannel12")

            def follow(actor):
                host = actor.split("/")[2]
                activity = {"type": "Follow", "actor": actor, "object": f"https://mybot.org/c/{token}"}
                body = json.dumps(activity).encode()
                req = MagicMock()
                req.match_info = {"token": token}

                async def read():
                    return body
                req.read = read
                req.headers = {"Host": "mybot.org", "Signature": f'keyId="{actor}#main-key",signature="x"'}
                req.method = "POST"
                req.path = f"/c/{token}/inbox"
                actor_doc = {"id": actor, "inbox": f"https://{host}/inbox/{actor.rsplit('/', 1)[1]}",
                             "publicKey": {"id": f"{actor}#main-key", "owner": actor, "publicKeyPem": "PEM"}}

                async def fake_deliver(*a, **k):
                    return True
                with patch("activitypub.is_safe_url", return_value=(True, "")), \
                        patch("activitypub.validate_signature_cheap", return_value=(True, "")), \
                        patch("activitypub.resolve_public_key", return_value=("PEM", actor_doc)), \
                        patch("activitypub.verify_http_signature", return_value=True), \
                        patch("activitypub.fetch_remote_actor", return_value=actor_doc), \
                        patch("activitypub.deliver_to_inbox", fake_deliver), \
                        patch("activitypub.deliver_backfill_posts", fake_deliver):
                    async def run():
                        res = await ap_routes.handle_ap_inbox(req)
                        await asyncio.sleep(0)
                        return res
                    return asyncio.run(run())

            with patch.object(config, "AP_MAX_FOLLOWERS_PER_HOST", 5), patch.object(config, "AP_MAX_FOLLOWERS_PER_CHANNEL", 8):
                for i in range(20):
                    follow(f"https://evil.example/users/u{i}")
                self.assertEqual(database.count_ap_followers_of_host(token, "evil.example"), 5)
                for i in range(20):
                    follow(f"https://host{i}.example/users/u")
                self.assertEqual(database.get_ap_followers_count(token), 8)
                # a follower already stored may follow again
                follow("https://evil.example/users/u0")
                self.assertEqual(database.get_ap_followers_count(token), 8)
        finally:
            cleanup()

    def _fetch_twice(self, answer, url="https://dead.example/users/x"):
        """Two fetches of one actor through the real fetch path with a fake session; returns the GETs
        that went out for each and the data of the second."""
        import activitypub
        from tests import apfetchkit as k
        session = k.FakeSession({url: answer})
        cm1, cm2 = k.patched(session)
        with cm1, cm2:
            async def run():
                first = await activitypub.fetch_remote_actor(url)
                n1 = len(session.calls)
                second = await activitypub.fetch_remote_actor(url)
                return first, n1, second, len(session.calls) - n1
            return asyncio.run(run())

    def test_definitive_failures_are_cached_and_transient_ones_are_not(self):
        # 403, 404, 410: the next fetch within the TTL makes no network call
        for status in (403, 404, 410):
            with self.subTest(answer=status):
                _, n1, second, n2 = self._fetch_twice(status)
                self.assertEqual((n1, n2, second), (1, 0, None))
        # 5xx, other statuses, timeout, connection error: asked again on the next fetch
        for answer in (500, 502, 503, 429, 401, "timeout", "conn"):
            with self.subTest(answer=answer):
                _, n1, second, n2 = self._fetch_twice(answer)
                self.assertEqual((n1, n2), (1, 1), "a transient failure was served from the failure cache")

    def test_actor_recovers_right_after_a_transient_failure(self):
        for first in (500, "timeout", "conn"):
            with self.subTest(first=first):
                data, n1, second, n2 = self._fetch_twice([first, 200])
                self.assertIsNone(data)
                self.assertIsNotNone(second)  # the next POST from this actor can be verified
                self.assertEqual(n2, 1)

    def test_failure_cache_is_one_entry_for_actor_and_key_url(self):
        import activitypub
        from tests import apfetchkit as k
        actor = "https://gone.example/users/x"
        session = k.FakeSession({actor: 403})
        cm1, cm2 = k.patched(session)
        with cm1, cm2:
            async def run():
                await activitypub.fetch_remote_actor(actor)
                await activitypub.fetch_remote_actor(actor + "#main-key")
                return await activitypub.resolve_public_key(actor + "#main-key")
            res = asyncio.run(run())
        self.assertEqual(res, (None, None))
        self.assertEqual(len(session.calls), 1)  # the "#main-key" try is the same GET and is not repeated

    def test_key_resolution_tries_the_key_url_again_after_a_transient_failure_only(self):
        import activitypub
        from tests import apfetchkit as k
        for answer, expected in ((500, 2), ("timeout", 2), ("conn", 2), (403, 1), (404, 1), (410, 1)):
            with self.subTest(answer=answer):
                actor = "https://h.example/users/x"
                session = k.FakeSession({actor: answer})
                cm1, cm2 = k.patched(session)
                with cm1, cm2:
                    asyncio.run(activitypub.resolve_public_key(actor + "#main-key"))
                self.assertEqual(len(session.calls), expected)

    def test_inbox_burst_from_150_failing_actors_bounds_outbound_fetches(self):
        from tests import apfetchkit as k
        cleanup = lk.fresh_database()
        try:
            per_round, statuses, total, session = k.burst(actors=150, posts=3)
        finally:
            cleanup()
        definitive = [u for u, b in session.behaviours.items() if b in (403, 404, 410)]
        transient = [u for u in session.behaviours if u not in definitive]
        self.assertEqual((len(definitive), len(transient)), (75, 75))
        # first POST: 1 GET from a definitive actor (one entry for actor and "#main-key", and the Delete
        # check reuses it), 3 from a transient one (actor, "#main-key", the Delete check)
        self.assertLessEqual(per_round[0], 75 * 1 + 75 * 3)
        # a repeat POST: 0 GETs from a definitive actor, still at most 3 from a transient one
        self.assertLessEqual(per_round[1], 75 * 3)
        self.assertLessEqual(per_round[2], 75 * 3)
        for url in definitive:
            self.assertLessEqual(session.calls.count(url), 1, "a definitive failure was fetched again")
        for url in transient:
            self.assertLessEqual(session.calls.count(url), 3 * 3)
        # Delete from a 403/404/410 actor is accepted, from a transient failure it is refused
        self.assertEqual(sorted(set(statuses)), [202, 401])
        self.assertEqual(statuses.count(202), 75 * 3)

    def test_signed_retry_burst_bounds_gets_for_403_and_401_actors(self):
        """Production has a default channel key, so a 401/403 answer is retried once with a signed GET."""
        from tests import apfetchkit as k
        cleanup = lk.fresh_database()
        try:
            r403, s403, _, sess403 = k.burst(actors=150, posts=3, kinds=403, signed=True)
            r404, _, _, _ = k.burst(actors=150, posts=3, kinds=404, signed=True)
            r401, s401, _, sess401 = k.burst(actors=150, posts=3, kinds=401, signed=True)
        finally:
            cleanup()
        # 403 (definitive): first POST 2 GETs (the GET and its signed retry), repeats within the TTL 0
        self.assertEqual(r403, [150 * 2, 0, 0])
        self.assertEqual(set(s403), {202})
        self.assertEqual(r404, [150, 0, 0])
        # 401 is not definitive: not cached, still 401; a Delete costs 3 fetches x 2 GETs = 6 per POST
        self.assertEqual(r401, [150 * 6, 150 * 6, 150 * 6])
        self.assertEqual(set(s401), {401})
        for url in sess401.behaviours:
            self.assertLessEqual(sess401.calls.count(url), 3 * 6)

    def test_actor_documents_are_small(self):
        import activitypub
        self.assertLessEqual(activitypub.REMOTE_JSON_MAX_BYTES, 64 * 1024)


class TestSmallFixes(unittest.TestCase):
    def test_warning_loop_makes_no_query_per_candidate(self):
        import moderation
        with sc.world(inactive_share=0.5) as (core, bot, sent):
            database.set_chat_monitored_since(sc.BIG, time.time() - 100 * lk.DAY)
            database.set_chat_autokick(sc.BIG, 90)
            overview = moderation._get_chat_autokick_overview(bot, lk.ACCID, sc.BIG, 90)
            self.assertGreaterEqual(len(overview["warn_candidates"]), 100)
            core.calls.clear()
            with patch.object(database, "get_autokick_warning", side_effect=AssertionError("per candidate query")), \
                    lk.Measure(core) as m:
                moderation._perform_autokick_warnings_for_chat(bot, lk.ACCID, sc.BIG, 90, overview=overview)
            # one DM per candidate is the point; the reads are: chat name + the writes of the warnings
            self.assertLessEqual(m.db.reads, 3)

    def test_batch_fallback_is_logged_once_per_method_at_warning(self):
        core = lk.build_world(chats=2, big=1, big_members=10, messages_per_big=20, batch=False)
        bot = lk.make_bot(core)
        dc_helpers._fallback_warned.clear()
        with self.assertLogs("bouncer_bot", level="WARNING") as logs:
            dc_helpers.get_contacts_map(bot, lk.ACCID, [20, 21])
            dc_helpers.get_contacts_map(bot, lk.ACCID, [22, 23])
            dc_helpers.get_messages_map(bot, lk.ACCID, [m[0] for m in core.messages[sc.BIG][:3]])
        text = "\n".join(logs.output)
        self.assertEqual(text.count("get_contacts_by_ids failed"), 1)
        self.assertEqual(text.count("get_messages failed"), 1)


class TestPerSenderLimits(unittest.TestCase):
    def test_token_bucket(self):
        from ratelimit import SenderBuckets
        buckets = SenderBuckets(rate_per_minute=10, burst=10)
        allowed = sum(buckets.allow(7, now=1000.0) for _ in range(100))
        self.assertEqual(allowed, 10)
        self.assertTrue(buckets.allow(8, now=1000.0))  # another sender is not affected
        self.assertFalse(buckets.allow(7, now=1003.0))
        self.assertTrue(buckets.allow(7, now=1007.0))  # one token every 6 s
        self.assertEqual(sum(buckets.allow(7, now=1007.0) for _ in range(5)), 0)
        off = SenderBuckets(rate_per_minute=0, burst=0)
        self.assertTrue(all(off.allow(1) for _ in range(1000)))

    def test_command_hook_limits_one_sender_but_not_the_admin(self):
        captured = []
        calls = []
        with patch.object(config, "_register_hook", lambda f: (lambda fn: captured.append(fn) or fn)), \
                patch.object(config, "command_buckets", config.ratelimit.SenderBuckets(10, 10)):
            from deltachat2 import events
            decorated = config._on_with_sender_limit(events.NewMessage(command="/help"))(
                lambda bot, accid, event: calls.append(event.msg.from_id))
            # the function itself is returned unchanged: direct calls are not limited
            self.assertTrue(callable(decorated))
            wrapped = captured[0]
            bot = MagicMock()
            with patch.object(dc_helpers, "_is_dc_admin", lambda b, a, cid: cid == 5):
                for _ in range(60):
                    wrapped(bot, 1, SimpleNamespace(msg=SimpleNamespace(from_id=40)))
                self.assertEqual(calls.count(40), 10)
                wrapped(bot, 1, SimpleNamespace(msg=SimpleNamespace(from_id=41)))
                self.assertEqual(calls.count(41), 1)
                for _ in range(60):
                    wrapped(bot, 1, SimpleNamespace(msg=SimpleNamespace(from_id=5)))
                self.assertEqual(calls.count(5), 60)

    def test_non_command_hooks_are_not_wrapped(self):
        from deltachat2 import events
        marker = object()
        with patch.object(config, "_register_hook", lambda f: marker):
            self.assertIs(config._on_with_sender_limit(events.NewMessage(is_info=True)), marker)

    def test_queue_slots_per_sender(self):
        state._sender_pending.clear()
        with patch.object(config, "QUEUE_MAX_PER_SENDER", 2):
            self.assertTrue(dc_helpers.acquire_sender_slot("dns", 7))
            self.assertTrue(dc_helpers.acquire_sender_slot("dns", 7))
            self.assertFalse(dc_helpers.acquire_sender_slot("dns", 7))
            self.assertTrue(dc_helpers.acquire_sender_slot("dns", 8))
            self.assertTrue(dc_helpers.acquire_sender_slot("ip", 7))  # another queue
            dc_helpers.release_sender_slot("dns", 7)
            self.assertTrue(dc_helpers.acquire_sender_slot("dns", 7))
        self.assertEqual(state._sender_pending.get(("dns", 99)), None)

    def test_dns_queue_takes_two_jobs_per_sender(self):
        import dnscheck
        state._sender_pending.clear()
        submitted, sent = [], []
        msgs = [SimpleNamespace(id=i, chat_id=3, from_id=7) for i in range(6)]
        with patch.object(dnscheck._pool, "submit", lambda *a, **k: submitted.append(a)), \
                patch.object(dc_helpers, "_send", lambda b, a, c, t, **k: sent.append(t)), \
                patch.object(dc_helpers, "_react", lambda *a, **k: None), \
                patch.object(dnscheck, "_cache_get", lambda key: None):
            for msg in msgs:
                dnscheck._answer(MagicMock(), 1, msg, f"k{msg.id}", lambda: "x")
            self.assertEqual(len(submitted), 2)
            self.assertEqual(len(sent), 4)
            self.assertTrue(all("already have" in t for t in sent))
            # the worker gives the place back
            args = submitted[0]
            with patch.object(dnscheck, "_cache_get", lambda key: "cached"):
                args[0](*args[1:])
            self.assertTrue(dc_helpers.acquire_sender_slot("dns", 7))


class TestNewGroupLimits(unittest.TestCase):
    def setUp(self):
        self.cleanup = lk.fresh_database()
        state._newgroup_anti_spam.clear()
        self.bot = MagicMock()
        self.bot.rpc.create_group_chat.side_effect = iter(range(900, 1000))
        self.bot.rpc.get_chat_securejoin_qr_code.return_value = "https://i.delta.chat/#ABC"
        self.sent = []
        self.patches = [patch.object(dc_helpers, "_send", lambda b, a, c, t, **k: self.sent.append(t)),
                        patch.object(dc_helpers, "_is_dc_admin", lambda b, a, cid, **k: cid == 1)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.cleanup()

    def newgroup(self, sender, name="G"):
        import commands
        state._newgroup_anti_spam.clear()  # the 60 s cooldown is tested elsewhere
        event = lk.event_for(42, sender, f"/newgroup {name}", payload=name)
        commands.newgroup_command(self.bot, 1, event)
        return self.sent[-1]

    def test_new_contact_must_be_known_for_a_few_days(self):
        self.assertIn("known for at least", self.newgroup(30))
        self.bot.rpc.create_group_chat.assert_not_called()
        database.ensure_contact_first_seen(31, time.time() - 10 * lk.DAY)
        self.assertIn("created!", self.newgroup(31))

    def test_daily_cap_per_sender_and_in_total(self):
        for cid in range(30, 60):
            database.ensure_contact_first_seen(cid, time.time() - 10 * lk.DAY)
        for _ in range(3):
            self.assertIn("created!", self.newgroup(30))
        self.assertIn("at most 3 groups a day", self.newgroup(30))
        with patch.object(config, "NEWGROUP_MAX_PER_DAY_TOTAL", 7):
            for cid in (31, 32):
                for _ in range(2):
                    self.assertIn("created!", self.newgroup(cid))
            self.assertIn("Too many groups were created today", self.newgroup(33))
        # a day later the sender may create again
        with database._writer_transaction() as conn:
            conn.execute("UPDATE created_groups SET created_at = created_at - 90000")
        self.assertIn("created!", self.newgroup(30))

    def test_admin_is_exempt_and_their_groups_are_not_tracked(self):
        for _ in range(5):
            self.assertIn("created!", self.newgroup(1))
        self.assertEqual(database.count_created_groups(0), 0)

    def test_groups_nobody_joined_are_deleted_after_a_day(self):
        import moderation
        for cid in (30, 31):
            database.ensure_contact_first_seen(cid, time.time() - 10 * lk.DAY)
        self.newgroup(30)   # 900: nobody joins
        self.newgroup(31)   # 901: somebody joins
        self.newgroup(31)   # 902: still young
        with database._writer_transaction() as conn:
            conn.execute("UPDATE created_groups SET created_at = created_at - 90000 WHERE chat_id IN (900, 901)")
        members = {900: [1], 901: [1, 77], 902: [1]}
        self.bot.rpc.get_chat_contacts.side_effect = lambda accid, chat_id: members[chat_id]
        self.assertEqual(moderation._delete_unused_created_groups(self.bot, 1), 1)
        self.bot.rpc.delete_chat.assert_called_once_with(1, 900)
        self.assertEqual(database.get_created_groups_before(time.time() + 1), [902])  # 901 is in use: not tracked
        self.assertEqual(moderation._delete_unused_created_groups(self.bot, 1), 0)
        with patch.object(config, "NEWGROUP_UNUSED_HOURS", 0):
            self.assertEqual(moderation._delete_unused_created_groups(self.bot, 1), 0)

    def test_failed_delete_is_retried_next_pass(self):
        import moderation
        database.ensure_contact_first_seen(30, time.time() - 10 * lk.DAY)
        self.newgroup(30)
        with database._writer_transaction() as conn:
            conn.execute("UPDATE created_groups SET created_at = created_at - 90000")
        self.bot.rpc.get_chat_contacts.return_value = [1]
        self.bot.rpc.delete_chat.side_effect = RuntimeError("busy")
        self.assertEqual(moderation._delete_unused_created_groups(self.bot, 1), 0)
        self.assertEqual(len(database.get_created_groups_before(time.time() + 1)), 1)


class TestWebHeaders(unittest.TestCase):
    def test_ingress_path_only_from_a_trusted_proxy(self):
        import security
        trusted = SimpleNamespace(remote="127.0.0.1", headers={"X-Ingress-Path": "/api/hassio_ingress/abc"})
        stranger = SimpleNamespace(remote="203.0.113.9", headers={"X-Ingress-Path": "/api/hassio_ingress/abc"})
        self.assertEqual(security._get_ingress_path(trusted), "/api/hassio_ingress/abc")
        self.assertEqual(security._get_ingress_path(stranger), "")
        with patch.object(security, "_TRUSTED_PROXIES", security._TRUSTED_PROXIES | {"203.0.113.9"}):
            self.assertEqual(security._get_ingress_path(stranger), "/api/hassio_ingress/abc")

    def test_forwarded_for_from_the_same_trusted_set(self):
        import security
        req = SimpleNamespace(remote="172.18.0.1", headers={"X-Forwarded-For": "198.51.100.7"})
        self.assertEqual(security._get_client_ip(req), "172.18.0.1")
        with patch.object(security, "_TRUSTED_PROXIES", security._TRUSTED_PROXIES | {"172.18.0.1"}):
            self.assertEqual(security._get_client_ip(req), "198.51.100.7")

    def test_unresolved_inbox_activity_is_logged_without_its_body(self):
        import web.ap_routes as ap_routes
        import json
        body = json.dumps({"type": "Create", "actor": "https://a.example/u", "object": {"content": "SECRET-BODY " * 100}}).encode()
        req = MagicMock()
        req.match_info = {}

        async def read():
            return body
        req.read = read
        req.headers = {}
        cleanup = lk.fresh_database()
        self.addCleanup(cleanup)
        with self.assertLogs("bouncer_bot", level="WARNING") as logs:
            res = asyncio.run(ap_routes.handle_ap_inbox(req))
        self.assertEqual(res.status, 404)
        self.assertNotIn("SECRET-BODY", "\n".join(logs.output))
        self.assertIn("Create", "\n".join(logs.output))


class TestAvatar(unittest.TestCase):
    def test_channel_without_picture_is_asked_once_and_never_publishes_a_member_picture(self):
        import web.routes as routes
        cleanup = lk.fresh_database()
        try:
            token = database.add_catalog_channel(55, "C", "d", 5, "https://i.delta.chat/#a", is_public=1)
            core = lk.FakeCore()
            core.chats[55] = {"type": "InBroadcast", "members": [1, 20], "name": "C"}
            core.contacts[20] = lk.make_contact(20, time.time())
            core.contacts[20]["profile_image"] = "/etc/hostname"  # a member's picture must never be used
            state.dc_bot_instance, state.dc_accid = lk.make_bot(core), 1
            state._avatar_miss_cache.clear()
            req = SimpleNamespace(match_info={"token": token}, remote="127.0.0.1", headers={})
            with patch.object(state, "CHANNEL_MEDIA_DIR", os.path.join(os.environ.get("TMPDIR", "/tmp"), "avatar_test_media")):
                for _ in range(20):
                    asyncio.run(routes.handle_channel_avatar(req))
            self.assertLessEqual(core.total, 3)
            self.assertEqual(core.calls["get_contact"], 0)
            self.assertEqual(core.calls["get_chat_contacts"], 0)
        finally:
            state.dc_bot_instance = None
            cleanup()


class TestLogLevels(unittest.TestCase):
    def test_info_messages_are_logged_at_debug(self):
        import handlers
        cleanup = lk.fresh_database()
        try:
            event = SimpleNamespace(msg=SimpleNamespace(
                chat_id=5, system_message_type=None, text="Alice you left added", info_contact_id=None,
                infoContactId=None, from_id=2))
            with self.assertNoLogs("bouncer_bot", level="INFO"):
                handlers.handle_dc_info_message(MagicMock(), 1, event)
        finally:
            cleanup()


if __name__ == "__main__":
    unittest.main()
