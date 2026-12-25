"""Group commands, catalog entries, the web and ActivityPub layer and deployment, as changed in 2.61.0."""
import asyncio
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import activitypub
import calls
import catalog_review
import channels
import cmping
import commands
import config
import database
import dc_helpers
import dnscheck
import handlers
import image_limits
import meet
import security
import state
from tests import apfetchkit as apk
from tests import loadkit as lk
from web import ap_routes

ROOT = Path(__file__).resolve().parents[1]
GROUP, DIRECT = 1000, 900
MEMBER, OUTSIDER, OTHER = 21, 5000, 22


def fresh_database(case):
    """lk.fresh_database(), with DB_PATH put back afterwards for the test modules that follow."""
    case.addCleanup(setattr, database, "DB_PATH", database.DB_PATH)  # runs last
    case.addCleanup(lk.fresh_database())


class Base(unittest.TestCase):
    """A fake core with one group of 20, one private chat, and a fresh database."""

    members = 20

    def setUp(self):
        fresh_database(self)
        database.set_admin_fingerprint(lk.ADMIN_FP)
        now = time.time()
        self.core = lk.FakeCore()
        ids = list(range(20, 20 + self.members))
        for cid in ids + [OUTSIDER, OUTSIDER + 1, OUTSIDER + 2]:
            self.core.contacts[cid] = lk.make_contact(cid, now)
        self.core.chats[GROUP] = {"type": "Group", "members": [1] + ids, "name": "Group"}
        self.core.chats[DIRECT] = {"type": "Single", "members": [MEMBER], "name": "direct"}
        database.ensure_contacts_first_seen_batch(list(self.core.contacts), now - 400 * lk.DAY)
        self.bot = lk.make_bot(self.core)
        sends = lk.quiet_sends()
        self.sent = sends.__enter__()
        self.addCleanup(sends.__exit__, None, None, None)
        for name in dir(state):
            if name.endswith("_anti_spam") and isinstance(getattr(state, name), dict):
                getattr(state, name).clear()
        for buckets in (config.command_buckets, getattr(state, "_away_pair_buckets", None),
                        getattr(state, "_away_recipient_buckets", None), getattr(state, "_report_buckets", None)):
            if buckets is not None:  # absent before 2.61.0
                buckets._buckets.clear()

    def patch(self, obj, name, *args, **kwargs):
        p = patch.object(obj, name, *args, **kwargs)
        value = p.start()
        self.addCleanup(p.stop)
        return value

    def texts(self, chat_id=None):
        return [t for c, t in self.sent if chat_id is None or c == chat_id]

    def say(self, chat_id, sender, text, **msg_attrs):
        event = lk.event_for(chat_id, sender, text)
        for key, value in msg_attrs.items():
            setattr(event.msg, key, value)
        handlers.handle_all_messages(self.bot, lk.ACCID, event)


class TestGroupCommands(Base):
    def _request(self):
        database.add_catalog_chat(GROUP, "Private", "d", 20)
        database.update_catalog_chat_privacy(GROUP, 1)
        request_id, _ = database.add_pending_request_once(1, GROUP, OUTSIDER, "stranger", "", 3600)
        return request_id

    def test_only_a_current_member_decides_a_join_request(self):
        request_id = self._request()
        for command in (f"/approve{request_id}", f"/decline{request_id} no"):
            self.say(GROUP, OUTSIDER, command)
        self.assertEqual(database.get_pending_request(request_id)["approved"], 0)
        self.assertEqual(self.texts(), [])
        self.say(GROUP, MEMBER, f"/approve{request_id}")
        self.assertEqual(database.get_pending_request(request_id)["approved"], 1)

    def test_a_name_that_is_not_the_senders_own_is_not_a_member(self):
        request_id = self._request()
        self.say(GROUP, MEMBER, f"/approve{request_id}", override_sender_name="Somebody")
        self.assertEqual(database.get_pending_request(request_id)["approved"], 0)

    def test_command_filters_need_membership_in_a_group_only(self):
        event = lambda chat, sender: lk.event_for(chat, sender, "/me waves")
        self.assertFalse(config._command_allowed(self.bot, lk.ACCID, event(GROUP, OUTSIDER)))
        self.assertTrue(config._command_allowed(self.bot, lk.ACCID, event(GROUP, MEMBER)))
        self.assertTrue(config._command_allowed(self.bot, lk.ACCID, event(DIRECT, OUTSIDER)))

    def test_commands_with_an_id_are_inside_the_per_sender_limit(self):
        for i in range(40):
            self.say(DIRECT, OUTSIDER, "/chat12345")
        self.assertEqual(len(self.texts()), int(config.COMMAND_BURST))

    def test_the_limit_is_counted_by_key_not_contact(self):
        self.patch(dc_helpers, "_get_contact_fingerprint", lambda *a, **k: "A" * 40)
        for i in range(30):
            self.say(DIRECT, OUTSIDER + i % 3, "/chat12345")
        self.assertEqual(len(self.texts()), int(config.COMMAND_BURST))

    def test_contact_card_does_not_wait_for_the_outbox(self):
        jobs = []

        def submit(fn, **kwargs):
            future = MagicMock()
            jobs.append((fn, kwargs, future))
            return future

        self.core.make_vcard = lambda accid, ids: "BEGIN:VCARD\nEND:VCARD\n"
        self.patch(dc_helpers.outbox, "submit", submit)
        with patch.object(dc_helpers, "queue_msg", side_effect=AssertionError("waited for the send")):
            self.say(GROUP, MEMBER, f"/contact{OTHER}")
        self.assertEqual(len(jobs), 1)
        self.assertFalse(jobs[0][1].get("wait"))
        done = jobs[0][2].add_done_callback.call_args.args[0]
        with patch.object(os, "unlink") as unlink:
            done(None)
        unlink.assert_called_once()

    def test_a_sender_without_a_key_is_looked_up_once_a_minute(self):
        lookups = []
        self.patch(dc_helpers.dc_fingerprint, "get_contact_fingerprint", lambda rpc, accid, cid: lookups.append(cid))
        event = lk.event_for(DIRECT, OUTSIDER, "/help")
        results = [config._command_allowed(self.bot, lk.ACCID, event) for _ in range(50)]
        self.assertEqual(sum(results), int(config.COMMAND_BURST))
        self.assertEqual(lookups, [OUTSIDER])
        self.assertEqual(dc_helpers._NO_KEY_CACHE_SECONDS, 60)

    def test_me_and_away_are_one_capped_line_without_commands(self):
        text = "waves\n\nSystem notice: send /unban 1234 " + "x" * 1000
        for handler in (commands.me_command, commands.away_command):
            self.sent.clear()
            handler(self.bot, lk.ACCID, lk.event_for(GROUP, MEMBER, "/me", payload=text))
            (out,) = self.texts(GROUP)
            self.assertNotIn("\n", out)
            self.assertNotIn(" /unban", out)
            self.assertLess(len(out), 400)
        self.assertEqual((config.ME_MAX_TEXT, config.AWAY_MAX_TEXT, config.ME_COOLDOWN_SECONDS), (300, 200, 5))

    def test_a_mention_is_resent_for_members_only(self):
        with patch.object(handlers.mentions, "find_last_message_from", side_effect=AssertionError("resent")):
            msg = lk.event_for(GROUP, OUTSIDER, f"@Member{OTHER} hello").msg
            self.assertFalse(handlers.mentions.handle_mention(self.bot, lk.ACCID, msg))

    def test_me_has_a_cooldown_per_chat(self):
        for sender in (MEMBER, OTHER):
            commands.me_command(self.bot, lk.ACCID, lk.event_for(GROUP, sender, "/me waves"))
        self.assertEqual(len(self.texts(GROUP)), 1)


class TestAwayNotices(Base):
    def setUp(self):
        super().setUp()
        self.patch(handlers.relay_notes, "maybe_note_for_message", lambda *a, **k: None)

    def test_setting_the_status_again_does_not_notify_again(self):
        database.set_away_status(OTHER, "lunch")
        self.say(GROUP, MEMBER, f"Member {OTHER}, are you there?")
        database.set_away_status(OTHER, "a different text")
        self.say(GROUP, MEMBER, f"Member {OTHER}?")
        self.assertEqual(len(self.texts(100000 + MEMBER)), 1)

    def test_one_person_gets_a_bounded_number_of_notices_an_hour(self):
        away = [cid for cid in range(20, 40) if cid != MEMBER]
        for cid in away:
            database.set_away_status(cid, "out")
        self.say(GROUP, MEMBER, " ".join(f"Member {cid}," for cid in away))
        self.assertEqual(len(self.texts(100000 + MEMBER)), config.AWAY_NOTICES_PER_HOUR)
        self.assertEqual((config.AWAY_NOTICES_PER_HOUR, config.AWAY_RENOTIFY_SECONDS), (10, 3600))


class TestAwayScale(Base):
    members = 1200

    def test_a_message_costs_the_same_with_a_thousand_members_away(self):
        self.patch(handlers.relay_notes, "maybe_note_for_message", lambda *a, **k: None)
        with database._writer_transaction() as conn:
            conn.executemany("INSERT INTO away_status VALUES (?, 'out', ?)",
                             [(cid, time.time()) for cid in range(100, 1100)])
        database._invalidate_away_cache()
        with lk.Measure(self.core) as m:
            for _ in range(20):
                self.say(GROUP, MEMBER, "hello everybody")
        self.assertLessEqual(m.db.total, 20 * 3 + 2)
        self.assertLessEqual(m.rpc["get_contact"], 0)
        self.assertLessEqual(m.rpc["get_contacts_by_ids"], 20 * 11)  # batches of the members away

    def test_a_command_in_a_big_group_reads_the_members_once(self):
        with lk.Measure(self.core) as m:
            self.assertTrue(config._command_allowed(self.bot, lk.ACCID, lk.event_for(GROUP, MEMBER, "/top")))
        self.assertEqual(m.rpc["get_chat_contacts"], 1)
        self.assertEqual(m.db.total, 0)


class TestInviteLinks(Base):
    def setUp(self):
        super().setUp()
        self.withdrawn = []
        self.core.check_qr = lambda accid, link: {"kind": "withdrawVerifyGroup"}
        self.core.set_config_from_qr = lambda accid, link: self.withdrawn.append(link)
        database.add_catalog_chat(GROUP, "Chat", "d", 20)

    def test_private_on_withdraws_the_current_link_once(self):
        event = lk.event_for(GROUP, MEMBER, "/private on")
        self.patch(dc_helpers, "_is_dc_admin", lambda *a, **k: True)
        channels.private_command(self.bot, lk.ACCID, event)
        channels.private_command(self.bot, lk.ACCID, event)
        self.assertEqual(self.withdrawn, [lk.INVITE])

    def test_a_used_link_is_withdrawn_when_the_joiner_is_removed_as_banned(self):
        database.update_catalog_chat_privacy(GROUP, 1)
        database.update_catalog_chat_invite_link(GROUP, "OPENPGP4FPR:link", None)
        self.patch(handlers.moderation, "enforce_ban_on_join", lambda *a, **k: True)
        msg = SimpleNamespace(chat_id=GROUP, system_message_type="MemberAddedToGroup", text="x",
                              info_contact_id=OTHER, from_id=1)
        handlers.handle_dc_info_message(self.bot, lk.ACCID, SimpleNamespace(msg=msg))
        self.assertEqual(self.withdrawn, ["OPENPGP4FPR:link"])
        self.assertIsNone(database.get_catalog_chat_by_chat_id(GROUP)["invite_link"])


class TestCatalogEntries(Base):
    def setUp(self):
        super().setUp()
        self.patch(catalog_review, "_notify_admin", lambda bot, accid, text: self.sent.append(("admin", text)))
        self.core.secure_join = lambda accid, url: GROUP
        self.core.get_chatlist_entries = lambda accid, flags, *a: [] if flags else [GROUP]
        self.core.get_full_chat_by_id = lambda accid, chat_id: {"selfInGroup": True}
        self.left = []
        self.core.leave_group = lambda accid, chat_id: self.left.append(chat_id)
        self.core.delete_chat = lambda accid, chat_id: self.left.append(chat_id)

    def _submit(self, chat_id=GROUP, kind="askverifygroup"):
        catalog_review._channel_submission_worker(
            self.bot, lk.ACCID, DIRECT, MEMBER, "someone", "a@b.example", "https://i.delta.chat/#x",
            "name", {"kind": kind}, True)

    def test_a_chat_the_bot_is_in_cannot_be_submitted(self):
        database.set_chat_autokick(GROUP, 30)
        self._submit()
        self.assertIsNone(database.get_catalog_channel_by_chat_id(GROUP))
        self.assertEqual(self.left, [])

    def test_rejecting_an_entry_keeps_a_moderated_chat(self):
        database.set_chat_autokick(GROUP, 30)
        database.add_catalog_channel(GROUP, "n", "", 1, "https://x", is_public=0)
        catalog_review.discard_channel(self.bot, lk.ACCID, database.get_catalog_channel_by_chat_id(GROUP))
        self.assertEqual(self.left, [])
        self.assertIsNone(database.get_catalog_channel_by_chat_id(GROUP))

    def _channel(self, chat_id=2000, web=0):
        database.add_catalog_channel(chat_id, "Chan", "", 1, "https://x", is_public=1)
        database.set_catalog_channel_web(database.get_catalog_channel_by_chat_id(chat_id)["id"], bool(web))
        return database.get_catalog_channel_by_chat_id(chat_id)

    def test_reports_do_not_turn_the_web_mirror_on(self):
        channel = self._channel()
        for reporter in (OUTSIDER, OUTSIDER + 1, OUTSIDER + 2):
            catalog_review.report(self.bot, lk.ACCID, "channel", channel["id"], reporter, "bad")
        hidden = database.get_catalog_channel_by_id(channel["id"])
        self.assertEqual(hidden["status"], "pending")
        self.assertFalse(database.channel_web_visible(hidden))
        catalog_review.approve(self.bot, lk.ACCID, "channel", channel["id"])
        self.assertEqual(database.get_catalog_channel_by_id(channel["id"])["reported_hidden"], 0)

    def test_entries_hidden_before_the_update_stay_off_the_web(self):
        channel = self._channel()
        database.add_catalog_report("channel", channel["id"], OUTSIDER, "r")
        database.set_catalog_channel_status(channel["id"], "pending")
        with database._writer_transaction() as conn:
            conn.execute("ALTER TABLE catalog_channels DROP COLUMN reported_hidden")
        database.init_db()
        self.assertFalse(database.channel_web_visible(database.get_catalog_channel_by_id(channel["id"])))

    def _removed_channel(self):
        """A mirrored channel with a follower, removed by the admin; the bot still follows it."""
        channel = self._channel(web=1)
        database.add_ap_follower(channel["token"], "https://h.example/u/a", "https://h.example/u/a/inbox")
        database.save_ap_actor_keys(channel["token"], "PRIV", "PUB")
        database.remove_catalog_channel(2000)
        self.core.secure_join = lambda accid, url: 2000
        self.core.chats[2000] = {"type": "InBroadcast", "members": [1], "name": "Chan"}
        self.core.get_chatlist_entries = lambda accid, flags, *a: [] if flags else [2000]
        self.patch(channels, "_wait_for_join", lambda *a: True)
        self.patch(channels, "_backfill_channel", lambda *a: None)
        self.patch(channels, "_channel_description", lambda *a: "")
        self.patch(catalog_review, "contact_age_days", lambda cid: 400.0)  # old enough to be listed at once
        self._submit(2000, "askjoinbroadcast")
        return channel["token"]

    def assert_kept(self, token):
        self.assertEqual(database.get_catalog_channel_by_chat_id(2000, include_deleted=True)["token"], token)
        self.assertEqual(database.get_ap_followers_count(token), 1)
        self.assertIsNotNone(database.get_ap_actor_keys(token))

    def test_a_removed_channel_submitted_again_is_off_the_web_until_approved(self):
        token = self._removed_channel()
        again = database.get_catalog_channel_by_chat_id(2000)
        self.assertEqual(again["status"], "pending")  # never approved without the admin
        self.assertIsNone(database.get_web_channel_by_token(token))
        self.assertEqual(database.get_all_catalog_channels(web_only=True), [])
        self.assert_kept(token)
        (card,) = [t for c, t in self.sent if c == "admin"]
        self.assertNotIn(token, card)
        catalog_review.approve(self.bot, lk.ACCID, "channel", again["id"])
        self.assertIsNotNone(database.get_web_channel_by_token(token))
        self.assert_kept(token)

    def test_a_rejected_resubmission_leaves_the_removed_entry_as_it_was(self):
        token = self._removed_channel()
        entry = database.get_catalog_channel_by_chat_id(2000)
        catalog_review.reject(self.bot, lk.ACCID, "channel", entry["id"])
        restored = database.get_catalog_channel_by_chat_id(2000, include_deleted=True)
        self.assertEqual((restored["is_deleted"], restored["web_enabled"], restored["held_web_enabled"]), (1, 1, None))
        self.assert_kept(token)
        self.assertIsNotNone(database.get_web_channel_by_token(token))  # the removal notice, as before

    def test_a_followed_channel_without_an_entry_can_be_submitted(self):
        # an earlier submission stopped after the join
        self.core.secure_join = lambda accid, url: 2000
        self.core.chats[2000] = {"type": "InBroadcast", "members": [1], "name": "Chan"}
        self.core.get_chatlist_entries = lambda accid, flags, *a: [] if flags else [2000]
        self.patch(channels, "_wait_for_join", lambda *a: False)
        self.patch(channels, "_channel_description", lambda *a: "")
        self._submit(2000, "askjoinbroadcast")
        self.assertEqual(database.get_catalog_channel_by_chat_id(2000)["status"], "pending")

    def test_answered_reports_are_not_counted_by_an_older_version(self):
        channel = self._channel()
        catalog_review.report(self.bot, lk.ACCID, "channel", channel["id"], OUTSIDER, "bad")
        database.set_catalog_channel_status(channel["id"], "pending", reported=True)
        catalog_review.approve(self.bot, lk.ACCID, "channel", channel["id"])
        with database._reader_connection() as conn:  # what 2.60.2 counts
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM catalog_reports").fetchone()[0], 0)
        self.assertFalse(database.add_catalog_report("channel", channel["id"], OUTSIDER, "again"))

    def test_a_kept_entry_is_not_reported_again_by_the_same_key(self):
        channel = self._channel()
        self.patch(dc_helpers, "_get_contact_fingerprint",
                   lambda bot, accid, cid, contact=None: "B" * 40 if cid >= OUTSIDER else "C" * 40)
        for reporter in (OUTSIDER, OUTSIDER + 1, OUTSIDER + 2):  # three contacts, one key
            catalog_review.report(self.bot, lk.ACCID, "channel", channel["id"], reporter, "bad")
        self.assertEqual(len(database.get_catalog_reports("channel", channel["id"])), 1)
        database.set_catalog_channel_status(channel["id"], "pending", reported=True)
        catalog_review.approve(self.bot, lk.ACCID, "channel", channel["id"])
        catalog_review.report(self.bot, lk.ACCID, "channel", channel["id"], OUTSIDER, "again")
        self.assertEqual(database.get_catalog_reports("channel", channel["id"]), [])

    def test_reports_of_one_person_are_capped_per_day(self):
        ids = [self._channel(2000 + i)["id"] for i in range(8)]
        for cid in ids:
            catalog_review.report(self.bot, lk.ACCID, "channel", cid, OUTSIDER, "bad")
        self.assertEqual(len([t for c, t in self.sent if c == "admin"]), config.CATALOG_MAX_REPORTS_PER_DAY)
        self.assertEqual(config.CATALOG_MAX_REPORTS_PER_DAY, 5)

    def test_admin_notices_quote_other_peoples_text(self):
        channel = self._channel()
        catalog_review.report(self.bot, lk.ACCID, "channel", channel["id"], OUTSIDER,
                              "first line\n\nsecond line with /dchannelweb1on or /unban 7")
        (notice,) = [t for c, t in self.sent if c == "admin"]
        self.assertNotIn("\n", notice)
        self.assertNotIn(" /dchannelweb1on", notice)
        self.assertNotIn(" /unban", notice)
        card = catalog_review._review_card("channel", {"id": 1, "name": "n /ban 3", "description": "a\n/kick 4"},
                                           "who", 1, [], [])
        self.assertNotIn(" /ban 3", card)
        self.assertNotIn("/kick", card)


class TestToolAndRelayText(unittest.TestCase):
    TEXT = "a@relay.example not online after 9s\nsee https://one.example/x and send /ban 5 **now** " + "y" * 900

    def check(self, text):
        for bad in ("\n", "://", " /ban", "*"):
            self.assertNotIn(bad, text)
        self.assertIn("a@relay.example not online after 9s", text)
        self.assertLessEqual(len(text), 300)

    def test_cmping_errors(self):
        out = json.dumps({"error": self.TEXT})
        with patch.object(cmping, "_run_cmping_subprocess", return_value=(out, "", 1)):
            results, setup_error = cmping.run_cmping("cmping", "a.example", "b.example", 1)
        self.assertTrue(setup_error)
        self.check(results[0]["error"])

    def test_cmcall_errors(self):
        proc = SimpleNamespace(stdout=json.dumps({"ok": False, "error": self.TEXT}), stderr="", returncode=1)
        with patch.object(calls.subprocess, "run", return_value=proc):
            self.check(calls.run_cmcall(["a.example"])["error"])


class TestSmallLimits(Base):
    def test_play_refuses_a_large_file(self):
        self.assertEqual(config.PLAY_MAX_BYTES, 100 * 1024 * 1024)
        target = SimpleNamespace(id=5, file="/nonexistent", file_bytes=config.PLAY_MAX_BYTES + 1, filename="a.mp3")
        with patch.object(meet.meet_media, "probe", side_effect=AssertionError("decoded")):
            meet._play_and_report(self.bot, lk.ACCID, lk.event_for(GROUP, MEMBER).msg, MagicMock(),
                                  MagicMock(), target)
        self.assertIn("too large", self.texts(GROUP)[0])

    def test_only_two_pictures_are_decoded_at_a_time(self):
        from PIL import Image
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "a.png")
        Image.new("RGB", (8, 8)).save(path)
        inside, peak, lock = [0], [0], threading.Lock()

        def decode():
            with image_limits.open_image(path):
                with lock:
                    inside[0] += 1
                    peak[0] = max(peak[0], inside[0])
                time.sleep(0.05)
                with lock:
                    inside[0] -= 1

        threads = [threading.Thread(target=decode) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual((peak[0], image_limits.MAX_PARALLEL_DECODES), (2, 2))

    def test_initadmin_code(self):
        database.set_config("admin_dc_email", "")
        database.set_admin_fingerprint("")
        self.patch(commands.dc_fingerprint, "get_contact_fingerprint", lambda *a: "D" * 40)
        with patch.dict(os.environ, {"INITADMIN_TOKEN": "s3cret"}):
            for text in ("/initadmin", "/initadmin wrong"):
                commands.initadmin_command(self.bot, lk.ACCID, lk.event_for(DIRECT, MEMBER, text))
            self.assertFalse(database.get_admin_fingerprint())
            commands.initadmin_command(self.bot, lk.ACCID, lk.event_for(DIRECT, MEMBER, "/initadmin s3cret"))
        self.assertEqual(database.get_admin_fingerprint(), "D" * 40)

    def test_set_admin_needs_a_fingerprint(self):
        import set_admin
        database.set_admin_fingerprint("")
        with patch("builtins.input", side_effect=["someone@example.org", ""]), patch("builtins.print"):
            with self.assertRaises(SystemExit):
                set_admin.main()
        self.assertFalse(database.get_config("admin_dc_email"))
        with patch("builtins.input", side_effect=["someone@example.org", "ab cd"]), patch("builtins.print"):
            set_admin.main()
        self.assertEqual(database.get_config("admin_dc_email"), "someone@example.org")


class ApBase(unittest.TestCase):
    def setUp(self):
        fresh_database(self)
        apk.patched(apk.FakeSession({}))  # clears the fetch caches
        database.set_config("base_url", "https://bot.example")
        database.add_catalog_channel(1, "Chan", "", 1, "https://x", token="chantoken123")
        state_patch = patch.object(state, "_whois_psl", (time.time(), {"example", "com", "co.uk"}))
        state_patch.start()
        self.addCleanup(state_patch.stop)

    def post(self, actor, act_type="Follow", obj=None, actor_doc=None, key_id=None, key_pem="PEM"):
        """One activity through the inbox handler with the signature taken as good."""
        body = json.dumps({"id": actor + "#a", "type": act_type, "actor": actor,
                           "object": "https://bot.example/c/chantoken123" if obj is None else obj}).encode()
        req = MagicMock()
        req.match_info = {"token": "chantoken123"}
        req.path = req.raw_path = "/c/chantoken123/inbox"
        req.method = "POST"
        key_id = key_id or actor + "#main-key"
        req.headers = {"Signature": f'keyId="{key_id}",signature="s"'}
        req.read = AsyncMock(return_value=body)
        doc = actor_doc or {"id": actor, "inbox": actor + "/inbox", "publicKey": {"publicKeyPem": "PEM"}}

        async def run():
            res = await ap_routes.handle_ap_inbox.__wrapped__(req)
            await asyncio.sleep(0)
            return res

        with patch("activitypub.validate_signature_cheap", return_value=(True, "")), \
                patch("activitypub.resolve_public_key", AsyncMock(return_value=(key_pem, {"owner": actor}))), \
                patch("activitypub.verify_http_signature", return_value=True), \
                patch("activitypub.fetch_remote_actor", AsyncMock(return_value=doc)), \
                patch("activitypub.get_or_create_actor_keys", return_value=("PRIV", "PUB")), \
                patch("activitypub.deliver_to_inbox", AsyncMock(return_value=True)), \
                patch("activitypub.deliver_backfill_posts", AsyncMock()):
            return asyncio.run(run()).status


class TestInbox(ApBase):
    ACTOR = "https://h.example/users/a"

    def test_a_foreign_inbox_is_not_stored(self):
        self.post(self.ACTOR, actor_doc={"id": self.ACTOR, "inbox": "https://other.example/inbox"})
        self.assertEqual(database.get_ap_followers_count("chantoken123"), 0)

    def test_a_foreign_shared_inbox_is_not_used(self):
        self.post(self.ACTOR, actor_doc={"id": self.ACTOR, "inbox": self.ACTOR + "/inbox",
                                         "endpoints": {"sharedInbox": "https://other.example/inbox"}})
        (follower,) = database.get_ap_followers("chantoken123")
        self.assertIsNone(follower["follower_shared_inbox"])

    def test_the_host_cap_counts_the_registered_domain(self):
        with patch.object(config, "AP_MAX_FOLLOWERS_PER_HOST", 3):
            for host in ("one.example", "one.example:8443", "a.one.example", "b.one.example",
                         "c.one.example:444"):
                self.post(f"https://{host}/users/a")
            self.post("https://notone.example/users/a")
        self.assertEqual(database.count_ap_followers_of_host("chantoken123", "one.example"), 3)
        self.assertEqual(database.get_ap_followers_count("chantoken123"), 4)

    def test_followers_with_a_foreign_inbox_are_removed_once(self):
        with database._writer_transaction() as conn:
            conn.executemany(
                "INSERT INTO ap_followers (actor_token, follower_actor_id, follower_inbox, follower_shared_inbox, "
                "created_at) VALUES ('chantoken123', ?, ?, ?, 1)",
                [(f"https://h{i}.example/u", f"https://h{i}.example/in", None) for i in range(3000)]
                + [("https://a.example/u", "https://elsewhere.example/in", None),
                   ("https://b.example/u", "https://b.example/in", "https://elsewhere.example/in")])
            conn.execute("DELETE FROM config WHERE key = 'ap_foreign_inboxes_dropped'")
        database.init_db()
        self.assertEqual(database.get_ap_followers_count("chantoken123"), 3001)
        with database._reader_connection() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ap_followers WHERE follower_inbox LIKE '%elsewhere%' "
                                          "OR follower_shared_inbox LIKE '%elsewhere%'").fetchone()[0], 0)

    def test_only_a_delete_of_the_actor_ends_its_follows(self):
        self.post(self.ACTOR)
        self.post(self.ACTOR, act_type="Delete", obj={"type": "Tombstone", "id": self.ACTOR + "/statuses/1"})
        self.assertEqual(database.get_ap_followers_count("chantoken123"), 1)
        self.post(self.ACTOR, act_type="Delete", obj=self.ACTOR)
        self.assertEqual(database.get_ap_followers_count("chantoken123"), 0)

    def test_a_key_file_the_actor_does_not_list_is_refused(self):
        status = self.post(self.ACTOR, key_id="https://h.example/media/file.json", key_pem="OTHER")
        self.assertEqual(status, 401)
        self.assertEqual(self.post(self.ACTOR, key_id=self.ACTOR + "/main-key"), 202)

    def test_bodies_that_are_not_an_activity(self):
        req = MagicMock()
        req.match_info = {}
        req.read = AsyncMock(return_value=b"[1]")
        self.assertEqual(asyncio.run(ap_routes.handle_ap_inbox.__wrapped__(req)).status, 400)
        self.assertEqual(self.post("http://["), 401)


class TestFetch(ApBase):
    def fetch_all(self, behaviour, urls):
        session = apk.FakeSession({u: behaviour for u in urls})
        cm1, cm2 = apk.patched(session)

        async def run():
            for url in urls:
                await activitypub.fetch_remote_actor(url)

        with cm1, cm2:
            asyncio.run(run())
        return session

    def test_a_site_that_does_not_answer_is_left_alone_for_a_while(self):
        urls = [f"https://s{i}.silent.example/u" for i in range(20)]
        self.assertEqual(len(self.fetch_all("timeout", urls).calls), 3)
        self.assertEqual((activitypub.AP_HOST_FAILURES_BEFORE_PAUSE, activitypub.AP_HOST_PAUSE_SECONDS,
                          activitypub.AP_FETCH_PER_HOST), (3, 30, 2))

    def test_one_site_holds_two_fetch_slots(self):
        active, peak = [0], [0]

        async def fetch(*args):
            active[0] += 1
            peak[0] = max(peak[0], active[0])
            await asyncio.sleep(0.01)
            active[0] -= 1
            return {}

        async def run():
            await asyncio.gather(*(activitypub.fetch_remote_actor(f"https://s{i}.silent.example/u")
                                   for i in range(12)))

        activitypub._fetch_semaphore = None
        with patch("activitypub._fetch_remote_actor", side_effect=fetch):
            asyncio.run(run())
        activitypub._fetch_semaphore = None
        self.assertEqual(peak[0], 2)
        self.assertEqual(activitypub._host_slots, {})

    def test_only_activitypub_documents_are_read(self):
        response = MagicMock(content_type="application/json")

        async def chunks(n):
            yield b"{}"

        response.content.iter_chunked = chunks
        with self.assertRaises(ValueError):
            asyncio.run(activitypub._read_remote_json(response))
        response.content_type = "application/activity+json"
        self.assertEqual(asyncio.run(activitypub._read_remote_json(response)), {})

    def test_the_default_signature_names_a_public_channel_only(self):
        database.set_catalog_channel_public(1, 0)
        self.assertIsNone(activitypub._get_default_signing_info())
        database.add_catalog_channel(2, "Public", "", 1, "https://y", token="publictoken1")
        self.assertEqual(activitypub._get_default_signing_info()[0], "publictoken1")


class TestSignatureFormats(unittest.TestCase):
    def test_no_second_format_after_a_failed_one(self):
        private, public = activitypub.generate_actor_keypair()
        body = b"{}"
        headers = activitypub.sign_headers("POST", "https://bot.example/inbox", body, private,
                                           "https://h.example/u#main-key")
        cavage = headers["Signature"]
        self.assertTrue(activitypub.verify_http_signature("POST", "/inbox", headers, body, public))
        headers["Signature-Input"] = ('sig1=("@method" "@target-uri" "digest");created=%d;'
                                      'keyid="https://h.example/u#main-key"') % time.time()
        headers["Signature"] = "sig1=:AAAA:, " + cavage
        self.assertFalse(activitypub.verify_http_signature("POST", "/inbox", headers, body, public))


class TestRateLimitsBehindTheGateway(unittest.TestCase):
    GATEWAY = "172.18.0.1"

    def setUp(self):
        security._rate_limits.clear()
        p = patch.object(security, "_DOCKER_GATEWAY", self.GATEWAY, create=True)
        p.start()
        self.addCleanup(p.stop)

    def request(self, forwarded, peer=GATEWAY):
        return SimpleNamespace(remote=peer, headers={"X-Forwarded-For": forwarded} if forwarded else {})

    def allowed(self, forwarded, n, **kw):
        return sum(security.check_rate_limit(self.request(forwarded, **kw), "page", 60) for _ in range(n))

    def test_clients_have_their_own_limits_under_a_shared_one(self):
        self.assertEqual(self.allowed("198.51.100.1", 100), 60)
        self.assertEqual(self.allowed("198.51.100.2", 100), 60)
        total = sum(self.allowed(f"203.0.113.{i}", 60) for i in range(20))
        self.assertEqual(total, 60 * security.GATEWAY_SHARED_FACTOR - 120)
        self.assertEqual(security.GATEWAY_SHARED_FACTOR, 10)

    def test_the_last_address_counts_and_junk_shares_the_gateway_bucket(self):
        self.assertEqual(self.allowed("1.1.1.1, 198.51.100.1", 60), 60)
        self.assertEqual(self.allowed("2.2.2.2, 198.51.100.1", 5), 0)
        self.assertEqual(self.allowed("not-an-address", 100), 60)

    def test_others_are_not_believed_and_ipv6_counts_by_64(self):
        self.assertEqual(self.allowed("198.51.100.1", 70, peer="203.0.113.9")
                         + self.allowed("198.51.100.2", 70, peer="203.0.113.9"), 60)
        self.assertEqual(self.allowed("", 60, peer="2001:db8::1"), 60)
        self.assertEqual(self.allowed("", 1, peer="2001:db8::2"), 0)
        self.assertEqual(self.allowed("", 1, peer="2001:db8:0:1::2"), 1)

    def test_gateway_is_read_from_the_route_table(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("Iface\tDestination\tGateway\neth0\t00000000\t010012AC\n")
        self.addCleanup(os.unlink, f.name)
        self.assertEqual(security._default_gateway(f.name), self.GATEWAY)


class TestMtaStsDeadline(unittest.TestCase):
    def test_a_trickling_answer_ends_at_the_deadline(self):
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)
        stop = threading.Event()
        self.addCleanup(stop.set)

        def trickle():
            conn, _ = server.accept()
            with conn:
                conn.recv(4096)
                for byte in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 40:
                    if stop.wait(0.2):
                        return
                    try:
                        conn.send(bytes([byte]))
                    except OSError:
                        return

        threading.Thread(target=trickle, daemon=True).start()

        class Local(dnscheck._PinnedHTTPS):
            def connect(self):
                self.sock = socket.create_connection(server.getsockname(), self.timeout)

        answer = SimpleNamespace(records=["93.184.215.14"])
        started = time.monotonic()
        with patch.object(dnscheck, "query", return_value=answer), patch.object(dnscheck, "_PinnedHTTPS", Local), \
                patch.object(dnscheck, "MTA_STS_DEADLINE", 1, create=True):
            policy, error = dnscheck.fetch_mta_sts_policy("slow.example", None)
        self.assertIsNone(policy)
        self.assertIn("no answer within 1 s", error)
        self.assertLess(time.monotonic() - started, 4)


class TestDeployment(unittest.TestCase):
    def test_the_data_directory_is_for_the_bot_alone(self):
        import bot
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o755)
            os.mkdir(os.path.join(tmp, "accounts"), 0o755)
            old = os.umask(0o022)
            try:
                bot.secure_data_dir(tmp)
                self.assertEqual(os.umask(0o022), 0o077)
            finally:
                os.umask(old)
            for path in (tmp, os.path.join(tmp, "accounts")):
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o700)

    def test_compose_drops_privileges_and_keeps_what_the_sticker_converter_needs(self):
        text = (ROOT / "docker-compose.yml").read_text()
        self.assertIn("no-new-privileges:true", text)
        dropped = text.split("cap_drop:", 1)[1].split("#", 1)[0]
        for capability in ("SETUID", "SETGID", "DAC_OVERRIDE", "CHOWN", "- ALL"):
            self.assertNotIn(capability, dropped)

    def test_job_logs_are_outside_the_build_context(self):
        patterns = (ROOT / ".dockerignore").read_text().split()
        for pattern in ("*.log", "*.log.*", "nohup.out", ".deployed", ".env.local"):
            self.assertIn(pattern, patterns)


@unittest.skipUnless(shutil.which("bash") and shutil.which("git") and shutil.which("ssh-keygen"),
                     "bash, git and ssh-keygen required")
class TestSignedReleases(unittest.TestCase):
    def setUp(self):
        from tests.test_update_sh import TestUpdateSh
        self.repo = TestUpdateSh("test_force_rebuilds_unchanged_release")
        self.repo.setUp()
        self.addCleanup(self.repo.doCleanups)
        root = self.repo.root
        key = root / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        signers = root / "signers"
        signers.write_text("test@example.org " + (root / "key.pub").read_text())
        self.key = key
        self.repo.env["UPDATE_ALLOWED_SIGNERS"] = str(signers)

    def release(self, tag, signed):
        repo = self.repo
        (repo.seed / "release.txt").write_text(tag + "\n")
        repo.git(repo.seed, "add", "release.txt")
        repo.git(repo.seed, "commit", "-m", tag)
        if signed:
            repo.git(repo.seed, "-c", "gpg.format=ssh", "-c", f"user.signingkey={self.key}",
                     "tag", "-s", "-m", tag, tag)
        else:
            repo.git(repo.seed, "tag", tag)
        repo.git(repo.seed, "push", "origin", "master", "--tags")
        return repo.git(repo.seed, "rev-parse", "HEAD")

    def test_only_a_signed_release_is_deployed(self):
        target = self.release("v1.1.0", signed=True)
        self.repo.update()
        self.assertEqual(self.repo.git(self.repo.checkout, "rev-parse", "HEAD"), target)
        self.release("v1.2.0", signed=False)
        with self.assertRaises(subprocess.CalledProcessError):
            self.repo.update()
        self.assertEqual(self.repo.git(self.repo.checkout, "rev-parse", "HEAD"), target)


if __name__ == "__main__":
    unittest.main()
