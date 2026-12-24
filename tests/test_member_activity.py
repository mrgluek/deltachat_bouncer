"""Member activity bookkeeping of auto-kick and /bounce: since when a member's inactivity is counted,
which stored warnings still count, and what one monitor pass costs at production size."""
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database  # noqa: E402
import dc_helpers  # noqa: E402
import handlers  # noqa: E402
import moderation  # noqa: E402
from tests import loadkit as lk  # noqa: E402

CHAT = 500
OTHER = 20  # a second member who is always active, so the chat is a group
MEMBER = 30


class Base(unittest.TestCase):
    def setUp(self):
        cleanup = lk.fresh_database()
        self.addCleanup(cleanup)
        database.set_admin_fingerprint(lk.ADMIN_FP)
        self.account_db = os.path.join(os.path.dirname(database.DB_PATH), "dc.db")
        self.now = time.time()
        quiet = lk.quiet_sends()
        self.sent = quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def group(self, last_seen=0, first_seen_days=None, added_days=0, days=90):
        """One auto-kick group, monitored for 200 days. added_days: what the core has as the member's
        add time (0: unknown)."""
        self.core = lk.FakeCore()
        for cid, seen in ((1, self.now), (OTHER, self.now), (MEMBER, last_seen)):
            self.core.contacts[cid] = lk.make_contact(cid, seen)
        self.core.chats[CHAT] = {"type": "Group", "members": [1, OTHER, MEMBER], "name": "Group"}
        self.core.write_account_db(self.account_db)
        if added_days:
            self.set_core_add_time(self.ago(added_days))
        self.bot = lk.make_bot(self.core)
        database.set_chat_monitored_since(CHAT, self.ago(200))
        database.set_chat_autokick(CHAT, days)
        database.ensure_contact_first_seen(OTHER, self.ago(400))
        if first_seen_days is not None:
            database.ensure_contact_first_seen(MEMBER, self.ago(first_seen_days))

    def ago(self, days):
        return self.now - days * lk.DAY

    def set_core_add_time(self, when, contact_id=MEMBER):
        conn = sqlite3.connect(self.account_db)
        with conn:
            conn.execute("UPDATE chats_contacts SET add_timestamp = ? WHERE chat_id = ? AND contact_id = ?",
                         (int(when), CHAT, contact_id))
        conn.close()

    def member_added_message(self, contact_id, chat_id=CHAT):
        from deltachat2 import SystemMessageType
        msg = SimpleNamespace(id=1, chat_id=chat_id, from_id=OTHER, text="added", quote=None, is_info=True,
                              system_message_type=SystemMessageType.MEMBER_ADDED_TO_GROUP,
                              info_contact_id=contact_id)
        handlers.handle_dc_info_message(self.bot, lk.ACCID, SimpleNamespace(msg=msg))

    def monitor(self):
        moderation._monitor_pass(self.bot, lk.ACCID, [CHAT], {CHAT: "Group"})

    def dms(self):
        return [text for chat_id, text in self.sent if chat_id == 100000 + MEMBER]

    def assert_left_alone(self):
        self.assertEqual(self.dms(), [])
        self.assertEqual(self.core.calls["remove_contact_from_chat"], 0)
        self.assertIsNone(database.get_autokick_warning(CHAT, MEMBER))


class TestStartOfPeriod(Base):
    def test_member_without_first_seen_gets_a_full_period(self):
        for last_seen_days in (None, 300):
            with self.subTest(last_seen_days=last_seen_days):
                self.setUp()
                self.group(last_seen=self.ago(last_seen_days) if last_seen_days else 0)
                self.monitor()
                self.monitor()  # the time is stored, so the next pass judges the same way
                self.assert_left_alone()
                self.assertAlmostEqual(database.get_contact_first_seen(MEMBER), self.now, delta=60)

    def test_first_seen_is_recorded_for_every_member_in_and_outside_the_catalog(self):
        for listed in (False, True):
            with self.subTest(listed=listed):
                self.setUp()
                self.group()
                if listed:
                    database.add_catalog_chat(CHAT, "Group", "d", 0)
                self.monitor()
                self.assert_left_alone()
                self.assertIsNotNone(database.get_contact_first_seen(MEMBER))

    def test_period_counts_from_the_add_time_of_the_core(self):
        for catalog in (False, True):
            for last_seen_days in (None, 300):
                with self.subTest(catalog=catalog, last_seen_days=last_seen_days):
                    self.setUp()
                    self.group(last_seen=self.ago(last_seen_days) if last_seen_days else 0,
                               first_seen_days=400, added_days=1)
                    if catalog:
                        database.add_catalog_chat(CHAT, "Group", "d", 0)
                    self.monitor()
                    self.assert_left_alone()

    def test_period_counts_from_the_member_added_message(self):
        self.group(last_seen=self.ago(300), first_seen_days=400)  # no add time in the core
        self.member_added_message(MEMBER)
        self.monitor()
        self.assert_left_alone()

    def test_member_added_message_records_first_seen(self):
        self.group()
        self.member_added_message(MEMBER, chat_id=CHAT + 1)
        self.assertIsNotNone(database.get_contact_first_seen(MEMBER))

    def test_long_inactive_member_is_still_warned_and_then_removed(self):
        self.group(last_seen=self.ago(300), first_seen_days=400, added_days=350)
        self.monitor()
        self.assertEqual(len(self.dms()), 1)
        self.assertEqual(self.core.calls["remove_contact_from_chat"], 0)
        database.record_autokick_warning(CHAT, MEMBER, self.ago(2))
        self.monitor()
        self.assertEqual(self.core.calls["remove_contact_from_chat"], 1)

    def test_nobody_is_removed_while_add_times_are_unreadable(self):
        self.group(last_seen=self.ago(300), first_seen_days=400)
        os.remove(self.account_db)
        database.record_autokick_warning(CHAT, MEMBER, self.ago(2))
        with self.assertLogs("bouncer_bot", level="ERROR"):
            self.monitor()
        self.assertEqual(self.core.calls["remove_contact_from_chat"], 0)

    def test_bounce_report_counts_from_the_same_start(self):
        for first_seen_days, added_days in ((None, 0), (400, 1)):
            with self.subTest(first_seen_days=first_seen_days, added_days=added_days):
                self.setUp()
                self.group(first_seen_days=first_seen_days, added_days=added_days, days=0)
                report = moderation._check_chat_inactivity(self.bot, lk.ACCID, CHAT)
                self.assertNotIn(f"/contact{MEMBER} ", report)


class TestStoredWarnings(Base):
    """Warnings written by an earlier version, read by this one."""

    def test_stored_warning_of_a_member_without_first_seen(self):
        for last_seen_days in (None, 300):
            with self.subTest(last_seen_days=last_seen_days):
                self.setUp()
                self.group(last_seen=self.ago(last_seen_days) if last_seen_days else 0)
                database.record_autokick_warning(CHAT, MEMBER, self.ago(2))
                self.monitor()
                self.assert_left_alone()

    def test_stored_warning_of_a_member_added_recently(self):
        self.group(last_seen=self.ago(300), first_seen_days=400, added_days=3)
        database.record_autokick_warning(CHAT, MEMBER, self.ago(2))  # written after the addition
        self.monitor()
        self.assert_left_alone()

    def test_warning_older_than_the_current_period_does_not_count(self):
        self.group(last_seen=self.ago(300), first_seen_days=400, added_days=100)
        database.record_autokick_warning(CHAT, MEMBER, self.ago(150))
        self.monitor()
        self.assertEqual(self.core.calls["remove_contact_from_chat"], 0)
        self.assertEqual(len(self.dms()), 1)  # warned anew, the grace period starts now
        self.assertAlmostEqual(database.get_autokick_warning(CHAT, MEMBER), time.time(), delta=60)


class TestBotOwnTime(Base):
    """A member's period starts no earlier than the bot's own time in the group."""

    def established(self, **kw):
        kw.setdefault("last_seen", self.ago(200))
        self.group(first_seen_days=400, added_days=350, **kw)

    def test_period_starts_no_earlier_than_monitoring(self):
        for last_seen in (self.ago(100), 0):
            with self.subTest(never_seen=not last_seen):
                self.setUp()
                self.established(last_seen=last_seen)
                database.set_chat_monitored_since(CHAT, self.ago(1))
                self.monitor()
                self.assert_left_alone()

    def test_period_starts_no_earlier_than_the_bots_add_time_of_the_core(self):
        self.established()
        self.set_core_add_time(self.ago(1), contact_id=1)
        database.record_autokick_warning(CHAT, MEMBER, self.ago(95))
        self.monitor()
        self.assert_left_alone()

    def test_period_starts_no_earlier_than_the_bots_recorded_addition(self):
        self.established()  # no add time of the bot in the core
        database.record_autokick_warning(CHAT, MEMBER, self.ago(95))
        self.member_added_message(1)
        self.monitor()
        self.assert_left_alone()

    def test_group_without_the_bot_is_skipped(self):
        self.established()
        database.record_autokick_warning(CHAT, MEMBER, self.ago(2))
        self.core.chats[CHAT]["members"] = [OTHER, MEMBER, 40]
        self.core.contacts[40] = lk.make_contact(40, self.ago(200))
        with lk.Measure(self.core) as m:
            self.monitor()
        self.assert_left_alone()
        self.assertEqual(self.sent, [])
        self.assertLessEqual(m.db.writes, 1)
        # in the group again, with nothing about it in the core or in a message
        self.core.chats[CHAT]["members"] = [1, OTHER, MEMBER]
        self.monitor()
        self.assert_left_alone()

    def test_bounce_report_starts_no_earlier_than_the_bots_add_time(self):
        self.established(days=0)
        self.set_core_add_time(self.ago(1), contact_id=1)
        report = moderation._check_chat_inactivity(self.bot, lk.ACCID, CHAT)
        self.assertNotIn(f"/contact{MEMBER} ", report)


class TestPassCost(Base):
    GROUPS = 160

    def test_monitor_pass_over_160_groups_and_1100_members(self):
        core = lk.build_world(chats=self.GROUPS, big=2, big_members=1000, messages_per_big=10)
        core.write_account_db(self.account_db)
        bot = lk.make_bot(core)
        everybody = sorted({c for chat in core.chats.values() for c in chat["members"] if c > 9})
        self.assertGreaterEqual(len(everybody), 1000)
        # no first-seen times yet, a stored warning for every membership
        database.set_chats_monitored_since_many(list(core.chats), self.ago(200))
        for chat_id, chat in core.chats.items():
            database.set_chat_autokick(chat_id, 90)
        with database._writer_transaction() as conn:
            conn.executemany("INSERT INTO autokick_warnings (chat_id, contact_id, warned_at) VALUES (?, ?, ?)",
                             [(chat_id, cid, self.ago(2)) for chat_id, chat in core.chats.items()
                              for cid in chat["members"] if cid > 9])
        types = {chat_id: "Group" for chat_id in core.chats}

        account_opens = []
        real_connect = sqlite3.connect

        def connect(path, *a, **kw):
            if "dc.db" in str(path):
                account_opens.append(path)
            return real_connect(path, *a, **kw)

        moderation._chat_type_cache.clear()
        for label, writes in (("first", 2 * self.GROUPS), ("second", 0)):
            account_opens.clear()
            core.calls.clear()
            with patch.object(sqlite3, "connect", connect), lk.Measure(core) as m:
                moderation._monitor_pass(bot, lk.ACCID, list(core.chats), types)
            with self.subTest(label):
                self.assertEqual(m.rpc["get_chat_contacts"], self.GROUPS)
                self.assertEqual(m.rpc["get_contact"], 0)
                self.assertLessEqual(m.rpc["get_info"], 1)
                self.assertLessEqual(m.db.total, 6 * self.GROUPS)
                # at most one write of first-seen times and one of outdated warnings per group
                self.assertLessEqual(m.db.writes, writes)
                self.assertEqual(len(account_opens), self.GROUPS)  # one per group, not per member
        self.assertEqual(core.calls["remove_contact_from_chat"], 0)
        self.assertEqual(len(database.get_contacts_first_seen(everybody)), len(everybody))


class TestRealCore(unittest.TestCase):
    """The add times come from the core's own database: check its layout against the installed core."""

    def test_add_time_is_read_from_a_real_account(self):
        try:
            from deltachat2 import IOTransport, Rpc
        except ImportError:
            self.skipTest("deltachat2 is not installed")
        if not isinstance(Rpc, type) or not shutil.which("deltachat-rpc-server"):
            self.skipTest("deltachat-rpc-server is not available")
        with tempfile.TemporaryDirectory(prefix="member_activity_core_") as tmp:
            with IOTransport(accounts_dir=os.path.join(tmp, "accounts")) as transport:
                rpc = Rpc(transport)
                accid = rpc.add_account()
                chat_id = rpc.create_group_chat(accid, "Group", False)
                times = dc_helpers.get_member_add_times(SimpleNamespace(rpc=rpc), accid, chat_id)
        self.assertEqual(list(times), [1])
        self.assertAlmostEqual(times[1], time.time(), delta=600)


if __name__ == "__main__":
    unittest.main()
