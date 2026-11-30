"""One-time purge of stored posts of group catalog channels whose web mirroring is off (release 2.58.1)."""
import os
import shutil
import sys
import unittest
from unittest.mock import MagicMock, patch

TEST_DB = "test_group_mirror_purge.db"
os.environ["DB_PATH"] = TEST_DB
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

for _name in ("deltachat2", "deltabot_cli", "qrcode"):
    try:
        __import__(_name)
    except ImportError:
        sys.modules[_name] = MagicMock()

import database  # noqa: E402
import bot  # noqa: E402,F401
import channels  # noqa: E402
import state  # noqa: E402

MEDIA = "test_purge_media"
FLAG = "group_mirror_purge_done_v1"


class PurgeBase(unittest.TestCase):
    def setUp(self):
        database.close_db()
        database.DB_PATH = TEST_DB
        database.init_db()
        state.CHANNEL_MEDIA_DIR = MEDIA
        os.makedirs(MEDIA, exist_ok=True)
        database.set_config("group_mirror_audit_done_v2", "1")
        self.n = 0

    def tearDown(self):
        database.close_db()
        for p in (TEST_DB, TEST_DB + "-wal", TEST_DB + "-shm"):
            if os.path.exists(p):
                os.remove(p)
        shutil.rmtree(MEDIA, ignore_errors=True)

    def channel(self, chat_id, is_group, web_enabled):
        database.add_catalog_channel(chat_id, f"c{chat_id}", "", 0, f"https://l/{chat_id}", is_public=1)
        with database._writer_transaction() as conn:
            conn.execute("UPDATE catalog_channels SET is_group = ?, web_enabled = ? WHERE chat_id = ?",
                         (is_group, web_enabled, chat_id))

    def post(self, chat_id, media=None, text="t"):
        self.n += 1
        path = None
        if media:
            path = os.path.join(MEDIA, "tok", media)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if not os.path.exists(path):
                with open(path, "w") as f:
                    f.write("x")
        database.save_channel_post(chat_id, self.n, "a", text, "image" if media else None,
                                   media, path)
        return path

    def count(self, chat_id):
        return len(database.get_channel_posts(chat_id, limit=100000))

    def run_purge(self):
        with patch("channels.time.sleep"), patch("database.time.sleep"):
            channels.mark_existing_mirrored_groups(MagicMock(), 1)


class TestPurge(PurgeBase):
    def test_off_group_posts_media_and_derived_items_gone_others_untouched(self):
        self.channel(1, 1, 0)   # group, mirroring off
        self.channel(2, 1, 1)   # group, mirroring on
        self.channel(3, 0, 1)   # broadcast, on
        self.channel(4, 0, 0)   # broadcast, off
        paths = {c: [self.post(c, f"f{c}a.png"), self.post(c, f"f{c}b.png"), self.post(c)] for c in (1, 2, 3, 4)}
        self.run_purge()
        self.assertEqual(self.count(1), 0)
        self.assertEqual(database.get_total_channel_posts_count(), 9)
        for p in paths[1][:2]:
            self.assertFalse(os.path.exists(p))
        for c in (2, 3, 4):
            self.assertEqual(self.count(c), 3)
            for p in paths[c][:2]:
                self.assertTrue(os.path.exists(p))
        # RSS and ActivityPub outbox are rendered from get_channel_posts: nothing left to render for chat 1
        self.assertEqual(database.get_channel_posts(1, limit=100), [])
        self.assertEqual(len(database.get_channel_posts(2, limit=100)), 3)
        # catalog entries stay
        self.assertEqual(len(database.get_all_catalog_channels()), 4)
        self.assertEqual(database.get_config(FLAG), "1")

    def test_shared_file_with_surviving_post_is_kept(self):
        self.channel(1, 1, 0)
        self.channel(2, 1, 1)
        shared = self.post(1, "same.png")
        self.post(2, "same.png")
        only = self.post(1, "only.png")
        self.run_purge()
        self.assertTrue(os.path.exists(shared))
        self.assertFalse(os.path.exists(only))
        self.assertEqual(self.count(2), 1)

    def test_shared_file_inside_one_batch_and_across_batches(self):
        self.channel(1, 1, 0)
        paths = [self.post(1, "s.png") for _ in range(7)]
        with patch("channels.time.sleep"), patch("database.time.sleep"):
            done = database.purge_unmirrored_group_posts(batch_size=2, pause=0)
        self.assertEqual(done["posts"], 7)
        self.assertFalse(os.path.exists(paths[0]))

    def test_flag_set_second_run_noop(self):
        self.channel(1, 1, 0)
        self.post(1)
        self.run_purge()
        self.assertEqual(database.get_config(FLAG), "1")
        self.post(1, text="new, e.g. admin turned mirroring on then off")
        with patch("database.purge_unmirrored_group_posts") as p:
            self.run_purge()
            p.assert_not_called()
        self.assertEqual(self.count(1), 1)

    def test_failure_midway_leaves_flag_unset_and_next_start_finishes(self):
        self.channel(1, 1, 0)
        for _ in range(5):
            self.post(1, "m.png")
        import channel_media
        calls = {"n": 0}
        orig = channel_media.delete_file

        def boom(path):
            calls["n"] += 1
            raise RuntimeError("disk")
        with patch("channel_media.delete_file", boom), patch("database.time.sleep"):
            channels.purge_unmirrored_group_posts()
        self.assertIsNone(database.get_config(FLAG))
        self.assertEqual(self.count(1), 5)  # batch rolled back
        self.run_purge()
        self.assertEqual(database.get_config(FLAG), "1")
        self.assertEqual(self.count(1), 0)

    def test_failure_after_first_batch_keeps_flag_unset(self):
        self.channel(1, 1, 0)
        for _ in range(6):
            self.post(1)
        sleeps = {"n": 0}

        def sleep(_):
            sleeps["n"] += 1
            if sleeps["n"] == 2:
                raise RuntimeError("crash")
        original = database.purge_unmirrored_group_posts
        with patch("database.time.sleep", sleep), patch(
                "database.purge_unmirrored_group_posts", lambda: original(batch_size=2, pause=0.01)):
            channels.purge_unmirrored_group_posts()
        self.assertIsNone(database.get_config(FLAG))
        self.assertEqual(self.count(1), 2)  # two batches of 2 were committed
        self.run_purge()
        self.assertEqual(database.get_config(FLAG), "1")
        self.assertEqual(self.count(1), 0)

    def test_waits_for_group_marking(self):
        self.channel(1, 1, 0)
        self.post(1)
        database.set_config("group_mirror_audit_done_v2", "0")
        self.channel(2, 0, 1)  # not marked yet and unreadable
        with patch("channels.time.sleep"):
            bot_ = MagicMock()
            bot_.rpc.get_basic_chat_info.side_effect = RuntimeError("core down")
            channels.mark_existing_mirrored_groups(bot_, 1)
        self.assertIsNone(database.get_config(FLAG))
        self.assertEqual(self.count(1), 1)


class TestScale(PurgeBase):
    def test_3200_posts_400_channels_bounded_queries(self):
        # 400 channels: 200 groups with mirroring off, 100 groups on, 100 broadcast channels (off); 8 posts each
        off = []
        for c in range(1, 401):
            kind = c % 4
            self.channel(c, 0 if kind == 3 else 1, 1 if kind == 2 else 0)
            if kind in (0, 1):
                off.append(c)
        for c in range(1, 401):
            for i in range(8):
                self.post(c, f"{c}_{i % 3}.png" if i < 6 else None)
        total_before = database.get_total_channel_posts_count()
        expected_removed = len(off) * 8
        stmts = {"n": 0}
        txs = {"n": 0}
        orig_tx = database._writer_transaction
        import contextlib

        @contextlib.contextmanager
        def counting_tx():
            txs["n"] += 1
            with orig_tx() as conn:
                conn.set_trace_callback(lambda s: stmts.__setitem__("n", stmts["n"] + 1))
                try:
                    yield conn
                finally:
                    conn.set_trace_callback(None)
        opened = {"n": 0}
        orig_connect = database._connect

        def counting_connect(*a, **k):
            opened["n"] += 1
            return orig_connect(*a, **k)
        with patch("database._writer_transaction", counting_tx), patch("database._connect", counting_connect), \
                patch("database.time.sleep"), patch("channels.time.sleep"):
            channels.purge_unmirrored_group_posts()
        self.assertEqual(total_before - database.get_total_channel_posts_count(), expected_removed)
        self.assertGreaterEqual(expected_removed, 1000)
        batches = -(-expected_removed // 500)
        # 1 count + 3 statements per batch (+ begin/commit noise) + the flag write; never per row or per channel
        self.assertLessEqual(txs["n"], 1 + batches + 1 + 1)
        self.assertLessEqual(stmts["n"], 4 + 6 * batches)
        self.assertEqual(opened["n"], 1)  # the flag read; the deletion itself opens no reader connection


if __name__ == "__main__":
    unittest.main()
