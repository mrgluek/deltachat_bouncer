"""End-to-end check of /sticker with animations against a REAL core and a REAL chatmail relay.

Not part of the normal test run (`unittest discover` only takes test_*.py): it needs the network and creates two
throwaway accounts on the relay. Run it by hand before a release that touches the sticker path:

    BOUNCER_E2E_RELAY=chatmail.uk PATH=<venv>/bin:$PATH <venv>/bin/python tests/e2e_sticker_anim.py

"user" sends a file with /sticker to "bot"; the real handler converts and answers; "user" must receive a
Sticker that is, byte for byte, the animated WebP the bot sent: core must not recode it to a still image, also
when it has no transparency (a video).
"""
import os
import queue
import shutil
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

RELAY = os.environ.get("BOUNCER_E2E_RELAY", "").strip()


@unittest.skipUnless(RELAY, "set BOUNCER_E2E_RELAY=<chatmail relay domain> to run the real-network sticker test")
class TestAnimatedStickerReal(unittest.TestCase):
    TIMEOUT = 120

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="bouncer-e2e-")
        os.environ["DB_PATH"] = os.path.join(cls.tmp, "bouncer.db")
        import database
        import logging
        import stickers
        from deltachat2 import Bot, MsgData, Rpc
        from deltachat2.events import RawEvent
        from deltachat2.transport import IOTransport

        database.init_db()
        cls.MsgData, cls.stickers = MsgData, stickers
        cls.transport = IOTransport(accounts_dir=os.path.join(cls.tmp, "accounts"))
        cls.transport.__enter__()
        cls.rpc = Rpc(cls.transport)
        cls.events = queue.Queue()
        cls.bot_acc = cls.rpc.add_account()
        cls.user_acc = cls.rpc.add_account()
        for acc in (cls.bot_acc, cls.user_acc):
            cls.rpc.add_transport_from_qr(acc, "dcaccount:" + RELAY)
        cls.rpc.set_config(cls.bot_acc, "download_limit", "65536")      # as the bot runs
        cls.bot = SimpleNamespace(rpc=cls.rpc, logger=logging.getLogger("e2e"))
        pump = Bot(cls.rpc)

        def on_raw(_client, accid, ev):
            cls.events.put((accid, ev.kind, ev))

        pump.add_hook(on_raw, RawEvent())
        cls._stop = threading.Event()
        threading.Thread(target=lambda: pump.run_until(lambda e: cls._stop.is_set()), daemon=True).start()
        qr = cls.rpc.get_chat_securejoin_qr_code(cls.bot_acc, None)
        cls.user_chat = cls.rpc.secure_join(cls.user_acc, qr)
        cls.wait(lambda e: e[0] == cls.user_acc and e[1] == "SecurejoinJoinerProgress" and e[2].progress == 1000,
                 "securejoin")

    @classmethod
    def tearDownClass(cls):
        cls._stop.set()
        try:
            cls.transport.__exit__(None, None, None)
        except Exception:
            pass
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def wait(cls, pred, what):
        end = time.monotonic() + cls.TIMEOUT
        while time.monotonic() < end:
            try:
                e = cls.events.get(timeout=1)
            except queue.Empty:
                continue
            if pred(e):
                return e
        raise AssertionError(f"timed out waiting for {what}")

    def round_trip(self, name, viewtype):
        from test_sticker_anim import make_input
        path = make_input(self.tmp, name)
        self.rpc.send_msg(self.user_acc, self.user_chat, self.MsgData(text="/sticker", file=path, viewtype=viewtype))
        e = self.wait(lambda e: e[0] == self.bot_acc and e[1] == "IncomingMsg", f"{name} at bot")
        msg = self.rpc.get_message(self.bot_acc, e[2].msg_id)
        t0 = time.monotonic()
        self.stickers.sticker_command(self.bot, self.bot_acc, SimpleNamespace(msg=msg, payload=""), skip_cooldown=True)
        self.check_answer(f"{name} sent as {viewtype}", msg, t0)

    def check_answer(self, what, msg, t0):
        """The user gets the bot's sticker: a Sticker, still animated, byte for byte what was sent."""
        from PIL import Image
        got = self.wait(lambda e: e[0] == self.user_acc and e[1] == "IncomingMsg", f"answer for {what}")
        # a file over core's pre-message size arrives as a text placeholder first, then the message itself
        end = time.monotonic() + self.TIMEOUT
        while True:
            received = self.rpc.get_message(self.user_acc, got[2].msg_id)
            if received.view_type == "Sticker" and received.file:
                break
            self.assertLess(time.monotonic(), end, f"{what}: user still has {received.view_type}")
            time.sleep(0.5)
        latency = time.monotonic() - t0
        sent_id = self.rpc.get_message_ids(self.bot_acc, msg.chat_id, False, False)[-1]
        sent = self.rpc.get_message(self.bot_acc, sent_id)
        self.assertEqual(sent.view_type, "Sticker")
        with open(sent.file, "rb") as a, open(received.file, "rb") as b:
            data = a.read()
            self.assertEqual(data, b.read())
        with Image.open(received.file) as im:
            self.assertEqual(im.format, "WEBP")
            self.assertGreater(im.n_frames, 5)
        self.assertLessEqual(len(data), 250 * 1024)
        print(f"\nE2E {what}: Sticker, {len(data)} bytes, unchanged, {latency:.1f} s", file=sys.stderr)

    def test_reply_to_a_tgs_in_a_private_chat_and_a_group(self):
        """"/sticker" sent as a reply to a message with a .tgs, not as its caption."""
        from test_sticker_anim import make_input
        group = self.rpc.create_group_chat(self.bot_acc, "e2e stickers", False)
        invite = self.rpc.get_chat_securejoin_qr_code(self.bot_acc, group)
        user_group = self.rpc.secure_join(self.user_acc, invite)
        self.wait(lambda e: e[0] == self.user_acc and e[1] == "IncomingMsg"
                  and self.rpc.get_message(self.user_acc, e[2].msg_id).chat_id == user_group, "joining the group")
        path = make_input(self.tmp, "a.tgs")
        for label, chat in (("private chat", self.user_chat), ("group", user_group)):
            quoted = self.rpc.send_msg(self.user_acc, chat, self.MsgData(file=path, viewtype="File"))
            self.wait(lambda e: e[0] == self.bot_acc and e[1] == "IncomingMsg", f"{label}: file at bot")
            self.rpc.send_msg(self.user_acc, chat, self.MsgData(text="/sticker", quoted_message_id=quoted))
            e = self.wait(lambda e: e[0] == self.bot_acc and e[1] == "IncomingMsg", f"{label}: command at bot")
            msg = self.rpc.get_message(self.bot_acc, e[2].msg_id)
            self.assertIsNone(msg.file)
            self.stickers.sticker_command(self.bot, self.bot_acc, SimpleNamespace(msg=msg, payload=""),
                                          skip_cooldown=True)
            self.check_answer(f"reply to a .tgs, {label}", msg, time.monotonic())

    def test_reply_to_an_uncompressed_tgs_in_a_group(self):
        """The production failure of 2.60.0: a .tgs that is plain JSON, sent as a File, answered in a group."""
        from test_sticker_anim import plain_tgs
        group = self.rpc.create_group_chat(self.bot_acc, "e2e plain tgs", False)
        invite = self.rpc.get_chat_securejoin_qr_code(self.bot_acc, group)
        user_group = self.rpc.secure_join(self.user_acc, invite)
        self.wait(lambda e: e[0] == self.user_acc and e[1] == "IncomingMsg"
                  and self.rpc.get_message(self.user_acc, e[2].msg_id).chat_id == user_group, "joining the group")
        path = os.path.join(self.tmp, "halloweenAni_010.tgs")
        with open(path, "wb") as f:
            f.write(plain_tgs())
        quoted = self.rpc.send_msg(self.user_acc, user_group, self.MsgData(file=path, viewtype="File"))
        self.wait(lambda e: e[0] == self.bot_acc and e[1] == "IncomingMsg", "file at bot")
        self.rpc.send_msg(self.user_acc, user_group, self.MsgData(text="/sticker", quoted_message_id=quoted))
        e = self.wait(lambda e: e[0] == self.bot_acc and e[1] == "IncomingMsg", "command at bot")
        msg = self.rpc.get_message(self.bot_acc, e[2].msg_id)
        self.stickers.sticker_command(self.bot, self.bot_acc, SimpleNamespace(msg=msg, payload=""),
                                      skip_cooldown=True)
        self.check_answer("reply to an uncompressed .tgs, group", msg, time.monotonic())

    def test_tgs(self):
        self.round_trip("a.tgs", "File")

    def test_opaque_video(self):
        self.round_trip("a.mp4", "Video")

    def test_gif(self):
        self.round_trip("a.gif", "Gif")

    def test_animated_webp_sent_as_image(self):
        self.round_trip("a.webp", "Image")


if __name__ == "__main__":
    unittest.main()
