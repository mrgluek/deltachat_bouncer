"""/sticker with animations: the real converter (sticker_worker.py in its own process) and its limits."""
import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("DB_PATH", "test_sticker_anim.db")

import test_sticker  # noqa: E402  (stubs deltachat2 / deltabot_cli when they are not installed)
import state  # noqa: E402
import sticker_worker  # noqa: E402
import stickers  # noqa: E402

try:
    import imageio_ffmpeg
    import rlottie_python  # noqa: F401
    from PIL import Image, ImageDraw
    HAVE_CONVERTER = True
except ImportError:
    HAVE_CONVERTER = False


class AttrDict(dict):
    """A message as deltachat2 returns it: keys are attributes too."""
    __getattr__ = dict.__getitem__


def lottie(**extra) -> dict:
    """A 3 s circle that moves across the sticker."""
    ease = {"x": [0.5], "y": [0.5]}
    move = [{"t": 0, "s": [80, 256, 0], "i": ease, "o": ease}, {"t": 180, "s": [432, 256, 0]}]
    fixed = lambda v: {"a": 0, "k": v}  # noqa: E731
    layer = {"ty": 4, "ind": 1, "ip": 0, "op": 180, "st": 0,
             "ks": {"o": fixed(100), "r": fixed(0), "p": {"a": 1, "k": move}, "a": fixed([0, 0, 0]),
                    "s": fixed([100, 100, 100])},
             "shapes": [{"ty": "gr", "it": [
                 {"ty": "el", "p": fixed([0, 0]), "s": fixed([140, 140])},
                 {"ty": "fl", "c": fixed([1, 0.3, 0, 1]), "o": fixed(100)},
                 {"ty": "tr", "p": fixed([0, 0]), "a": fixed([0, 0]), "s": fixed([100, 100]), "r": fixed(0),
                  "o": fixed(100)}]}]}
    return {"v": "5.5.2", "fr": 60, "ip": 0, "op": 180, "w": 512, "h": 512, "layers": [layer], **extra}


def moving_frames(count=20, size=(400, 300)):
    frames = []
    for i in range(count):
        img = Image.new("RGBA", size, (0, 0, 0, 0))
        ImageDraw.Draw(img).ellipse((i * 10, 80, i * 10 + 120, 200), fill=(255, 80, 0, 255))
        frames.append(img)
    return frames


def make_input(folder: str, name: str) -> str:
    path = os.path.join(folder, name)
    ext = name.rsplit(".", 1)[1]
    if ext == "tgs":
        with open(path, "wb") as f:
            f.write(gzip.compress(json.dumps(lottie()).encode()))
    elif ext in ("gif", "webp"):
        frames = moving_frames()
        frames[0].save(path, save_all=True, append_images=frames[1:], duration=100, loop=0, disposal=2)
    else:
        subprocess.run([imageio_ffmpeg.get_ffmpeg_exe(), "-loglevel", "error", "-y", "-f", "lavfi", "-i",
                        "testsrc2=size=640x360:rate=25:duration=2", "-pix_fmt", "yuv420p", path], check=True)
    return path


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="dc_test_anim_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def out(self, name="out"):
        path = os.path.join(self.tmp, name)
        os.makedirs(path, exist_ok=True)
        return path


@unittest.skipUnless(HAVE_CONVERTER, "rlottie-python, imageio-ffmpeg and Pillow are needed")
class TestConversion(Base):
    def assert_animated(self, path):
        self.assertLessEqual(os.path.getsize(path), 250 * 1024)
        with Image.open(path) as img:
            self.assertEqual(img.format, "WEBP")
            self.assertGreater(img.n_frames, 5)
            total = 0
            for i in range(img.n_frames):
                img.seek(i)
                img.load()
                total += img.info["duration"]
        return total

    def test_each_input_becomes_an_animated_webp(self):
        for name, millis in (("a.gif", 2000), ("a.webp", 2000), ("a.tgs", 3000), ("a.mp4", 2000),
                             ("a.webm", 2000), ("a.mov", 2000), ("a.avi", 2000)):
            with self.subTest(name=name):
                src = make_input(self.tmp, name)
                path, note, err = stickers._make_sticker(src, self.out(name + ".d"), False)
                self.assertEqual((note, err), ("", ""))
                self.assertAlmostEqual(self.assert_animated(path), millis, delta=100)

    def test_a_picture_with_many_paths_is_drawn_whole(self):
        """Upstream rlottie's "shape content budget" silently drops shapes after 14 animated paths."""
        fixed = lambda v: {"a": 0, "k": v}  # noqa: E731
        transform = {"ty": "tr", "p": fixed([0, 0]), "a": fixed([0, 0]), "s": fixed([100, 100]), "r": fixed(0),
                     "o": fixed(100)}
        groups = []
        for i in range(40):
            x, y = 20 + 60 * (i % 8), 20 + 60 * (i // 8)
            square = {"c": True, "i": [[0, 0]] * 4, "o": [[0, 0]] * 4,
                      "v": [[x, y], [x + 40, y], [x + 40, y + 40], [x, y + 40]]}
            path = {"a": 1, "k": [{"t": 0, "s": [square], "i": {"x": 1, "y": 1}, "o": {"x": 0, "y": 0}},
                                  {"t": 60, "s": [square]}]}
            groups.append({"ty": "gr", "it": [{"ty": "sh", "ks": path},
                                              {"ty": "fl", "c": fixed([1, 0, 0, 1]), "o": fixed(100)}, transform]})
        picture = lottie()
        picture["layers"][0]["shapes"] = groups
        picture["layers"][0]["ks"]["p"] = fixed([0, 0, 0])
        src = os.path.join(self.tmp, "many.tgs")
        with open(src, "wb") as f:
            f.write(gzip.compress(json.dumps(picture).encode()))
        frame = sticker_worker.render_tgs(src, 0, still=True).convert("RGBA")
        missing = [i for i in range(40) if frame.getpixel((40 + 60 * (i % 8), 40 + 60 * (i // 8)))[3] == 0]
        self.assertEqual(missing, [])

    def test_without_a_sandbox_nothing_is_converted(self):
        for kind, expected in (("tgs", ""), ("video", ""), ("gif", "sticker.webp")):
            with patch("stickers._run_worker", return_value=sticker_worker.EXIT_NOSANDBOX) as worker, \
                    patch("stickers.convert_to_sticker_webp", return_value=(True, "")):
                path, note, err = stickers._make_animated(kind, "x", self.tmp, False)
            worker.assert_called_once()
            self.assertEqual(os.path.basename(path), expected)
            self.assertIn("Landlock", note or err)

    def test_transparency_survives(self):
        for name in ("a.gif", "a.tgs"):
            path, _, _ = stickers._make_sticker(make_input(self.tmp, name), self.out(name + ".d"), False)
            with Image.open(path) as img:
                self.assertEqual(img.convert("RGBA").getpixel((0, 0))[3], 0, name)

    def test_long_animation_is_cut_and_said(self):
        frames = moving_frames(30)
        src = os.path.join(self.tmp, "long.gif")
        frames[0].save(src, save_all=True, append_images=frames[1:], duration=500, loop=0, disposal=2)
        path, note, err = stickers._make_sticker(src, self.out(), False)
        self.assertEqual((note, err), (stickers.NOTE_TRIMMED, ""))
        self.assertEqual(self.assert_animated(path), 10000)

    def test_single_picture_gif_takes_the_static_path(self):
        src = os.path.join(self.tmp, "one.gif")
        moving_frames(1)[0].save(src)
        self.assertEqual(stickers.animation_kind(src), "")
        with patch("stickers._run_worker") as worker:
            path, note, err = stickers._make_sticker(src, self.out(), False)
        worker.assert_not_called()
        self.assertEqual((note, err), ("", ""))
        with Image.open(path) as img:
            self.assertEqual(max(img.size), 512)

    def test_bad_tgs_is_refused(self):
        bombs = {
            "bomb": gzip.compress(b" " * (sticker_worker.MAX_JSON_BYTES + 1)),
            "image asset": gzip.compress(json.dumps(lottie(assets=[{"id": "a", "u": "/etc/", "p": "passwd"}])).encode()),
            "too long": gzip.compress(json.dumps(lottie(op=60 * 60)).encode()),
            "not lottie": gzip.compress(b"hello"),
            "too big a file": b"\x1f\x8b" + b"0" * sticker_worker.MAX_TGS_BYTES,
        }
        for what, data in bombs.items():
            with self.subTest(what):
                src = os.path.join(self.tmp, "bad.tgs")
                with open(src, "wb") as f:
                    f.write(data)
                path, _, err = stickers._make_sticker(src, self.out(), False)
                self.assertEqual(path, "")
                self.assertIn("animation or video", err)

    def test_oversized_frame_gives_a_still_and_says_so(self):
        frames = [Image.new("P", (3000, 3000), i) for i in range(3)]
        for i, frame in enumerate(frames):
            frame.putpalette([0, 0, 0, 255, 0, 0, 0, 255, 0])
        src = os.path.join(self.tmp, "big.gif")
        frames[0].save(src, save_all=True, append_images=frames[1:], duration=100, loop=0)
        path, note, err = stickers._make_sticker(src, self.out(), False)
        self.assertEqual((note, err), (stickers.NOTE_FAILED, ""))
        with Image.open(path) as img:
            self.assertEqual(getattr(img, "n_frames", 1), 1)

    def test_timeout_kills_the_converter(self):
        src = make_input(self.tmp, "a.tgs")
        dest = os.path.join(self.out(), "x.webp")
        with patch.object(stickers, "ANIMATION_TGS_TIMEOUT", 0.001):
            self.assertEqual(stickers._run_worker("anim", "tgs", src, dest), -1)
        self.assertFalse(os.path.exists(dest))

    def test_rlottie_gets_the_checked_json(self):
        """With a repeated key Python checks the last value; rlottie must not see the first one."""
        raw = '{"assets":[{"id":"a","u":"/etc/","p":"passwd"}],' + json.dumps(lottie(assets=[]))[1:]
        text, _ = sticker_worker.load_lottie(gzip.compress(raw.encode()))
        self.assertNotIn("passwd", text)

    def test_video_that_does_not_fit_gives_a_still(self):
        src = make_input(self.tmp, "a.mp4")
        real = stickers._run_worker

        def unfit(mode, *args, **kwargs):
            return sticker_worker.EXIT_UNFIT if mode == "anim" else real(mode, *args, **kwargs)

        with patch("stickers._run_worker", side_effect=unfit):
            path, note, err = stickers._make_sticker(src, self.out(), False)
        self.assertEqual((note, err), (stickers.NOTE_UNFIT, ""))
        with Image.open(path) as img:
            self.assertEqual((img.format, max(img.size), getattr(img, "n_frames", 1)), ("WEBP", 512, 1))


class TestFrames(Base):
    """The raw frames between the confined decoder and background removal."""

    @unittest.skipUnless(HAVE_CONVERTER, "Pillow is needed")
    def test_round_trip_and_checks(self):
        frames = moving_frames(3, size=(40, 30))
        data = sticker_worker.pack_frames(frames, [100, 200, 300])
        back, durations = sticker_worker.unpack_frames(data)
        self.assertEqual(durations, [100, 200, 300])
        self.assertEqual([f.tobytes() for f in back], [f.tobytes() for f in frames])
        head = sticker_worker._FRAMES_HEAD
        for bad in (data[:-1], data + b"x", b"XXXX" + data[4:],
                    head.pack(sticker_worker.FRAMES_MAGIC, 10_000, 10_000, 1),
                    head.pack(sticker_worker.FRAMES_MAGIC, 4, 4, 10_000)):
            with self.assertRaises(Exception):
                sticker_worker.unpack_frames(bad)

    def test_the_user_file_never_reaches_the_unconfined_run(self):
        runs = []

        def run(mode, kind, src, dest):
            runs.append((mode, os.path.basename(src)))
            with open(dest, "wb") as f:
                f.write(b"x")
            return sticker_worker.EXIT_TRIMMED if mode == "frames" else 0

        with patch("stickers._run_worker", side_effect=run):
            _, note, err = stickers._make_animated("video", "/data/user.mp4", self.tmp, True)
        self.assertEqual(runs, [("frames", "user.mp4"), ("nobg", "frames.raw")])
        self.assertEqual((note, err), (stickers.NOTE_TRIMMED, ""))


class TestLimits(Base):
    def test_kinds_by_first_bytes(self):
        cases = {
            b"\x1f\x8b\x08\x00" + b"0" * 20: "tgs",
            b"\x00\x00\x00\x18ftypisom" + b"0" * 20: "video",
            b"\x00\x00\x00\x18ftypavif" + b"0" * 20: "",
            b"\x00\x00\x00\x18ftypheic" + b"0" * 20: "",
            b"\x1a\x45\xdf\xa3" + b"0" * 20: "video",
            b"RIFF\x00\x00\x00\x00AVI LIST" + b"0" * 20: "video",
            b"RIFF\x00\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x02" + b"0" * 9: "webp",
            b"RIFF\x00\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x10" + b"0" * 9: "",
            b"#EXTM3U\nfile:///etc/passwd\n": "",
            b"\x89PNG\r\n\x1a\n" + b"0" * 20: "",
            b"": "",
        }
        for i, (data, kind) in enumerate(cases.items()):
            path = os.path.join(self.tmp, str(i))
            with open(path, "wb") as f:
                f.write(data)
            self.assertEqual(stickers.animation_kind(path), kind, data[:16])

    def test_ffmpeg_reads_local_video_only(self):
        src = os.path.join(self.tmp, "v")
        with open(src, "wb") as f:
            f.write(b"\x1a\x45\xdf\xa3 V_VP9")
        cmd = sticker_worker.ffmpeg_command("ffmpeg", src, 384, 24, 10)
        self.assertEqual(cmd[cmd.index("-protocol_whitelist") + 1], "file,pipe")
        self.assertEqual(cmd[cmd.index("-i") + 1], "file:" + src)
        self.assertEqual(cmd[cmd.index("-f") + 1], "matroska")
        self.assertIn("libvpx-vp9", cmd[cmd.index("-i") - 2:cmd.index("-i")])
        for option in ("-format_whitelist", "-codec_whitelist", "-max_pixels", "-t"):
            self.assertIn(option, cmd)

    def test_converter_gets_no_secrets(self):
        with patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "secret", "DB_PATH": "/data/bouncer.db",
                                     "U2NET_HOME": "/data/u2net"}):
            env = stickers._child_env(self.tmp)
        self.assertNotIn("VIRUSTOTAL_API_KEY", env)
        self.assertNotIn("DB_PATH", env)
        self.assertEqual((env["HOME"], env["U2NET_HOME"]), (self.tmp, "/data/u2net"))

    def test_one_conversion_at_a_time_and_a_bounded_queue(self):
        """30 requests at once: at most one converter runs, at most ANIMATION_MAX_JOBS are accepted."""
        lock, running, peak, calls = threading.Lock(), [0], [0], [0]
        release, results = threading.Event(), []

        def convert(kind, src, temp_dir, remove_bg):
            with lock:
                running[0] += 1
                calls[0] += 1
                peak[0] = max(peak[0], running[0])
            release.wait(10)
            with lock:
                running[0] -= 1
            return "sticker", "", ""

        with patch("stickers.animation_kind", return_value="gif"), patch("stickers._make_animated", side_effect=convert):
            threads = [threading.Thread(target=lambda: results.append(stickers._make_sticker("x", self.tmp, False)))
                       for _ in range(30)]
            for t in threads:
                t.start()
            deadline = time.time() + 10
            while len(results) < 30 - stickers.ANIMATION_MAX_JOBS and time.time() < deadline:
                time.sleep(0.01)
            release.set()
            for t in threads:
                t.join(10)
        self.assertEqual(peak[0], 1)
        self.assertEqual(calls[0], stickers.ANIMATION_MAX_JOBS)
        busy = [r for r in results if not r[0]]
        self.assertEqual(len(busy), 30 - stickers.ANIMATION_MAX_JOBS)
        self.assertIn("Try again", busy[0][2])
        # every slot was given back
        with patch("stickers.animation_kind", return_value="gif"), patch("stickers._make_animated", return_value=("s", "", "")):
            for _ in range(stickers.ANIMATION_MAX_JOBS + 1):
                self.assertEqual(stickers._make_sticker("x", self.tmp, False)[0], "s")

    def test_animated_nobg_holds_the_rembg_lock(self):
        held = []

        def convert(*args):
            held.append(state._rembg_global_lock.locked())
            return "s", "", ""

        with patch("stickers.animation_kind", return_value="gif"), patch("stickers._make_animated", side_effect=convert), \
                patch.dict(os.environ, {"ENABLE_REMBG": "true"}):
            stickers._make_sticker("x", self.tmp, True)
        self.assertEqual(held, [True])

    def test_switched_off(self):
        for env, remove_bg in (({"STICKER_ANIMATION": "0"}, False), ({"ENABLE_REMBG": "false"}, True)):
            with patch.dict(os.environ, env), patch("stickers.animation_kind", return_value="gif"), \
                    patch("stickers._make_animated") as animated, \
                    patch("stickers.convert_to_sticker_webp", return_value=(True, "")) as static:
                stickers._make_sticker("x", self.tmp, remove_bg)
            animated.assert_not_called()
            static.assert_called_once()

    def test_note_follows_the_sticker(self):
        order = MagicMock()
        with patch("stickers._make_sticker", return_value=("s.webp", stickers.NOTE_UNFIT, "")), \
                patch("stickers._send_sticker", order.sticker), patch("dc_helpers._send", order.text), \
                patch("dc_helpers._react"):
            stickers._bg_sticker_worker(MagicMock(), 1, 2, 3, {"path": "a.gif"}, False)
        self.assertEqual([c[0] for c in order.mock_calls], ["sticker", "text"])
        self.assertEqual(order.text.call_args[0][3], stickers.NOTE_UNFIT)

    def test_reply_to_a_tgs_converts_the_quoted_file(self):
        """/sticker as a reply to a .tgs that came as a File or as a Sticker (the command is the same in a
        group and in a private chat: only the chat id differs)."""
        src = os.path.join(self.tmp, "halloweenAni_010.tgs")
        with open(src, "wb") as f:
            f.write(gzip.compress(json.dumps(lottie()).encode()))
        for view_type, chat_id in (("File", 301), ("File", 302), ("Sticker", 303), ("Sticker", 304)):
            with self.subTest(view_type=view_type, chat_id=chat_id):
                state._chat_sticker_anti_spam.clear()
                bot = MagicMock()
                bot.rpc.get_message.return_value = AttrDict(id=50, file=src, file_name="halloweenAni_010.tgs",
                                                            view_type=view_type, file_bytes=300, download_state="Done")
                msg = AttrDict(id=60, chat_id=chat_id, from_id=10, text="/sticker", file=None, file_name=None,
                               file_bytes=0, view_type="Text", download_state="Done",
                               quote={"kind": "WithMessage", "message_id": 50})
                with patch("dc_helpers._is_dc_admin", return_value=True), patch("dc_helpers._react") as react, \
                        patch("stickers._send_sticker") as send, patch("dc_helpers._send") as text, \
                        patch("stickers._make_sticker", return_value=("out.webp", "", "")) as make, \
                        patch("threading.Thread", side_effect=test_sticker._make_sync_thread):
                    stickers.sticker_command(bot, 1, AttrDict(msg=msg, payload=""))
                bot.rpc.get_message.assert_called_with(1, 50)
                self.assertEqual(make.call_args[0][0], src)
                self.assertEqual(stickers.animation_kind(src), "tgs")
                self.assertEqual(send.call_args[0][2:4], (chat_id, "out.webp"))
                react.assert_called_with(bot, 1, 60, "☑️")
                text.assert_not_called()

    def test_the_download_does_not_run_in_the_event_thread(self):
        msg = AttrDict(id=1, chat_id=401, from_id=10, file=None, file_name="v.mp4", file_bytes=5_000_000,
                       download_state="Available", quote=None)
        state._chat_sticker_anti_spam.clear()
        with patch("dc_helpers._is_dc_admin", return_value=True), patch("dc_helpers._get_msg_file_info") as info, \
                patch("threading.Thread") as thread:
            stickers.sticker_command(MagicMock(), 1, AttrDict(msg=msg, payload=""))
        info.assert_not_called()
        thread.return_value.start.assert_called_once()
        stickers._sticker_jobs.release()          # the mocked thread never ran

    def test_bounded_number_of_sticker_jobs(self):
        msg = AttrDict(id=1, chat_id=402, from_id=10, file="/x.gif", file_name="x.gif", file_bytes=5, quote=None)
        state._chat_sticker_anti_spam.clear()
        with patch("dc_helpers._is_dc_admin", return_value=True), patch("dc_helpers._send") as send, \
                patch("threading.Thread") as thread:
            for _ in range(stickers.STICKER_MAX_JOBS + 3):
                stickers.sticker_command(MagicMock(), 1, AttrDict(msg=msg, payload=""))
        self.assertEqual(thread.call_count, stickers.STICKER_MAX_JOBS)
        self.assertEqual(send.call_count, 3)
        for _ in range(stickers.STICKER_MAX_JOBS):
            stickers._sticker_jobs.release()

    def test_too_large_file_is_not_downloaded(self):
        event = MagicMock()
        event.payload = ""
        event.msg.quote = None
        event.msg.file = "/x/huge.mp4"
        with patch("dc_helpers._get_msg_file_info", return_value={"skipped": True}) as info, \
                patch("dc_helpers._send") as send, patch("dc_helpers._is_dc_admin", return_value=True), \
                patch("stickers._bg_sticker_worker") as convert, \
                patch("threading.Thread", side_effect=test_sticker._make_sync_thread):
            stickers.sticker_command(MagicMock(), 1, event)
        self.assertEqual(info.call_args[1]["max_bytes"], 25 * 1024 * 1024)
        self.assertIn("too large", send.call_args[0][3])
        convert.assert_not_called()


LINUX = sys.platform.startswith("linux")


@unittest.skipUnless(LINUX, "Landlock and seccomp are Linux")
class TestSandbox(Base):
    """What the converter can still do after confine(), tried in a process of its own."""

    PROBE = """
import json, os, socket, subprocess, sys
sys.path.insert(0, sys.argv[1])
import sticker_sandbox
sticker_sandbox.drop_root()
confined = sticker_sandbox.restrict([sys.argv[2]])
def can(f):
    try:
        f()
        return True
    except (OSError, subprocess.SubprocessError):
        return False
print(json.dumps({
    "confined": confined, "uid": os.geteuid(),
    "input": can(lambda: open(sys.argv[2] + "/in").read()),
    "secret": can(lambda: open(sys.argv[3]).read()),
    "parent environ": can(lambda: open("/proc/%d/environ" % os.getppid()).read()),
    "write": can(lambda: open(sys.argv[2] + "/new", "w")),
    "symlink": can(lambda: os.symlink(sys.argv[3], sys.argv[2] + "/link")),
    "tcp": can(lambda: socket.socket()),
    "udp": can(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM)),
    "unix": can(lambda: socket.socket(socket.AF_UNIX)),
    "child secret": subprocess.run(["/bin/cat", sys.argv[3]], capture_output=True).returncode == 0,
    "signal the bot": can(lambda: os.kill(os.getppid(), 0)),
    "truncate": can(lambda: os.truncate(sys.argv[3], 0)),
    "chmod": can(lambda: os.chmod(sys.argv[2] + "/in", 0)),
}))
"""

    def test_nothing_of_the_bot_is_within_reach(self):
        work, data = self.out("work"), self.out("data")
        secret = os.path.join(data, "bouncer.db")
        for path, text in ((os.path.join(work, "in"), "input"), (secret, "secret")):
            with open(path, "w") as f:
                f.write(text)
            os.chmod(path, 0o666)
        for folder in (self.tmp, work, data):
            os.chmod(folder, 0o777)              # so that only the sandbox is in the way
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        res = subprocess.run([sys.executable, "-B", "-c", self.PROBE, here, work, secret], capture_output=True,
                             text=True, timeout=30)
        got = json.loads(res.stdout)
        if not got.pop("confined"):
            self.skipTest("this kernel has no Landlock")
        self.assertNotEqual(got.pop("uid"), 0)
        self.assertEqual(got, {"input": True, "secret": False, "parent environ": False, "write": False,
                               "symlink": False, "tcp": False, "udp": False, "unix": False, "child secret": False,
                               "signal the bot": False, "truncate": False, "chmod": False})


if __name__ == "__main__":
    unittest.main()
