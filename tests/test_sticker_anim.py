"""/sticker with animations: the real converter (sticker_worker.py in its own process) and its limits."""
import gzip
import io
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
import dc_helpers  # noqa: E402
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


def plain_tgs() -> bytes:
    """A .tgs as one reached the bot in production (2026-12-23, halloweenAni_010.tgs): plain Lottie JSON with a
    "tgs" key, NOT gzipped."""
    return json.dumps({"tgs": 1, **lottie(nm="pumpkin", ddd=0, assets=[])}, separators=(",", ":")).encode()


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


def built_rlottie() -> bool:
    """True where build_rlottie.sh replaced the wheel's library (the image and CI)."""
    try:
        import rlottie_python
    except ImportError:
        return False
    return os.path.exists(os.path.join(os.path.dirname(rlottie_python.__file__), "librlottie.commit"))


def dashed(dash: float) -> dict:
    """A circle with a dashed stroke; a tiny dash makes a path of more points than rlottie's rasteriser takes."""
    fixed = lambda v: {"a": 0, "k": v}  # noqa: E731
    picture = lottie()
    group = picture["layers"][0]["shapes"][0]["it"]
    group[1] = {"ty": "st", "c": fixed([1, 0, 0, 1]), "o": fixed(100), "w": fixed(10),
                "d": [{"n": "d", "v": fixed(dash)}, {"n": "g", "v": fixed(dash)}]}
    return picture


def reset_sticker_state():
    state._sender_pending.clear()
    state._chat_sticker_anti_spam.clear()
    state._chat_stickernobg_anti_spam.clear()
    stickers._timed_out.clear()
    stickers._animating.clear()


class Base(unittest.TestCase):
    def setUp(self):
        reset_sticker_state()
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
            "plain, too big": b'{"tgs":1,' + b" " * sticker_worker.MAX_JSON_BYTES,
            "plain, image asset": json.dumps({"tgs": 1, **lottie(assets=[{"id": "a", "p": "x.png"}])}).encode(),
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

    def test_bot_never_decodes_a_gif_or_webp_the_converter_failed_on(self):
        """A file that crashes the confined converter must not be opened by Pillow in the bot."""
        for name in ("a.gif", "a.webp"):
            src = make_input(self.tmp, name)
            real = stickers._run_worker

            def crash(mode, *args):
                return -11 if mode == "anim" else real(mode, *args)

            opened = []
            real_open = stickers.open_image

            def spy(path):
                opened.append(os.path.basename(path))
                return real_open(path)

            with patch("stickers._run_worker", side_effect=crash), patch("stickers.open_image", side_effect=spy), \
                    patch("PIL.Image.open", wraps=Image.open) as pil:
                path, note, err = stickers._make_sticker(src, self.out(name + ".d"), False)
            self.assertEqual((note, err), (stickers.NOTE_FAILED, ""), name)
            self.assertTrue(path)
            self.assertEqual(opened, ["frame.png"], name)
            self.assertNotIn(src, [c.args[0] for c in pil.call_args_list])

    def test_crash_in_both_runs_is_an_error_not_a_decode_in_the_bot(self):
        src = make_input(self.tmp, "a.gif")
        with patch("stickers._run_worker", return_value=-11), patch("stickers.convert_to_sticker_webp") as static:
            path, _, err = stickers._make_sticker(src, self.out(), False)
        static.assert_not_called()
        self.assertEqual((path, err), ("", stickers.ERROR_TOO_SLOW))

    def test_the_note_about_cutting_does_not_name_a_length(self):
        self.assertNotRegex(stickers.NOTE_TRIMMED, r"\d")

    @unittest.skipUnless(built_rlottie(), "the wheel's library has the hang; build_rlottie.sh fixes it")
    def test_a_path_with_too_many_points_does_not_hang(self):
        src = os.path.join(self.tmp, "dash.tgs")
        with open(src, "wb") as f:
            f.write(gzip.compress(json.dumps(dashed(0.01)).encode()))
        started = time.monotonic()
        code = stickers._run_worker("anim", "tgs", src, os.path.join(self.out(), "x.webp"))
        self.assertNotEqual(code, -1)
        self.assertLess(time.monotonic() - started, stickers.ANIMATION_TGS_TIMEOUT)


class TestGifWalk(Base):
    @unittest.skipUnless(HAVE_CONVERTER, "Pillow is needed")
    def test_counts_pictures_without_a_decoder(self):
        for count, expected in ((1, False), (2, True), (20, True)):
            path = os.path.join(self.tmp, f"{count}.gif")
            frames = moving_frames(count)
            frames[0].save(path, save_all=count > 1, append_images=frames[1:], duration=100, loop=0, comment=b"x" * 600)
            with patch("PIL.Image.open") as pil:
                self.assertEqual(stickers._gif_is_animated(path), expected, count)
            pil.assert_not_called()

    def test_broken_and_endless_files(self):
        cases = {b"GIF89a": False, b"GIF89a" + b"\0" * 7: False, b"GIF89a" + b"\0" * 7 + b",": False,
                 b"GIF89a" + b"\0" * 7 + b"!\xfe" + b"\x01a" * 100: True}
        for i, (data, expected) in enumerate(cases.items()):
            path = os.path.join(self.tmp, str(i))
            with open(path, "wb") as f:
                f.write(data)
            self.assertEqual(stickers._gif_is_animated(path, max_blocks=50), expected, data[:20])


class TestQueues(Base):
    """One sender, one kind of job or one bad file must not switch /sticker off for everyone else."""

    def command(self, sender, chat, remove_bg=False, bot=None):
        msg = AttrDict(id=chat, chat_id=chat, from_id=sender, file="/x.gif", file_name="x.gif", file_bytes=5,
                       quote=None)
        handler = stickers.stickernobg_command if remove_bg else stickers.sticker_command
        handler(bot or MagicMock(), 1, AttrDict(msg=msg, payload=""))

    def held_threads(self):
        """Threads that are accepted and never run: their places stay taken."""
        started = []
        return started, patch("threading.Thread",
                              side_effect=lambda **kw: started.append(kw) or MagicMock())

    def run_held(self, started):
        with patch("dc_helpers._get_msg_file_info", return_value=None), patch("dc_helpers._send"):
            for kw in started:
                kw["target"](*kw["args"])

    def test_one_sender_holds_two_places_and_gets_them_back(self):
        started, threads = self.held_threads()
        with patch("dc_helpers._is_dc_admin", return_value=True), patch("dc_helpers._send") as send, threads:
            for chat in range(5):
                self.command(7, 500 + chat)
            self.command(8, 600)                       # somebody else is not affected
        self.assertEqual(len(started), 3)
        self.assertEqual(send.call_count, 3)
        self.assertIn("already have stickers", send.call_args[0][3])
        self.run_held(started)
        self.assertEqual(state._sender_pending, {})

    def test_stickernobg_cannot_use_up_the_places_of_sticker(self):
        started, threads = self.held_threads()
        with patch("dc_helpers._is_dc_admin", return_value=True), patch("dc_helpers._send") as send, threads:
            for sender in range(stickers.NOBG_MAX_JOBS + 4):
                self.command(100 + sender, 700 + sender, remove_bg=True)
            self.assertEqual(len(started), stickers.NOBG_MAX_JOBS)
            send.reset_mock()
            for sender in range(stickers.STICKER_MAX_JOBS):
                self.command(200 + sender, 800 + sender)
            send.assert_not_called()
        self.run_held(started)
        for queue, size in ((stickers._sticker_jobs, stickers.STICKER_MAX_JOBS),
                            (stickers._nobg_jobs, stickers.NOBG_MAX_JOBS)):
            self.assertEqual([queue.acquire(blocking=False) for _ in range(size + 1)], [True] * size + [False])
            for _ in range(size):
                queue.release()

    def files(self, count):
        paths = []
        for i in range(count):
            path = os.path.join(self.tmp, f"{i}.tgs")
            with open(path, "wb") as f:
                f.write(b"\x1f\x8b" + bytes([i]))
            paths.append(path)
        return paths

    def test_waiting_animations_free_the_picture_places_and_one_sender_has_one(self):
        release, running = threading.Event(), threading.Event()

        def slow(*args):
            running.set()
            release.wait(10)
            return "s", "", ""

        results, places = [], [stickers._Place(MagicMock()) for _ in range(3)]
        queues = [p._queue for p in places]
        paths = self.files(3)
        with patch("stickers._make_animated", side_effect=slow):
            first = threading.Thread(target=lambda: stickers._make_sticker(paths[0], self.tmp, False, 1, places[0]))
            first.start()
            self.assertTrue(running.wait(10))
            queues[0].release.assert_called_once()      # converting: no longer a picture sticker
            results.append(stickers._make_sticker(paths[1], self.tmp, False, 1, places[1]))
            self.assertIn("already have an animated", results[0][2])
            queues[1].release.assert_not_called()
            other = threading.Thread(target=lambda: stickers._make_sticker(paths[2], self.tmp, False, 2, places[2]))
            other.start()
            deadline = time.time() + 10
            while not queues[2].release.called and time.time() < deadline:
                time.sleep(0.01)
            queues[2].release.assert_called_once()      # waiting for the slot, not holding a picture place
            release.set()
            first.join(10)
            other.join(10)
        self.assertEqual(stickers._animating, set())

    def test_the_rembg_lock_is_held_only_while_rembg_runs(self):
        held = []

        def worker(mode, kind, src, dest):
            held.append((mode, state._rembg_global_lock.locked()))
            with open(dest, "wb") as f:
                f.write(b"x")
            return 0

        with patch("stickers._run_worker", side_effect=worker):
            stickers._make_animated("video", "v.mp4", self.tmp, True)
            stickers._make_animated("tgs", "a.tgs", self.tmp, True)
        self.assertEqual(held, [("frames", False), ("nobg", True), ("anim", False)])

    def test_plain_nobg_is_not_blocked_by_an_animation_that_decodes(self):
        decoding, release = threading.Event(), threading.Event()

        def worker(mode, *args):
            decoding.set()
            release.wait(10)
            return sticker_worker.EXIT_BAD

        anim = self.files(1)[0]
        with patch("stickers._run_worker", side_effect=worker):
            job = threading.Thread(target=lambda: stickers._make_sticker(anim, self.tmp, True, 1))
            job.start()
            self.assertTrue(decoding.wait(10))
            with patch("stickers.animation_kind", return_value=""), \
                    patch("stickers.convert_to_sticker_webp", return_value=(True, "")):
                done = []
                photo = threading.Thread(target=lambda: done.append(
                    stickers._make_sticker("photo.jpg", self.out(), True, 2)))
                photo.start()
                photo.join(5)                  # must not wait for the animation that is decoding
            path = done and done[0][0]
            self.assertTrue(path)
            release.set()
            job.join(10)

    def test_a_file_that_ran_out_of_time_is_refused_for_ten_minutes(self):
        src = self.files(1)[0]
        with patch("stickers._run_worker", return_value=-1) as worker:
            _, _, err = stickers._make_sticker(src, self.out("1"), False, 1)
            self.assertEqual(err, stickers.ERROR_TOO_SLOW)
            self.assertEqual([c.args[0] for c in worker.call_args_list], ["anim", "still"])
            worker.reset_mock()
            _, _, err = stickers._make_sticker(src, self.out("2"), False, 2)      # another account, same file
            self.assertEqual(err, stickers.ERROR_TOO_SLOW_AGAIN)
            worker.assert_not_called()
            with patch("time.monotonic", return_value=time.monotonic() + stickers.TIMEOUT_MEMORY_SECONDS + 1):
                stickers._make_sticker(src, self.out("3"), False, 2)
            self.assertTrue(worker.called)

    def test_only_a_timeout_of_the_file_is_remembered(self):
        src = self.files(1)[0]
        for code in (sticker_worker.EXIT_BAD, sticker_worker.EXIT_UNFIT, -11, sticker_worker.EXIT_NOSANDBOX):
            with patch("stickers._run_worker", return_value=code):
                stickers._make_sticker(src, self.out(), False)
            self.assertEqual(stickers._timed_out, {}, code)

        def slow_rembg(mode, *args):
            return -1 if mode == "nobg" else 0 if mode == "frames" else sticker_worker.EXIT_BAD

        with patch("stickers._run_worker", side_effect=slow_rembg):
            stickers._make_animated("video", src, self.out(), True, "nobg-slow")
        self.assertEqual(stickers._timed_out, {})
        for i in range(stickers.TIMEOUT_MEMORY_SIZE + 10):
            stickers._remember_timeout(str(i))
        self.assertEqual(len(stickers._timed_out), stickers.TIMEOUT_MEMORY_SIZE)

    @unittest.skipIf(not hasattr(os, "killpg"), "process groups are POSIX")
    def test_nothing_of_the_converter_outlives_it(self):
        """A child left behind by the converter is killed, also when the converter ends normally."""
        pid_file = os.path.join(self.tmp, "pid")
        fake = os.path.join(self.tmp, "fake_worker.py")
        with open(fake, "w") as f:
            f.write("import subprocess, sys\n"
                    "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                    f"open({pid_file!r}, 'w').write(str(p.pid))\n"
                    "sys.exit(4)\n")
        src = self.files(1)[0]
        with patch.object(sticker_worker, "__file__", fake):
            self.assertEqual(stickers._run_worker("anim", "tgs", src, os.path.join(self.out(), "x")), 4)
        with open(pid_file) as f:
            pid = int(f.read())

        def alive():
            try:
                with open(f"/proc/{pid}/stat") as f:
                    return f.read().rsplit(")", 1)[1].split()[0] != "Z"
            except FileNotFoundError:
                pass
            try:
                os.kill(pid, 0)
                return not sys.platform.startswith("linux")
            except ProcessLookupError:
                return False

        deadline = time.time() + 10
        while alive() and time.time() < deadline:
            time.sleep(0.05)
        self.assertFalse(alive())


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


class TestPlainTgs(Base):
    """The production case of 2.60.0: "/sticker" replying, in a group, to a File halloweenAni_010.tgs that is not
    compressed. It went to Pillow, and the chat got the server's blob path in the error."""

    def reply(self, data, name="halloweenAni_010.tgs", command="sticker_command"):
        """Runs the real handler; only the RPC and the sending are replaced. (stickers sent, texts sent)."""
        reset_sticker_state()
        blobs = os.path.join(self.tmp, "accounts", "6e3bf7ea", "dc.db-blobs")
        os.makedirs(blobs, exist_ok=True)
        blob = os.path.join(blobs, "22bf0fb46d352b8cc3ea74925934557" + os.path.splitext(name)[1])
        with open(blob, "wb") as f:
            f.write(data)
        bot = MagicMock()
        bot.rpc.get_message.return_value = AttrDict(id=339048, file=blob, file_name=name, view_type="File",
                                                    file_bytes=len(data), download_state="Done")
        msg = AttrDict(id=339269, chat_id=11, from_id=10, text="/sticker", file=None, file_name=None, file_bytes=0,
                       view_type="Text", download_state="Done",
                       quote={"kind": "WithMessage", "message_id": 339048})
        sent, texts = [], []

        def keep(_bot, _accid, _chat, path, **kwargs):
            with open(path, "rb") as f:
                sent.append(f.read())

        with patch("dc_helpers._is_dc_admin", return_value=True), patch("dc_helpers._react"), \
                patch("stickers._send_sticker", side_effect=keep), \
                patch("dc_helpers._send", side_effect=lambda _b, _a, _c, text, **kw: texts.append(text)), \
                patch("threading.Thread", side_effect=test_sticker._make_sync_thread):
            getattr(stickers, command)(bot, 1, AttrDict(msg=msg, payload=""))
        for text in texts:
            self.assert_nothing_of_the_server(text)
        return sent, texts

    def assert_nothing_of_the_server(self, text):
        for secret in (self.tmp, "dc.db-blobs", "22bf0fb4", "accounts", "/root", "Traceback", "Error:",
                       "cannot identify", "Errno"):
            self.assertNotIn(secret, text)

    @unittest.skipUnless(HAVE_CONVERTER, "rlottie-python, imageio-ffmpeg and Pillow are needed")
    def test_reply_to_an_uncompressed_tgs_gives_an_animated_sticker(self):
        for command in ("sticker_command", "stickernobg_command"):
            with self.subTest(command=command), patch("stickers.open_image") as pillow_in_bot:
                sent, texts = self.reply(plain_tgs(), command=command)
                self.assertEqual(texts, [])
                pillow_in_bot.assert_not_called()
                self.assertEqual(len(sent), 1)
                with Image.open(io.BytesIO(sent[0])) as img:
                    self.assertEqual(img.format, "WEBP")
                    self.assertGreater(img.n_frames, 20)

    def test_a_tgs_never_reaches_pillow(self):
        """Whatever is in it and whatever is switched off."""
        cases = {
            "compressed": gzip.compress(plain_tgs()), "plain": plain_tgs(), "a picture renamed": b"\x89PNG\r\n",
            "nonsense": b"hello", "empty": b"",
        }
        for what, data in cases.items():
            for env in ({}, {"STICKER_ANIMATION": "0"}, {"ENABLE_REMBG": "false"}):
                for command in ("sticker_command", "stickernobg_command"):
                    with self.subTest(what=what, env=env, command=command), patch.dict(os.environ, env), \
                            patch("stickers._run_worker", return_value=sticker_worker.EXIT_BAD), \
                            patch("stickers.open_image") as pillow_in_bot, patch("subprocess.run") as rembg_tool:
                        sent, texts = self.reply(data, command=command)
                        pillow_in_bot.assert_not_called()
                        rembg_tool.assert_not_called()
                        self.assertEqual(sent, [])
                        self.assertEqual(len(texts), 1)
        with patch("stickers.open_image") as pillow_in_bot:
            ok, error = stickers.convert_to_sticker_webp(os.path.join(self.tmp, "A.TGS"), "out.webp")
        self.assertFalse(ok)
        pillow_in_bot.assert_not_called()

    def test_switched_off_or_unavailable_is_said_plainly(self):
        with patch.dict(os.environ, {"STICKER_ANIMATION": "0"}):
            _, texts = self.reply(plain_tgs())
            self.assertEqual(texts, [f"❌ {stickers.ERROR_SWITCHED_OFF}"])
            _, texts = self.reply(b"\x00\x00\x00\x18ftypisom" + b"0" * 40, name="clip.mp4")
            self.assertEqual(texts, [f"❌ {stickers.ERROR_SWITCHED_OFF}"])
        with patch("stickers._run_worker", return_value=sticker_worker.EXIT_UNAVAILABLE) as worker:
            _, texts = self.reply(plain_tgs())
        self.assertEqual(texts, [f"❌ {stickers.ERROR_UNAVAILABLE}"])
        worker.assert_called_once()

    @unittest.skipUnless(HAVE_CONVERTER, "Pillow is needed")
    def test_a_converter_without_its_library_says_so(self):
        """sticker_worker.py's own exit status when rlottie cannot be loaded."""
        src = os.path.join(self.tmp, "a.tgs")
        with open(src, "wb") as f:
            f.write(plain_tgs())
        with patch.dict(sys.modules, {"rlottie_python": None}):
            with self.assertRaises(sticker_worker.Unavailable):
                sticker_worker.render_tgs(src, sticker_worker.MAX_BYTES, still=False)

    def test_no_error_shows_paths_or_exception_texts(self):
        secret = "/root/.config/bouncer/accounts/6e3b/dc.db-blobs/22bf0fb4.jpg"
        boom = OSError(2, "No such file or directory", secret)
        failures = {
            "a picture Pillow cannot read": patch("stickers.open_image", side_effect=boom),
            "the job": patch("stickers._make_sticker", side_effect=boom),
            "sending": patch("stickers._make_sticker", side_effect=ValueError(secret)),
            "download": patch("dc_helpers._get_msg_file_info", side_effect=boom),
            "rembg tool": patch("subprocess.run", return_value=MagicMock(
                returncode=1, stderr=f"Traceback: {secret}", stdout=secret)),
            "rembg tool not started": patch("subprocess.run", side_effect=boom),
        }
        for what, failure in failures.items():
            with self.subTest(what), failure:
                command = "stickernobg_command" if what.startswith("rembg") else "sticker_command"
                sent, texts = self.reply(b"not a picture", name="photo.jpg", command=command)
                self.assertEqual(sent, [])
                self.assertEqual(len(texts), 1, texts)
                self.assertNotIn(secret, texts[0])


class TestLimits(Base):
    def test_kinds_by_first_bytes(self):
        cases = {
            b"\x1f\x8b\x08\x00" + b"0" * 20: "tgs",
            b'{"tgs":1,"v":"5.5.2","fr":30}': "tgs",
            b'\xef\xbb\xbf{"tgs":1}': "tgs",
            b'{"v":"5.5.2"}': "",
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

    def test_no_priority_or_group_syscall_is_left_open(self):
        import sticker_sandbox
        for machine, (_arch, numbers) in sticker_sandbox._ARCH.items():
            for name in ("shmget", "semget", "msgget", "mq_open", "memfd_create", "setsid", "setpgid", "setpriority",
                         "sched_setscheduler", "sched_setparam", "sched_setattr", "sched_setaffinity", "ioprio_set"):
                self.assertIn(name, sticker_sandbox._DENIED)
                self.assertIn(name, numbers, f"{machine}: {name}")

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
        src = os.path.join(self.tmp, "x.gif")
        with open(src, "wb") as f:
            f.write(b"x")

        def convert(kind, src, temp_dir, remove_bg, digest):
            with lock:
                running[0] += 1
                calls[0] += 1
                peak[0] = max(peak[0], running[0])
            release.wait(10)
            with lock:
                running[0] -= 1
            return "sticker", "", ""

        with patch("stickers.animation_kind", return_value="gif"), patch("stickers._make_animated", side_effect=convert):
            threads = [threading.Thread(target=lambda: results.append(stickers._make_sticker(src, self.tmp, False)))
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
                self.assertEqual(stickers._make_sticker(src, self.tmp, False)[0], "s")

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
        with patch("dc_helpers._is_dc_admin", return_value=True), patch("dc_helpers._send") as send, \
                patch("threading.Thread") as thread:
            for sender in range(stickers.STICKER_MAX_JOBS + 3):
                msg = AttrDict(id=1, chat_id=4000 + sender, from_id=sender, file="/x.gif", file_name="x.gif",
                               file_bytes=5, quote=None)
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
import ctypes, json, os, socket, subprocess, sys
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
libc = ctypes.CDLL(None, use_errno=True)
def call(result):
    if result == -1:
        raise OSError(ctypes.get_errno(), "")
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
    "shared memory": can(lambda: call(libc.shmget(0, 1 << 20, 0o1600))),
    "semaphores": can(lambda: call(libc.semget(0, 1, 0o1600))),
    "message queue": can(lambda: call(libc.msgget(0, 0o1600))),
    "posix queue": can(lambda: call(libc.mq_open(b"/probe", os.O_CREAT | os.O_RDWR, 0o600, None))),
    "memfd": can(lambda: os.memfd_create("probe")),
    "new session": can(os.setsid),
    "new group": can(lambda: os.setpgid(0, 0)),
    "slow the bot": can(lambda: os.setpriority(os.PRIO_PROCESS, os.getppid(), 19)),
    "idle the bot": can(lambda: os.sched_setscheduler(os.getppid(), os.SCHED_IDLE, os.sched_param(0))),
    "pin the bot": can(lambda: os.sched_setaffinity(os.getppid(), {0})),
    "child new session": subprocess.run([sys.executable, "-c", "import os; os.setsid()"],
                                        capture_output=True).returncode == 0,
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
                               "signal the bot": False, "truncate": False, "chmod": False, "shared memory": False,
                               "semaphores": False, "message queue": False, "posix queue": False, "memfd": False,
                               "new session": False, "new group": False, "slow the bot": False,
                               "idle the bot": False, "pin the bot": False, "child new session": False})


if __name__ == "__main__":
    unittest.main()
