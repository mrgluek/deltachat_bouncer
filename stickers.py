"""Sticker generation: WebP image optimization, the in-process/rembg-subprocess
sticker converter, sticker delivery, and the /sticker + /stickernobg commands."""
import hashlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

from image_limits import MAX_IMAGE_BYTES, ImageRejected, open_image

from deltachat2 import events, MsgData

import config
import database
import dc_helpers
import state
import sticker_worker

ANIMATION_TGS_TIMEOUT = 10      # wall clock of one conversion, seconds (a real .tgs takes 1-2 s)
ANIMATION_TIMEOUT = 30          # GIF, WebP, video (a 10 s 4K60 video takes 12 s on the server)
ANIMATION_NOBG_TIMEOUT = 90
ANIMATION_STILL_TIMEOUT = 5     # one frame, after the animation failed
TIMEOUT_MEMORY_SECONDS = 600    # a file that ran out of time is not tried again for this long
TIMEOUT_MEMORY_SIZE = 256       # ... and this many such files are remembered
STILL_SIDE = 512
# what each converter mode may write, and how it must start
_WORKER_OUTPUT = {
    "anim": (sticker_worker.MAX_BYTES, 8, b"WEBP"),
    "nobg": (sticker_worker.MAX_BYTES, 8, b"WEBP"),
    "still": (STILL_SIDE * STILL_SIDE * 4 + 64, 0, sticker_worker.FRAMES_MAGIC),
    "frames": (sticker_worker.MAX_INPUT_BYTES, 0, sticker_worker.FRAMES_MAGIC),
}
# Commands being worked on at once. Three separate queues, so that animations and background removal cannot
# use up the places of plain /sticker; on top, one sender holds at most config.QUEUE_MAX_PER_SENDER jobs
# and one animation.
STICKER_MAX_JOBS = 16           # /sticker of a picture (and any job until its file is downloaded)
NOBG_MAX_JOBS = 8               # /stickernobg of a picture: rembg runs one at a time
ANIMATION_MAX_JOBS = 5          # one converting, four waiting; the next request is told to come back later

_animation_slot = threading.Lock()          # one converter process at a time for the whole bot
_animation_jobs = threading.BoundedSemaphore(ANIMATION_MAX_JOBS)
_sticker_jobs = threading.BoundedSemaphore(STICKER_MAX_JOBS)
_nobg_jobs = threading.BoundedSemaphore(NOBG_MAX_JOBS)
_guard = threading.Lock()
_animating: set[int] = set()                # senders with an animation waiting or converting
_timed_out: dict[str, float] = {}           # sha256 of a file that ran out of time -> when

NOTE_UNFIT = "⚠️ The animation does not fit into a 250 KB sticker, so this one is a still image."
NOTE_FAILED = "⚠️ Could not convert the animation, so this one is a still image."
NOTE_NO_SANDBOX = "⚠️ This server cannot convert animations safely (its kernel has no Landlock), so this one is a still image."
ERROR_NO_SANDBOX = "This server cannot convert .tgs or video safely (its kernel has no Landlock)."
NOTE_TRIMMED = "ℹ️ Only the beginning of the animation is in the sticker."
# Everything a chat is told about a failure is one of these fixed texts: never an exception's message, a
# program's output or a path of the server (those go to the log).
ERROR_IMAGE = "Invalid or unsupported image file."
ERROR_IMAGE_SIZE = "Image dimensions are too large (maximum 24 million pixels)."
ERROR_NOBG = "Background removal failed. Use /sticker to make a sticker with the background preserved."
ERROR_NOBG_MISSING = ("Background removal requires the 'rembg' package. Use /sticker to create a sticker with "
                      "the background preserved.")
ERROR_STICKER = "Failed to create the sticker."
ERROR_TGS_IS_NO_IMAGE = "A .tgs sticker is an animation, not an image."
ERROR_SWITCHED_OFF = "Animated stickers are switched off on this server, so .tgs and video cannot be converted."
ERROR_UNAVAILABLE = "This server cannot convert .tgs or video at the moment."
ERROR_UNSUPPORTED = "Unsupported, broken or too large animation or video file."
ERROR_TOO_SLOW = "This animation takes too long to convert."
ERROR_TOO_SLOW_AGAIN = "This file took too long to convert a moment ago; it is not tried again for 10 minutes."

def _optimize_image_to_webp(src_path: str, dest_path: str, max_dim: int = 1600, quality: int = 80) -> bool:
    """Optimize image to WebP with dimension scaling. Returns True on success, False on failure."""
    try:
        from PIL import Image, ImageOps
        with open_image(src_path) as img:
            try:
                img = ImageOps.exif_transpose(img)
            except Exception:
                pass

            if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in getattr(img, "info", {})):
                if img.mode != "RGBA":
                    img = img.convert("RGBA")
            elif img.mode != "RGB":
                img = img.convert("RGB")

            w, h = img.size
            if max(w, h) > max_dim:
                scale = max_dim / max(w, h)
                new_size = (max(1, int(w * scale)), max(1, int(h * scale)))
                img = img.resize(new_size, Image.Resampling.LANCZOS)

            img.save(dest_path, format="WEBP", quality=quality, method=3)
            return True
    except Exception as e:
        config.logger.warning(f"Failed to convert image {src_path} to webp: {e}")
        return False


def convert_to_sticker_webp(src_path: str, dest_path: str, remove_bg: bool = False, max_dim: int = 512) -> tuple[bool, str]:
    """Convert an image to a WebP sticker with standard sizing (max 512px).
    Optionally removes background using rembg in an isolated subprocess if remove_bg=True.
    Returns (success: bool, error_message: str).
    """
    if _is_tgs(src_path):                  # never an image: neither Pillow nor the rembg tool gets it
        config.logger.warning(f"Sticker: a .tgs on the image path: {src_path}")
        return False, ERROR_TGS_IS_NO_IMAGE

    if remove_bg:
        enable_rembg = os.getenv("ENABLE_REMBG", "true").strip().lower()
        if enable_rembg in ("0", "false", "off", "no", "disabled"):
            return False, "Background removal is disabled on this server. Use /sticker to create a sticker with the background preserved."

        tool_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sticker_tool.py")
        if os.path.exists(tool_path):
            try:
                cmd = [
                    sys.executable,
                    tool_path,
                    src_path,
                    dest_path,
                    "--nobg",
                    f"--max-dim={max_dim}",
                ]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
                if res.returncode == 0:
                    return True, ""
                config.logger.warning(f"sticker_tool ended with {res.returncode}: "
                                      f"{(res.stderr or res.stdout or '').strip()[-500:]}")
                # its exit statuses: 4 switched off, 5 rembg is missing
                if res.returncode == 4:
                    return False, "Background removal is disabled on this server."
                return False, ERROR_NOBG_MISSING if res.returncode == 5 else ERROR_NOBG
            except subprocess.TimeoutExpired:
                return False, "Sticker generation timed out (90s)."
            except Exception as e:
                config.logger.error(f"Failed to run sticker_tool subprocess: {e}", exc_info=True)
                return False, ERROR_NOBG

    # In-process handling (default for /sticker without bg removal)
    try:
        from PIL import Image, ImageOps
    except ImportError:
        return False, "Pillow library is not installed."

    try:
        with open_image(src_path) as raw_img:
            try:
                img = ImageOps.exif_transpose(raw_img)
            except Exception:
                img = raw_img

            # Handle animated images (extract first frame)
            if getattr(img, "is_animated", False):
                try:
                    img.seek(0)
                except Exception:
                    pass

            w, h = img.size
            if w <= 0 or h <= 0:
                return False, "Invalid image dimensions."

            # Pre-scale so longest side is max_dim (standard sticker 512px)
            if max(w, h) != max_dim:
                scale = float(max_dim) / max(w, h)
                new_w = max(1, int(round(w * scale)))
                new_h = max(1, int(round(h * scale)))
                img = img.resize((new_w, new_h), Image.Resampling.LANCZOS)

            if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in getattr(img, "info", {})):
                if img.mode != "RGBA":
                    img = img.convert("RGBA")
            elif img.mode != "RGB":
                img = img.convert("RGBA")

            # Final check to guarantee sticker dimensions do not exceed max_dim
            w, h = img.size
            if max(w, h) > max_dim:
                scale = float(max_dim) / max(w, h)
                new_w = max(1, int(round(w * scale)))
                new_h = max(1, int(round(h * scale)))
                img = img.resize((new_w, new_h), Image.Resampling.LANCZOS)

            # Save as WebP
            try:
                img.save(dest_path, format="WEBP", quality=90, method=6)
            except Exception as e:
                config.logger.warning(f"Failed to save as WEBP ({e}), falling back to PNG...")
                png_path = os.path.splitext(dest_path)[0] + ".png"
                img.save(png_path, format="PNG")
                if os.path.exists(png_path):
                    shutil.move(png_path, dest_path)
            return True, ""
    except ImageRejected as e:
        return False, str(e)               # our own text
    except Exception as e:
        config.logger.warning(f"Failed to convert image {src_path} to sticker: {e}")
        return False, ERROR_IMAGE_SIZE if type(e).__name__.startswith("DecompressionBomb") else ERROR_IMAGE


def _send_sticker(bot, accid, chat_id, sticker_path, reply_to_id=None):
    """Send a sticker message to a chat, falling back to send_msg with viewtype=Sticker or send_sticker RPC."""
    def job():
        try:
            return bot.rpc.send_msg(accid, chat_id, MsgData(file=sticker_path, viewtype="Sticker", quoted_message_id=reply_to_id))
        except Exception as e:
            config.logger.warning(f"Failed to send sticker via send_msg: {e}. Trying send_sticker RPC...")
            if hasattr(bot.rpc, "send_sticker"):
                try:
                    return bot.rpc.send_sticker(accid, chat_id, sticker_path)
                except Exception as e2:
                    config.logger.error(f"Failed to send sticker via send_sticker RPC: {e2}")
                    raise
            raise

    # Through the outbox; waits for it, since the caller deletes the sticker file afterwards
    return dc_helpers.outbox.submit(job, label=f"sticker to chat {chat_id}").result()


def animation_enabled() -> bool:
    return os.getenv("STICKER_ANIMATION", "1").strip().lower() not in ("0", "false", "off", "no", "disabled")


def _rembg_enabled() -> bool:
    return os.getenv("ENABLE_REMBG", "true").strip().lower() not in ("0", "false", "off", "no", "disabled")


def _gif_is_animated(path: str, max_blocks: int = 400_000) -> bool:
    """True for a GIF with a second picture, found by walking the blocks: no decoder runs on an untrusted file
    in the bot. A file with more blocks than `max_blocks` counts as animated (the confined converter reads it)."""
    with open(path, "rb") as f:
        screen = f.read(13)
        if len(screen) < 13:
            return False
        if screen[10] & 0x80:
            f.seek(3 << ((screen[10] & 7) + 1), 1)
        pictures = blocks = 0
        while blocks < max_blocks:
            kind = f.read(1)
            if kind == b"!":                 # extension: label, then data sub-blocks
                f.read(1)
            elif kind == b",":               # picture: descriptor, colour table, LZW size, data sub-blocks
                pictures += 1
                if pictures > 1:
                    return True
                descriptor = f.read(9)
                if len(descriptor) < 9:
                    return False
                if descriptor[8] & 0x80:
                    f.seek(3 << ((descriptor[8] & 7) + 1), 1)
                f.read(1)
            else:
                return False
            while blocks < max_blocks:
                blocks += 1
                size = f.read(1)
                if not size or size == b"\0":
                    break
                f.seek(size[0], 1)
    return True


def _is_tgs(path: str, name: str = "") -> bool:
    """A Telegram animation: by its name, or by its first bytes. Usually gzipped Lottie, but plain Lottie JSON
    with a "tgs" key is sent around as .tgs too."""
    if path.lower().endswith(".tgs") or (name or "").lower().endswith(".tgs"):
        return True
    try:
        with open(path, "rb") as f:
            head = f.read(16)
    except OSError:
        return False
    return head[:2] == b"\x1f\x8b" or head.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b'{"tgs"')


def animation_kind(path: str, name: str = "") -> str:
    """"tgs", "video", "gif", "webp" for something that moves, "" for everything else (the static path).
    A .tgs goes by its name or first bytes, the others by their first bytes; a GIF is also walked, to tell a
    single picture from an animation."""
    if _is_tgs(path, name):
        return "tgs"
    try:
        with open(path, "rb") as f:
            head = f.read(32)
        if head[:4] == b"RIFF" and head[8:16] == b"WEBPVP8X" and len(head) > 20 and head[20] & 0x02:
            return "webp"
        if head[:6] in (b"GIF87a", b"GIF89a"):
            return "gif" if _gif_is_animated(path) else ""
        return "video" if sticker_worker.video_format(head) else ""
    except Exception as e:
        config.logger.debug(f"Sticker: cannot tell whether {path} is animated: {e}")
        return ""


def _child_env(tmp: str) -> dict:
    """The converter gets no token, no database path, nothing else of the bot's environment."""
    env = {"TMPDIR": tmp, "HOME": tmp, "LANG": "C.UTF-8", "MALLOC_ARENA_MAX": "2"}
    for name in ("PATH", "SYSTEMROOT", "IMAGEIO_FFMPEG_EXE", "U2NET_HOME", "REMBG_HOME",
                 "REMBG_MODEL", "REMBG_PRIORITY"):
        if os.environ.get(name):
            env[name] = os.environ[name]
    # without it rembg would look for its model in the temporary HOME and download it every time
    if "U2NET_HOME" not in env:
        env["U2NET_HOME"] = os.path.expanduser("~/.u2net")
    return env


def _run_worker(mode: str, kind: str, src: str, dest: str) -> int:
    """Runs sticker_worker.py on a private copy of `src`; `dest` is written here, from the converter's stdout,
    after a status of 0 or EXIT_TRIMMED. -1 after a timeout."""
    with tempfile.TemporaryDirectory(prefix="dc_convert_") as work, \
            tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        # the converter drops root and may only read this directory
        copy = os.path.join(work, "in")
        shutil.copyfile(src, copy)
        os.chmod(work, 0o755)
        os.chmod(copy, 0o644)
        cmd = [sys.executable, "-B", sticker_worker.__file__, mode, kind, copy]
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=err, cwd=work,
                                env=_child_env(work), start_new_session=True)
        if mode == "still":
            timeout = ANIMATION_STILL_TIMEOUT
        elif mode == "nobg":
            timeout = ANIMATION_NOBG_TIMEOUT
        else:
            timeout = ANIMATION_TGS_TIMEOUT if kind == "tgs" else ANIMATION_TIMEOUT
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            code = -1
        finally:
            # also after a normal end: whatever a hostile file left running (the sandbox keeps it in the group)
            try:
                os.killpg(proc.pid, signal.SIGKILL)      # the converter and its ffmpeg
            except (AttributeError, OSError):
                pass
            if proc.poll() is None:
                proc.kill()
            proc.wait()
        if code in (0, sticker_worker.EXIT_TRIMMED):
            # what came out is as untrusted as what went in: bounded, and of the expected format
            limit, at, magic = _WORKER_OUTPUT[mode]
            out.seek(0)
            data = out.read(limit + 1)
            if data[at:at + len(magic)] == magic and len(data) <= limit:
                with open(dest, "wb") as f:
                    f.write(data)
                return code
            code = sticker_worker.EXIT_BAD
        err.seek(0)
        config.logger.info(f"Sticker converter ({mode} {kind}) ended with {code}: "
                           f"{err.read(4000).decode('utf-8', 'replace').strip()[-200:]}")
        return code


def _file_digest(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _remember_timeout(digest: str) -> None:
    with _guard:
        _timed_out.pop(digest, None)
        _timed_out[digest] = time.monotonic()
        while len(_timed_out) > TIMEOUT_MEMORY_SIZE:
            del _timed_out[next(iter(_timed_out))]


def _ran_out_of_time(digest: str) -> bool:
    with _guard:
        when = _timed_out.get(digest)
        return when is not None and time.monotonic() - when < TIMEOUT_MEMORY_SECONDS


def _static_sticker(src: str, temp_dir: str, remove_bg: bool) -> tuple[str, str]:
    """(sticker file, error) of a still picture. The rembg lock is held for this one run only."""
    dest = os.path.join(temp_dir, "sticker.webp")
    if remove_bg:
        with state._rembg_global_lock:
            success, err_msg = convert_to_sticker_webp(src, dest, remove_bg=True)
    else:
        success, err_msg = convert_to_sticker_webp(src, dest, remove_bg=False)
    return (dest, "") if success else ("", err_msg)


def _confined_first_frame(kind: str, src: str, temp_dir: str) -> str:
    """The first frame as a PNG written here from the raw pixels of the confined converter, or ""."""
    raw = os.path.join(temp_dir, "frame.raw")
    if _run_worker("still", kind, src, raw) != 0:
        return ""
    try:
        with open(raw, "rb") as f:
            frames, _durations = sticker_worker.unpack_frames(f.read(), max_side=STILL_SIDE)
        still = os.path.join(temp_dir, "frame.png")
        frames[0].save(still, "PNG")
        return still
    except Exception as e:
        config.logger.warning(f"Sticker: bad first frame from the converter: {e}")
        return ""


def _make_animated(kind: str, src: str, temp_dir: str, remove_bg: bool, digest: str = "") -> tuple[str, str, str]:
    """(sticker file, note for the user, error). The animated sticker if it can be made, else the still one
    that /sticker would make of the first frame."""
    dest = os.path.join(temp_dir, "animated.webp")
    started = time.monotonic()
    if remove_bg and kind != "tgs":        # a .tgs is drawn on a transparent background already
        # the user's file is decoded in the confined process; rembg only sees the raw frames
        frames = os.path.join(temp_dir, "frames.raw")
        code = read_code = _run_worker("frames", kind, src, frames)
        if code in (0, sticker_worker.EXIT_TRIMMED):
            trimmed = code
            with state._rembg_global_lock:
                code = _run_worker("nobg", "frames", frames, dest)
            code = trimmed if code == 0 else code
    else:
        code = read_code = _run_worker("anim", kind, src, dest)
    if code in (0, sticker_worker.EXIT_TRIMMED):
        config.logger.info(f"Sticker: animated {kind}, {os.path.getsize(dest) // 1024} KB "
                           f"in {time.monotonic() - started:.1f} s")
        return dest, NOTE_TRIMMED if code else "", ""

    # -1: our timeout; -SIGXCPU: the converter's CPU limit. Either way the file is too slow.
    if digest and read_code in (-1, -getattr(signal, "SIGXCPU", 24)):
        _remember_timeout(digest)
    if code == sticker_worker.EXIT_UNAVAILABLE and kind in ("tgs", "video"):
        return "", "", ERROR_UNAVAILABLE
    if code == sticker_worker.EXIT_NOSANDBOX:
        if kind in ("tgs", "video"):
            return "", "", ERROR_NO_SANDBOX
        note, still = NOTE_NO_SANDBOX, src      # a picture, read by the bot as any other picture
    else:
        note = NOTE_UNFIT if code == sticker_worker.EXIT_UNFIT else NOTE_FAILED
        # never the user's file in the bot after the converter failed on it: the frame comes from the converter
        still = _confined_first_frame(kind, src, temp_dir)
        if not still:
            return "", "", ERROR_TOO_SLOW if read_code < 0 else ERROR_UNSUPPORTED
    path, err_msg = _static_sticker(still, temp_dir, remove_bg)
    return (path, note, "") if path else ("", "", err_msg)


class _Place:
    """One place in a bounded queue of jobs; leave() gives it back, once."""

    def __init__(self, queue):
        self._queue = queue

    def leave(self) -> None:
        queue, self._queue = self._queue, None
        if queue:
            queue.release()


def _make_sticker(src: str, temp_dir: str, remove_bg: bool, sender=None, place=None,
                  name: str = "") -> tuple[str, str, str]:
    """(sticker file, note for the user, error)."""
    kind = animation_kind(src, name)
    if kind == "tgs":
        remove_bg = False  # drawn on a transparent background: rembg has nothing to do with it
    if not animation_enabled():
        if kind in ("tgs", "video"):
            return "", "", ERROR_SWITCHED_OFF
        kind = ""
    if kind and remove_bg and not _rembg_enabled():
        kind = ""          # the static path says that background removal is off

    if not kind:
        path, err_msg = _static_sticker(src, temp_dir, remove_bg)
        return path, "", err_msg

    digest = _file_digest(src)
    if _ran_out_of_time(digest):
        return "", "", ERROR_TOO_SLOW_AGAIN
    with _guard:
        if sender is not None and sender in _animating:
            return "", "", "You already have an animated sticker being made, please wait for it."
        if not _animation_jobs.acquire(blocking=False):
            return "", "", "Too many animated stickers are waiting already. Try again in a minute."
        if sender is not None:
            _animating.add(sender)
    try:
        if place:
            place.leave()      # from here on this job counts as an animation, not as a picture sticker
        with _animation_slot:
            if _ran_out_of_time(digest):       # the same file was ahead of this job
                return "", "", ERROR_TOO_SLOW_AGAIN
            return _make_animated(kind, src, temp_dir, remove_bg, digest)
    finally:
        with _guard:
            _animating.discard(sender)
        _animation_jobs.release()


def _bg_sticker_worker(bot, accid, chat_id, msg_id, file_info, remove_bg, sender=None, place=None):
    """Background worker for sticker creation."""
    temp_dir = tempfile.mkdtemp(prefix="dc_sticker_")
    try:
        sticker_path, note, err_msg = _make_sticker(file_info["path"], temp_dir, remove_bg, sender, place,
                                                    name=file_info.get("filename") or "")
        if not sticker_path:
            dc_helpers._react(bot, accid, msg_id, "❌")
            dc_helpers._send(bot, accid, chat_id, f"❌ {err_msg}", reply_to_id=msg_id)
            return

        _send_sticker(bot, accid, chat_id, sticker_path, reply_to_id=msg_id)
        if note:
            dc_helpers._send(bot, accid, chat_id, note, reply_to_id=msg_id)
        dc_helpers._react(bot, accid, msg_id, "☑️")
    except Exception as e:
        config.logger.error(f"Error in _bg_sticker_worker: {e}", exc_info=True)
        dc_helpers._react(bot, accid, msg_id, "❌")
        dc_helpers._send(bot, accid, chat_id, f"❌ {ERROR_STICKER}", reply_to_id=msg_id)
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def handle_sticker_command(bot, accid, event, remove_bg: bool = False, skip_cooldown: bool = False):
    """Handle /sticker and /stickernobg commands (reply or caption)."""
    msg = event.msg
    payload = (event.payload or "").strip().lower()
    if payload in ("nobg", "--nobg", "-nobg", "removebg", "no-bg"):
        remove_bg = True

    cmd_key = "stickernobg" if remove_bg else "sticker"
    cooldown_sec = config.STICKER_NOBG_COOLDOWN_SECONDS if remove_bg else config.STICKER_COOLDOWN_SECONDS
    anti_spam_dict = state._chat_stickernobg_anti_spam if remove_bg else state._chat_sticker_anti_spam

    now = time.time()
    if not dc_helpers._is_dc_admin(bot, accid, msg.from_id) and not skip_cooldown:
        last_sticker = anti_spam_dict.get(msg.chat_id, 0)
        diff = now - last_sticker
        if diff < cooldown_sec:
            remaining_sec = max(1, int(cooldown_sec - diff))
            dc_helpers._queue_delayed_command(bot, accid, msg, cmd_key, remaining_sec, handle_sticker_command, bot, accid, event, remove_bg=remove_bg, skip_cooldown=True)
            return

    anti_spam_dict[msg.chat_id] = now

    quote = getattr(msg, "quote", None)
    quote_msg_id = None
    if isinstance(quote, dict):
        quote_msg_id = quote.get("message_id") or quote.get("messageId")

    if not quote_msg_id and not _has_attachment(msg):
        _send_usage(bot, accid, msg)
        return

    if not dc_helpers.acquire_sender_slot("sticker", msg.from_id):
        dc_helpers._send(bot, accid, msg.chat_id, "⏳ You already have stickers being made, please wait for them.",
                         reply_to_id=msg.id)
        return
    queue = _nobg_jobs if remove_bg else _sticker_jobs
    if not queue.acquire(blocking=False):
        dc_helpers.release_sender_slot("sticker", msg.from_id)
        dc_helpers._send(bot, accid, msg.chat_id, "❌ Too many stickers are being made. Try again in a minute.",
                         reply_to_id=msg.id)
        return

    # Downloading and converting run in the background: other chats are not held up
    place = _Place(queue)
    try:
        threading.Thread(target=_sticker_job, args=(bot, accid, msg, quote_msg_id, remove_bg, place),
                         daemon=True).start()
    except BaseException:
        place.leave()
        dc_helpers.release_sender_slot("sticker", msg.from_id)
        raise


def _has_attachment(msg) -> bool:
    file_bytes = getattr(msg, "file_bytes", None)
    return (isinstance(getattr(msg, "file", None), str) or isinstance(getattr(msg, "file_name", None), str)
            or (isinstance(file_bytes, int) and file_bytes > 0)
            # a large file that has not been downloaded yet
            or str(getattr(msg, "download_state", "")).lower() in ("available", "inprogress"))


def _send_usage(bot, accid, msg):
    usage = (
        "ℹ️ **Sticker Generator Usage**:\n"
        "• Reply to an image, GIF, video or .tgs with `/sticker` or `/stickernobg`\n"
        "• Or send one with `/sticker` or `/stickernobg` in the caption\n\n"
        "Commands:\n"
        "• `/sticker` — Convert to a sticker (preserves original image/background); animations stay animated\n"
        "• `/stickernobg` — Convert to a sticker with background removed"
    )
    dc_helpers._send(bot, accid, msg.chat_id, usage, reply_to_id=msg.id)


def _sticker_job(bot, accid, msg, quote_msg_id, remove_bg, place):
    """Fetches the file of a /sticker command (its own, else the quoted message's) and makes the sticker."""
    try:
        # 1. The message itself has an attached file (e.g. image sent with caption /sticker)
        file_info = dc_helpers._get_msg_file_info(bot, accid, msg, max_bytes=MAX_IMAGE_BYTES)

        # 2. A reply to another message with a file
        if not file_info and quote_msg_id:
            try:
                quoted_msg = bot.rpc.get_message(accid, quote_msg_id)
                file_info = dc_helpers._get_msg_file_info(bot, accid, quoted_msg, max_bytes=MAX_IMAGE_BYTES)
            except Exception as e:
                config.logger.warning(f"Failed to fetch quoted message for sticker: {e}")

        if not file_info:
            _send_usage(bot, accid, msg)
        elif file_info.get("skipped"):
            dc_helpers._send(bot, accid, msg.chat_id, "❌ File is too large (maximum 25 MB).", reply_to_id=msg.id)
        else:
            dc_helpers._react(bot, accid, msg.id, "⏳")
            _bg_sticker_worker(bot, accid, msg.chat_id, msg.id, file_info, remove_bg, msg.from_id, place)
    except Exception as e:
        config.logger.error(f"Error in _sticker_job: {e}", exc_info=True)
        dc_helpers._react(bot, accid, msg.id, "❌")
        dc_helpers._send(bot, accid, msg.chat_id, f"❌ {ERROR_STICKER}", reply_to_id=msg.id)
    finally:
        place.leave()
        dc_helpers.release_sender_slot("sticker", msg.from_id)


@config.dc_cli.on(events.NewMessage(command="/sticker"))
def sticker_command(bot, accid, event, skip_cooldown: bool = False):
    handle_sticker_command(bot, accid, event, remove_bg=False, skip_cooldown=skip_cooldown)


@config.dc_cli.on(events.NewMessage(command="/stickernobg"))
def stickernobg_command(bot, accid, event, skip_cooldown: bool = False):
    handle_sticker_command(bot, accid, event, remove_bg=True, skip_cooldown=skip_cooldown)
