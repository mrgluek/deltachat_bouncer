#!/usr/bin/env python3
"""Animation side of /sticker: turns ONE untrusted file into an animated WebP sticker. Runs as its own
process, never inside the bot:

    python sticker_worker.py MODE KIND INPUT > OUTPUT

MODE `anim` writes an animated WebP of at most MAX_BYTES, `still` writes the first frame as raw RGBA (the
fallback; the bot then makes its usual static sticker of it, without a decoder of its own on the file).
Background removal is two runs: `frames`
decodes the file into raw RGBA frames, `nobg` removes their background and writes the WebP. KIND is `tgs` (gzipped Lottie, rendered with
rlottie), `video` (MP4/MOV, WebM/MKV, AVI, decoded with the ffmpeg binary of imageio-ffmpeg) or `gif` /
`webp` (decoded with Pillow). The file is untrusted: before it is read, the process limits its memory and CPU
time and confines itself (sticker_sandbox.py: nobody, Landlock, seccomp). The result goes to stdout.
`nobg` is not confined (rembg downloads its model and writes a compile cache) and therefore only ever reads
the raw frames of a `frames` run, never the user's file.
stickers.py starts it with a wall-clock timeout and an almost empty environment.

The quality ladder and the Lottie checks are the same as in the TG Bridge's sticker_worker.py.

Exit status: 0 written, EXIT_TRIMMED written from the first MAX_SECONDS only, EXIT_UNFIT no rung of the
ladder gets under MAX_BYTES, EXIT_NOSANDBOX a Linux that cannot confine the converter, EXIT_UNAVAILABLE no
rlottie or ffmpeg, EXIT_BAD the rest.
"""
import gzip
import io
import json
import math
import os
import struct
import subprocess
import sys

import sticker_sandbox

EXIT_UNFIT = 3
EXIT_BAD = 4
EXIT_NOSANDBOX = 6
EXIT_UNAVAILABLE = 7                    # rlottie or ffmpeg cannot be loaded: not the file's fault
EXIT_TRIMMED = 10

MAX_BYTES = 250 * 1024                  # the animated sticker
MAX_INPUT_BYTES = 25 * 1024 * 1024      # GIF, WebP and video (the image limit of the bot)
MAX_TGS_BYTES = 1024 * 1024             # a gzipped .tgs file (Telegram allows 64 KB)
MAX_JSON_BYTES = 4 * 1024 * 1024        # a .tgs inflated, or one that is plain JSON
MAX_SECONDS = 10.0                      # a longer GIF, WebP or video is cut, a longer Lottie is refused
MAX_IMAGE_SIDE_PIXELS = 2560 * 2560     # one GIF / WebP frame
MAX_STILL_PIXELS = 24_000_000           # ... of which only the first is read (the image limit of the bot)
STILL_SIDE = 512
MAX_VIDEO_PIXELS = 4096 * 4096          # one video frame
MAX_SOURCE_FRAMES = 1000                # GIF / WebP frames read
MAX_SOURCE_PIXELS = 400_000_000         # ... and frames x pixels of a frame
MEMORY_LIMIT = 512 * 1024 * 1024        # address space of this process and of its ffmpeg
NOBG_MEMORY_LIMIT = 4096 * 1024 * 1024  # onnxruntime reserves much more address space than it uses
CPU_LIMIT = 30                          # seconds of CPU time
NOBG_CPU_LIMIT = 150
NICE = 10                               # calls and the core go first
NOBG_MAX_FRAMES = 40                    # background removal runs the model once per frame
NOBG_FPS = 10
FRAMES_MAGIC = b"FRM1"                  # the raw frames between `frames` and `nobg`
_FRAMES_HEAD = struct.Struct("<4sIII")  # magic, width, height, count; then count x milliseconds, then RGBA

# The quality ladder: (longest side px, frames per second, quality, alpha quality). The first rung that fits wins.
# The alpha plane is what weighs: lossless alpha (the default) is ~40 % of a sticker and halves the speed.
RUNGS = (
    (384, 24, 75, 60),
    (384, 20, 70, 50),
    (320, 20, 70, 50),
    (320, 15, 65, 40),
    (256, 15, 65, 40),
    (256, 12, 50, 30),
    (192, 10, 40, 30),
    # camera video is much heavier than a drawn sticker: two more steps before giving up
    (192, 8, 30, 20),
    (160, 6, 25, 20),
)
_QUALITY_WEIGHT = {75: 1.1, 70: 1.0, 65: 0.92, 50: 0.82, 40: 0.75, 30: 0.65, 25: 0.6}

VIDEO_DECODERS = "h264,hevc,vp8,vp9,libvpx,libvpx-vp9,av1,libdav1d,libaom-av1,mpeg4,h263,mjpeg,mpeg2video,msmpeg4v3"
DEMUXERS = {"mp4": "mov", "matroska": "matroska", "avi": "avi"}
FORMATS = "mov,mp4,m4a,3gp,3g2,mj2,matroska,webm,avi"


class Unfit(Exception):
    pass


class Unavailable(Exception):
    pass


def limit_resources(nobg: bool) -> None:
    try:
        import resource
    except ImportError:
        return
    for what, value in (("RLIMIT_AS", NOBG_MEMORY_LIMIT if nobg else MEMORY_LIMIT),
                        ("RLIMIT_CPU", NOBG_CPU_LIMIT if nobg else CPU_LIMIT),
                        ("RLIMIT_FSIZE", 64 * 1024 * 1024), ("RLIMIT_CORE", 0)):
        try:
            resource.setrlimit(getattr(resource, what), (value, value))
        except (AttributeError, ValueError, OSError):
            pass       # macOS refuses RLIMIT_AS; the timeout of the parent still applies
    if not nobg:          # background removal lowers itself to idle priority (sticker_tool)
        try:
            os.nice(NICE)
        except (AttributeError, OSError):
            pass


# ---- the ladder -------------------------------------------------------------------------------------
def cost(rung) -> float:
    """Predicted file size of a rung relative to another: it grows about linearly with side and frame rate."""
    side, fps, q, _aq = rung
    return side * fps * _QUALITY_WEIGHT.get(q, 1.0)


def fit_ladder(encode, max_bytes: int, rungs=RUNGS) -> bytes:
    """encode(rung) -> bytes. Returns the first result within max_bytes, skipping the rungs that the size of the
    last attempt says are still too big, so a heavy animation costs two or three encodes, not nine."""
    i = 0
    while True:
        blob = encode(rungs[i])
        if len(blob) <= max_bytes:
            return blob
        if i == len(rungs) - 1:
            raise Unfit()
        target = cost(rungs[i]) * (max_bytes / len(blob)) * 0.97
        i = next((j for j in range(i + 1, len(rungs)) if cost(rungs[j]) <= target), len(rungs) - 1)


def encode_webp(frames, duration_ms, quality: int, alpha_quality: int) -> bytes:
    out = io.BytesIO()
    if len(frames) == 1:
        frames[0].save(out, "WEBP", quality=quality, alpha_quality=alpha_quality, method=2)
    else:
        # kmin/kmax: Pillow's lossy default makes every 3rd-5th frame a key frame, which wastes most of the file
        frames[0].save(out, "WEBP", save_all=True, append_images=frames[1:], duration=duration_ms, loop=0,
                       quality=quality, alpha_quality=alpha_quality, method=2, kmin=50, kmax=99, background=(0, 0, 0, 0))
    return out.getvalue()


def _durations(count: int, seconds: float) -> list:
    """Whole milliseconds per frame that add up to the length of the animation."""
    total = max(count * 10, int(round(seconds * 1000)))
    return [(i + 1) * total // count - i * total // count for i in range(count)]


def sample(durations: list, fps: float, limit: int = 0) -> list:
    """[(source frame, milliseconds)] of an animation with these frame lengths (ms), shown at `fps` at most
    (and in at most `limit` steps). A source frame that covers several steps appears once, with their sum."""
    total = sum(durations) / 1000
    count = max(2, int(round(total * fps)))
    if limit:
        count = min(count, limit)
    out, index, end = [], 0, durations[0]
    start = 0
    for step, length in enumerate(_durations(count, total)):
        while start >= end and index < len(durations) - 1:
            index += 1
            end += durations[index]
        if out and out[-1][0] == index:
            out[-1] = (index, out[-1][1] + length)
        else:
            out.append((index, length))
        start += length
    return out


def fit_frames(frames: list, durations: list, max_bytes: int, max_fps: int = 0, limit: int = 0) -> bytes:
    """The ladder over frames decoded once (RGBA, at the top rung's size or smaller)."""
    from PIL import Image

    def encode(rung):
        side, fps, q, aq = rung
        picked = sample(durations, min(fps, max_fps or fps), limit)
        images = [frames[i] for i, _ms in picked]
        if max(images[0].size) > side:
            scale = side / max(images[0].size)
            size = tuple(max(1, round(v * scale)) for v in images[0].size)
            images = [f.resize(size, Image.Resampling.LANCZOS) for f in images]
        return encode_webp(images, [ms for _i, ms in picked], q, aq)

    return fit_ladder(encode, max_bytes)


def _scaled(img, side: int):
    """`img` with its longest side at `side`, as the static stickers are scaled."""
    from PIL import Image
    scale = side / max(img.size)
    size = tuple(max(1, round(v * scale)) for v in img.size)
    return img if size == img.size else img.resize(size, Image.Resampling.LANCZOS)


# ---- GIF and animated WebP --------------------------------------------------------------------------
def read_image(src: str, side: int, fps: int) -> tuple:
    """(frames, durations in ms, trimmed) of a GIF or animated WebP. Only the frames that a sampling at `fps`
    shows are kept, scaled down to `side`."""
    from PIL import Image
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_SIDE_PIXELS
    frames, durations = [], []
    elapsed, shown, trimmed = 0, 0, False
    with Image.open(src, formats=("GIF", "WEBP")) as im:
        width, height = im.size
        if width < 1 or height < 1 or width * height > MAX_IMAGE_SIDE_PIXELS:
            raise ValueError("frame size out of range")
        index = 0
        while True:
            try:
                im.seek(index)
            except EOFError:
                break
            if index >= MAX_SOURCE_FRAMES or (index + 1) * width * height > MAX_SOURCE_PIXELS or elapsed >= MAX_SECONDS * 1000:
                trimmed = True
                break
            im.load()
            length = int(im.info.get("duration", 0) or 0)
            if length <= 10:
                length = 100       # what browsers do with "as fast as possible"
            if elapsed + length > MAX_SECONDS * 1000:
                length = int(MAX_SECONDS * 1000) - elapsed
                trimmed = True
            elapsed += length
            if shown * 1000 / fps < elapsed:
                frames.append(_scaled(im.convert("RGBA"), side))
                durations.append(length)
                shown = max(shown + 1, math.ceil(elapsed * fps / 1000))
            else:
                durations[-1] += length
            index += 1
    if len(frames) < 1:
        raise ValueError("no frames")
    return frames, durations, trimmed


# ---- Lottie (.tgs) ----------------------------------------------------------------------------------
def load_lottie(data: bytes) -> tuple:
    """(JSON text, seconds) of a .tgs (gzipped Lottie, or the Lottie JSON itself), or ValueError. Only a
    self-contained vector animation passes."""
    if data[:2] == b"\x1f\x8b":
        if len(data) > MAX_TGS_BYTES:
            raise ValueError("input too large")
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
            data = f.read(MAX_JSON_BYTES + 1)
        if len(data) > MAX_JSON_BYTES:
            raise ValueError("inflates to too much")
    elif len(data) > MAX_JSON_BYTES:
        raise ValueError("input too large")
    anim = json.loads(data.decode("utf-8-sig"))
    if not isinstance(anim, dict):
        raise ValueError("not a Lottie animation")
    nums = [anim.get(k) for k in ("w", "h", "fr", "ip", "op")]
    if not all(isinstance(n, (int, float)) and not isinstance(n, bool) and math.isfinite(n) for n in nums):
        raise ValueError("no size or timing")
    w, h, fr, ip, op = nums
    if not (0 < w <= 4096 and 0 < h <= 4096 and 0 < fr <= 120 and 0 < op - ip <= fr * MAX_SECONDS):
        raise ValueError("size or timing out of range")
    assets = anim.get("assets") or []
    # an image asset makes rlottie open a file named by the sticker ("u" + "p"): refuse, Telegram stickers have none
    if not isinstance(assets, list) or any(not isinstance(a, dict) or "p" in a or "u" in a for a in assets):
        raise ValueError("assets with image files")
    # not the file's own text: with a repeated key Python checks the last value while rlottie reads every one
    return json.dumps(anim), (op - ip) / fr


def render_tgs(src: str, max_bytes: int, still: bool):
    from PIL import Image
    try:
        from rlottie_python import LottieAnimation, rlottie_wrapper
    except ImportError as e:
        raise Unavailable(f"rlottie-python: {e}") from None
    if rlottie_wrapper.RLOTTIE_LIB is None:
        raise Unavailable("the rlottie library cannot be loaded")
    with open(src, "rb") as f:
        text, seconds = load_lottie(f.read(MAX_JSON_BYTES + 1))
    with LottieAnimation.from_data(text) as anim:
        total = anim.lottie_animation_get_totalframe()
        width, height = anim.lottie_animation_get_size()
        if total < 1 or width < 1 or height < 1:
            raise ValueError("rlottie cannot read it")

        def frame(number, side):
            scale = side / max(width, height)
            w, h = max(1, round(width * scale)), max(1, round(height * scale))
            buf = anim.lottie_animation_render(frame_num=number, width=w, height=h)
            # rlottie paints premultiplied ARGB: "BGRa" gives straight alpha (else soft edges turn dark)
            return Image.frombytes("RGBA", (w, h), buf, "raw", "BGRa")

        if still:
            return frame(0, STILL_SIDE)

        def encode(rung):
            side, fps, q, aq = rung
            count = max(1, min(total, int(round(seconds * fps))))
            frames = [frame(i * total // count, side) for i in range(count)]
            return encode_webp(frames, _durations(count, seconds), q, aq)

        return fit_ladder(encode, max_bytes)


# ---- video ------------------------------------------------------------------------------------------
def video_format(head: bytes) -> str:
    """"mp4", "matroska", "avi" or "" by the first bytes."""
    if head[4:8] == b"ftyp":
        return "" if head[8:12] in (b"avif", b"avis", b"heic", b"heix", b"hevc", b"mif1", b"msf1") else "mp4"
    if head[:4] == b"\x1a\x45\xdf\xa3":
        return "matroska"
    if head[:4] == b"RIFF" and head[8:12] == b"AVI ":
        return "avi"
    return ""


def ffmpeg_command(exe: str, src: str, side: int, fps: int, frames: int) -> list:
    """Decode a video to a stream of RGBA PAM images: a local file only, one of three containers, a short list
    of video decoders. For VP8/VP9 in WebM the libvpx decoder is chosen: ffmpeg's own drops the alpha plane."""
    with open(src, "rb") as f:
        head = f.read(64 * 1024)
    name = video_format(head)
    if not name:
        raise ValueError("not a video")
    decoder = []
    if name == "matroska" and b"V_VP9" in head:
        decoder = ["-c:v", "libvpx-vp9"]
    elif name == "matroska" and b"V_VP8" in head:
        decoder = ["-c:v", "libvpx"]
    return [exe, "-nostdin", "-hide_banner", "-loglevel", "error",
            "-protocol_whitelist", "file,pipe", "-format_whitelist", FORMATS, "-codec_whitelist", VIDEO_DECODERS,
            "-max_pixels", str(MAX_VIDEO_PIXELS), "-threads", "1", "-f", DEMUXERS[name], *decoder,
            "-i", "file:" + src,
            "-map", "0:v:0", "-an", "-sn", "-dn", "-t", str(MAX_SECONDS + 1), "-filter_threads", "1",
            "-vf", f"fps={fps},scale=w='trunc(iw*max(sar\\,0.001))':h=ih:flags=bilinear,"
                   f"scale={side}:{side}:force_original_aspect_ratio=decrease:flags=lanczos,setsar=1,format=rgba",
            "-frames:v", str(frames), "-c:v", "pam", "-threads", "1", "-f", "image2pipe", "pipe:1"]


def read_pam(stream, max_frames: int) -> list:
    """The frames of a PAM stream as RGBA images."""
    from PIL import Image
    frames = []
    while len(frames) < max_frames:
        head = {}
        line = stream.readline(32)
        if not line:
            break
        if line != b"P7\n":
            raise ValueError("not a PAM stream")
        for _ in range(16):
            line = stream.readline(64)
            if line == b"ENDHDR\n":
                break
            key, _, value = line.strip().partition(b" ")
            head[key] = value
        w, h, depth = int(head[b"WIDTH"]), int(head[b"HEIGHT"]), int(head[b"DEPTH"])
        if depth != 4 or not (0 < w <= 512 and 0 < h <= 512):
            raise ValueError("unexpected frame")
        raw = stream.read(w * h * 4)
        if len(raw) != w * h * 4:
            raise ValueError("short frame")
        frames.append(Image.frombytes("RGBA", (w, h), raw))
    return frames


def read_video(src: str, side: int, fps: int, limit: int = 0) -> tuple:
    """(frames, durations in ms, trimmed). `limit` reads only that many frames."""
    try:
        import imageio_ffmpeg
        exe = imageio_ffmpeg.get_ffmpeg_exe()
    except (ImportError, RuntimeError) as e:
        raise Unavailable(f"ffmpeg: {e}") from None
    wanted = limit or int(MAX_SECONDS * fps)
    cmd = ffmpeg_command(exe, src, side, fps, wanted + 1)
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL) as proc:
        # no kill(): the sandbox forbids signals. ffmpeg ends after -frames:v, or on the closed pipe after an error.
        try:
            frames = read_pam(proc.stdout, wanted + 1)
        finally:
            proc.stdout.close()
    if not frames:
        raise ValueError("no video frames")
    trimmed = not limit and len(frames) > wanted
    frames = frames[:wanted]
    return frames, _durations(len(frames), len(frames) / fps), trimmed


# ---- background removal -----------------------------------------------------------------------------
def pack_frames(frames: list, durations: list) -> bytes:
    head = _FRAMES_HEAD.pack(FRAMES_MAGIC, *frames[0].size, len(frames))
    return head + struct.pack(f"<{len(durations)}I", *durations) + b"".join(f.tobytes() for f in frames)


def unpack_frames(data: bytes, max_side: int = RUNGS[0][0]) -> tuple:
    """(frames, durations) of pack_frames. The data comes from the confined process: everything is checked."""
    from PIL import Image
    magic, w, h, count = _FRAMES_HEAD.unpack_from(data)
    if magic != FRAMES_MAGIC or not (0 < w <= max_side and 0 < h <= max_side and 0 < count <= NOBG_MAX_FRAMES):
        raise ValueError("bad frames")
    step, offset = w * h * 4, _FRAMES_HEAD.size + 4 * count
    if len(data) != offset + step * count:
        raise ValueError("bad frames")
    durations = [min(max(ms, 10), int(MAX_SECONDS * 1000))
                 for ms in struct.unpack_from(f"<{count}I", data, _FRAMES_HEAD.size)]
    frames = [Image.frombytes("RGBA", (w, h), data[offset + i * step:offset + (i + 1) * step]) for i in range(count)]
    return frames, durations


def cut_out(data: bytes, max_bytes: int) -> bytes:
    import rembg
    import sticker_tool
    frames, durations = unpack_frames(data)
    session = sticker_tool.rembg_session()
    frames = [rembg.remove(f, session=session).convert("RGBA") for f in frames]
    return fit_frames(frames, durations, max_bytes, max_fps=NOBG_FPS)


# ---- entry ------------------------------------------------------------------------------------------
def decode(kind: str, src: str, fps: int) -> tuple:
    """(frames, durations, trimmed) of a video, GIF or animated WebP."""
    if kind == "video":
        frames, durations, trimmed = read_video(src, RUNGS[0][0], fps)
        if len(frames) < 2:
            raise ValueError("a single frame")
        return frames, durations, trimmed
    return read_image(src, RUNGS[0][0], fps)


def animate(kind: str, src: str, max_bytes: int) -> tuple:
    """(WebP bytes, trimmed)."""
    if kind == "tgs":
        return render_tgs(src, max_bytes, still=False), False
    frames, durations, trimmed = decode(kind, src, RUNGS[0][1])
    return fit_frames(frames, durations, max_bytes), trimmed


def raw_frames(kind: str, src: str) -> tuple:
    """(at most NOBG_MAX_FRAMES packed frames covering the whole animation, trimmed)."""
    frames, durations, trimmed = decode(kind, src, NOBG_FPS)
    picked = sample(durations, NOBG_FPS, NOBG_MAX_FRAMES)
    return pack_frames([frames[i] for i, _ms in picked], [ms for _i, ms in picked]), trimmed


def first_frame(kind: str, src: str):
    if kind == "tgs":
        return render_tgs(src, 0, still=True)
    if kind == "video":
        return read_video(src, STILL_SIDE, 1, limit=1)[0][0]
    from PIL import Image, ImageOps
    Image.MAX_IMAGE_PIXELS = MAX_STILL_PIXELS
    with Image.open(src, formats=("GIF", "WEBP")) as im:
        if not 0 < im.size[0] * im.size[1] <= MAX_STILL_PIXELS:
            raise ValueError("picture size out of range")
        im.load()
        return _scaled(ImageOps.exif_transpose(im).convert("RGBA"), STILL_SIDE)


def confine(src: str) -> bool:
    """Before the file is read. False if this Linux cannot close the filesystem and the network."""
    here = os.path.dirname(os.path.abspath(__file__))
    readable = [os.path.dirname(src)]
    if os.environ.get("IMAGEIO_FFMPEG_EXE"):
        readable.append(os.environ["IMAGEIO_FFMPEG_EXE"])
    sticker_sandbox.drop_root()
    sys.path[:] = [p for p in sys.path if os.path.abspath(p or ".") != here]
    # anything else is a development machine; the bot runs on Linux
    return sticker_sandbox.restrict(readable) or not sys.platform.startswith("linux")


def main(argv: list) -> int:
    out = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)         # whatever a library prints must not end up in the sticker
    try:
        mode, kind, src = argv[:3]
        limit_resources(mode == "nobg")
        src = os.path.abspath(src)
        if mode == "nobg":
            import sticker_tool
            sticker_tool.lower_priority()
        elif not confine(src):
            print("cannot confine the converter: no Landlock or seccomp", file=sys.stderr)
            return EXIT_NOSANDBOX
        if os.path.getsize(src) > (MAX_JSON_BYTES if kind == "tgs" else MAX_INPUT_BYTES):
            raise ValueError("input too large")
        trimmed = False
        if mode == "still":
            out.write(pack_frames([first_frame(kind, src)], [100]))
        elif mode == "nobg":
            with open(src, "rb") as f:
                out.write(cut_out(f.read(MAX_INPUT_BYTES + 1), MAX_BYTES))
        else:
            blob, trimmed = raw_frames(kind, src) if mode == "frames" else animate(kind, src, MAX_BYTES)
            out.write(blob)
        out.flush()
    except Unfit:
        return EXIT_UNFIT
    except Unavailable as e:
        print(f"Unavailable: {str(e)[:200]}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    except BaseException as e:      # MemoryError, RecursionError, a broken file: all the same to the caller
        print(f"{type(e).__name__}: {str(e)[:200]}", file=sys.stderr)
        return EXIT_BAD
    return EXIT_TRIMMED if trimmed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
