"""Static configuration: imports side-effects, version info, and constant tables.

Anything here is fixed at import time (env loading, logging setup, cooldown
durations, regexes). Mutable runtime state (locks, caches, the live bot
instance) lives in state.py instead - see that module's docstring for the
split rationale.
"""
import functools
import logging
import mimetypes
import os
import re
import threading

from deltabot_cli import BotCli

import ratelimit

for _ext, _mt in (
    ('.webp', 'image/webp'),
    ('.png', 'image/png'),
    ('.jpg', 'image/jpeg'),
    ('.jpeg', 'image/jpeg'),
    ('.gif', 'image/gif'),
    ('.svg', 'image/svg+xml'),
    ('.ico', 'image/x-icon'),
    ('.mp4', 'video/mp4'),
    ('.webm', 'video/webm'),
    ('.mp3', 'audio/mpeg'),
    ('.ogg', 'audio/ogg'),
    ('.wav', 'audio/wav'),
    ('.aac', 'audio/aac'),
    ('.m4a', 'audio/m4a'),
    ('.pdf', 'application/pdf'),
):
    mimetypes.add_type(_mt, _ext)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("bouncer_bot")

# Privacy: at INFO level aioice logs every ICE candidate pair it checks, i.e.
# the IP addresses of everyone who calls the echo service. Keep the WebRTC
# libraries at WARNING unless CALL_DEBUG_LOG=1 is set for troubleshooting.
if os.environ.get("CALL_DEBUG_LOG", "").strip().lower() not in ("1", "true", "yes", "on"):
    for _webrtc_logger in ("aioice", "aiortc"):
        logging.getLogger(_webrtc_logger).setLevel(logging.WARNING)
VERSION = "2.61.0"
# Attachments over 64 KB are not downloaded automatically. Not 1 byte: the core then also defers
# every plain text message (commands, links) to a one-by-one "download later", which delays replies.
DOWNLOAD_LIMIT = 65536
CHANNEL_MEDIA_MAX_BYTES = 20 * 1024 * 1024
CHANNEL_MEDIA_MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024

DC_FALLBACK_PATTERN = re.compile(
    r'\s*\[(?:Image|Video|Voice|Audio|Document|File|Sticker|Gif)[ \-–]+[^\]]+\]',
    re.IGNORECASE
)


def log_version_info(bot):
    """Log version information of Bouncer Bot, DeltaChat Core, RPC Client, and key dependencies on startup."""
    try:
        import importlib.metadata

        def get_pkg_ver(pkg_name):
            try:
                return importlib.metadata.version(pkg_name)
            except Exception:
                return None

        rpc_client_ver = get_pkg_ver("deltachat-rpc-client") or get_pkg_ver("deltachat2") or "unknown"
        cli_ver = get_pkg_ver("deltabot-cli") or "unknown"
        cmping_ver = get_pkg_ver("cmping") or "unknown"
        cmcall_ver = get_pkg_ver("cmcall") or "unknown"

        core_ver = "unknown"
        try:
            sys_info = bot.rpc.get_system_info()
            if isinstance(sys_info, dict):
                core_ver = sys_info.get("deltachat_core_version", "unknown")
            else:
                core_ver = getattr(sys_info, "deltachat_core_version", "unknown")
        except Exception as e:
            core_ver = f"error ({e})"

        bot.logger.info(f"=== Bouncer Bot v{VERSION} Startup Version Check ===")
        bot.logger.info(
            f"Bouncer Bot: {VERSION} | DeltaChat Core: {core_ver} | "
            f"RPC Client: {rpc_client_ver} | deltabot-cli: {cli_ver} | cmping: {cmping_ver} | "
            f"cmcall: {cmcall_ver}"
        )
    except Exception as e:
        bot.logger.warning(f"Failed to check versions on startup: {e}")


dc_cli = BotCli("bouncer")

# Per-sender command limit (ratelimit.py): COMMAND_BURST commands at once, then COMMAND_RATE_PER_MINUTE a
# minute; 0 turns it off. Commands over the limit are ignored without an answer. The bot's admin is exempt.
COMMAND_RATE_PER_MINUTE = float(os.environ.get("COMMAND_RATE_PER_MINUTE", "10"))
COMMAND_BURST = float(os.environ.get("COMMAND_BURST", "10"))
command_buckets = ratelimit.SenderBuckets(COMMAND_RATE_PER_MINUTE, COMMAND_BURST)

_register_hook = dc_cli.on


def _command_allowed(bot, accid, event) -> bool:
    msg = getattr(event, "msg", None)
    sender = getattr(msg, "from_id", None)
    if not isinstance(sender, int) or sender <= 9 or sender == DC_CONTACT_ID_SELF:
        return True
    import database
    import dc_helpers  # config is imported first

    key = dc_helpers.sender_key(bot, accid, sender) if command_buckets.enabled else ""

    def is_admin():  # asked only when a command would be refused
        try:
            if key.startswith("id:") and database.get_admin_fingerprint():
                return False  # no key: not the admin, and no second lookup for a flood
            return dc_helpers._is_dc_admin(bot, accid, sender)
        except Exception:
            return False

    if command_buckets.enabled and not command_buckets.allow(key):
        if not is_admin():
            logger.debug(f"Command from contact {sender} ignored: per-sender limit")
            return False
        return True
    if not dc_helpers.sender_may_command(bot, accid, msg) and not is_admin():
        logger.info(f"Command from contact {sender} ignored: not a current member of chat {msg.chat_id}")
        return False
    return True


def _on_with_sender_limit(event_filter):
    """dc_cli.on for commands: the handler runs only while the sender is inside the per-sender limit and,
    in a group, is a member of it.
    The decorated function is returned unchanged, so code and tests that call it directly are not limited."""
    decorator = _register_hook(event_filter)
    if not isinstance(getattr(event_filter, "command", None), str):
        return decorator

    def wrap(func):
        @functools.wraps(func)
        def limited(bot, accid, event, *args, **kwargs):
            if _command_allowed(bot, accid, event):
                return func(bot, accid, event, *args, **kwargs)
            return None
        decorator(limited)
        return func
    return wrap


dc_cli.on = _on_with_sender_limit

DC_CONTACT_ID_SELF = 1
INACTIVITY_DAYS_THRESHOLD = 21
INACTIVITY_SECONDS_THRESHOLD = INACTIVITY_DAYS_THRESHOLD * 24 * 3600


# Helper to read .env file into os.environ if not already present
def _load_env_file():
    for candidate in [
        os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"),
        os.path.join(os.getcwd(), ".env"),
    ]:
        if os.path.isfile(candidate):
            try:
                with open(candidate, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            k, v = line.split("=", 1)
                            k = k.strip()
                            v = v.strip().strip("'\"")
                            if k and k not in os.environ:
                                os.environ[k] = v
                break
            except Exception:
                pass

_load_env_file()

# VirusTotal rate-limiting
VIRUSTOTAL_RATE_LIMIT_SECONDS = 15.0
VIRUSTOTAL_USER_COOLDOWN_SECONDS = float(os.environ.get("VIRUSTOTAL_USER_COOLDOWN_SECONDS", "20"))
MAX_QUEUED_VIRUS = int(os.environ.get("MAX_QUEUED_VIRUS", "10"))
MAX_QUEUED_CMPING = int(os.environ.get("MAX_QUEUED_CMPING", "10"))
MAX_QUEUED_CMCALL = int(os.environ.get("MAX_QUEUED_CMCALL", "5"))

# /ip lookups (ipinfo.io + RIPEstat): one global queue, one lookup per 15 s
IP_LOOKUP_INTERVAL_SECONDS = 15.0
IP_LOOKUP_CACHE_SECONDS = 3600   # same IP / prefix / AS is answered from cache for an hour
QUEUE_MAX_PER_SENDER = int(os.environ.get("QUEUE_MAX_PER_SENDER", "2"))  # /ip, /dns, /whois, /sticker: jobs one sender may have waiting or running
IP_LOOKUP_MAX_QUEUE = 5          # more waiting lookups are refused instead of queued
# Censys host lookups (CENSYS_API_TOKEN): a free account has 100 credits per 30 days,
# 1 credit per lookup, shared with the web UI - the bot makes at most this many in 30 days.
CENSYS_MONTHLY_LIMIT = int(os.environ.get("CENSYS_MONTHLY_LIMIT", "90") or 90)
CENSYS_CACHE_SECONDS = 86400     # a host's Censys record is reused for a day

# /dns reports: a few at a time, the rest wait in a queue
DNS_WORKERS = 3
DNS_MAX_QUEUE = 50               # waiting + running; more are refused (spam guard)
DNS_CACHE_SECONDS = 300          # short: DNS is often checked right after a change
# Resolvers /dns asks by default; empty DNS_RESOLVERS= in .env uses the system resolver
DNS_RESOLVERS = [x.strip() for x in os.environ.get("DNS_RESOLVERS", "1.1.1.1,8.8.8.8").split(",") if x.strip()]

# /whois: a few lookups at a time; one server is asked at most every 5 s
# (registries such as tcinet.ru and DENIC block clients that ask too often)
WHOIS_WORKERS = 3
WHOIS_MAX_QUEUE = 50
WHOIS_HOST_INTERVAL_SECONDS = 5.0
WHOIS_CACHE_SECONDS = 3600

# CMPing monitoring
CMPING_MONITOR_INTERVAL = int(os.environ.get("CMPING_MONITOR_INTERVAL", "1800"))  # default 30 min

# Shared caches and limits for commands that read whole member lists (/slap, @mention, /search,
# /relays, /top, /chat<ID>). Everything here can be set in .env; see README.
MEMBER_CACHE_SECONDS = int(os.environ.get("MEMBER_CACHE_SECONDS", "60"))            # member list of a chat
ENC_INFO_CACHE_SECONDS = int(os.environ.get("ENC_INFO_CACHE_SECONDS", "600"))       # a contact's address list
MEMBERSHIP_CACHE_SECONDS = int(os.environ.get("MEMBERSHIP_CACHE_SECONDS", "300"))   # who is in which monitored chat
RPC_BATCH_SIZE = int(os.environ.get("RPC_BATCH_SIZE", "100"))                       # messages per get_messages call
HEAVY_COMMAND_MAX_QUEUED = int(os.environ.get("HEAVY_COMMAND_MAX_QUEUED", "4"))     # workers waiting + running per command

# ActivityPub followers (audit #5): at most this many per channel, and from one host per channel
AP_MAX_FOLLOWERS_PER_CHANNEL = int(os.environ.get("AP_MAX_FOLLOWERS_PER_CHANNEL", "5000"))
AP_MAX_FOLLOWERS_PER_HOST = int(os.environ.get("AP_MAX_FOLLOWERS_PER_HOST", "500"))
# /api/v1/instance (Mastodon-compatible metadata) shows this address; empty (default) shows none
INSTANCE_CONTACT_EMAIL = os.environ.get("INSTANCE_CONTACT_EMAIL", "").strip()
AVATAR_MISS_CACHE_SECONDS = int(os.environ.get("AVATAR_MISS_CACHE_SECONDS", "3600"))  # a channel without picture is not asked again this long

# Command cooldowns
BOUNCE_COOLDOWN_SECONDS = 60   # 1 minute for general commands (/bounce, /top, /relays)
SEARCH_COOLDOWN_SECONDS = 10   # 10 seconds for /search command
CMPING_COOLDOWN_SECONDS = 15   # 15 seconds for /cmping command
SLAP_COOLDOWN_SECONDS = 15     # 15 seconds for /slap command
ME_COOLDOWN_SECONDS = 5        # /me, per chat
ME_MAX_TEXT = 300              # characters of a /me line
AWAY_MAX_TEXT = 200            # characters of an /away message
AWAY_RENOTIFY_SECONDS = 3600   # one person is told about one away user at most once in this time
AWAY_NOTICES_PER_HOUR = 10     # ... and gets at most this many away notices an hour, about anybody
STICKER_COOLDOWN_SECONDS = 5   # 5 seconds for /sticker commands
STICKER_NOBG_COOLDOWN_SECONDS = 15 # 15 seconds for /stickernobg commands
CMLIST_COOLDOWN_SECONDS = int(os.environ.get("CMLIST_COOLDOWN_SECONDS", "30"))  # /cmpinglist and /cmcallstatus, per chat
CMCALL_COOLDOWN_SECONDS = 60   # 60 seconds for /cmcall (a call test takes ~30-60s)
# /chat<ID> join requests for private groups: the request is posted into the group with the sender's text
JOIN_REQUEST_COOLDOWN_SECONDS = int(os.environ.get("JOIN_REQUEST_COOLDOWN_SECONDS", "60"))  # per sender, any chat
JOIN_REQUEST_OPEN_DAYS = float(os.environ.get("JOIN_REQUEST_OPEN_DAYS", "7"))   # an open request blocks a new one this long
JOIN_REQUEST_MAX_TEXT = int(os.environ.get("JOIN_REQUEST_MAX_TEXT", "300"))     # characters of the sender's message
JOIN_REQUEST_MAX_NAME = 60                                                      # characters of the sender's name
# /newgroup (audit #8): caps per sender and for the whole bot over 24 hours, a minimum contact age (like
# CATALOG_MIN_AGE_DAYS), and groups where the bot is still alone after NEWGROUP_UNUSED_HOURS are deleted.
# The bot's admin is exempt from the caps and the age, and the admin's groups are never deleted.
NEWGROUP_MAX_PER_DAY = int(os.environ.get("NEWGROUP_MAX_PER_DAY", "3"))
NEWGROUP_MAX_PER_DAY_TOTAL = int(os.environ.get("NEWGROUP_MAX_PER_DAY_TOTAL", "30"))
NEWGROUP_MIN_AGE_DAYS = float(os.environ.get("NEWGROUP_MIN_AGE_DAYS", "3"))
NEWGROUP_UNUSED_HOURS = float(os.environ.get("NEWGROUP_UNUSED_HOURS", "24"))  # 0 keeps every group
NEWGROUP_COOLDOWN_SECONDS = 60  # /newgroup: at most one new group per minute per sender
FAQ_COOLDOWN_SECONDS = 30      # same FAQ topic (or the /faq list) at most once per 30s per chat
FAQ_MAX_TAG_LENGTH = 100       # longer messages are never checked against FAQ topics
FAQ_MAX_FILE_BYTES = 25 * 1024 * 1024  # largest attachment /save keeps a copy of
FAQ_BOT_ADDR = os.getenv("FAQ_BOT_ADDR", "").strip()  # empty disables FAQ Bot recognition
FAQ_BOT_CHECK_TTL = 60         # seconds to cache "is a FAQ Bot in this group"


def _env_flag(name: str, default: str) -> bool:
    return os.environ.get(name, default).strip().lower() not in ("0", "false", "no", "off", "")


# @mentions: "@Nick text" at the start of a group message is sent again as a
# reply to Nick's last message, so Nick gets a notification (MENTION_REPLY=0 turns it off)
MENTION_REPLY_ENABLED = _env_flag("MENTION_REPLY", "1")
MENTION_COOLDOWN_SECONDS = 10  # per sender per group
# A nick nobody in the group has is looked up with Username Bot (only in groups
# where it is a member) and its short link sent privately to the author.
# Username Bot is recognized by address (full addresses or local parts);
# an empty USERNAME_LOOKUP_URL turns the lookup off.
USERNAME_BOT_ADDRS = [
    a.strip().lower()
    for a in os.environ.get("USERNAME_BOT_ADDRS", "usernamebot").split(",")
    if a.strip()
]
USERNAME_LOOKUP_URL = os.environ.get("USERNAME_LOOKUP_URL", "https://deltachat.id").strip()


# Catalog submissions by regular users (/chatadd, /dchanneladd). The admin can
# switch them off at runtime with /catalogsubmit off (stored in the database,
# wins over CATALOG_SUBMISSIONS). Contact age is how long the bot has known the
# sender: chatmail accounts are free and disposable, so age is the one thing a
# spammer cannot fake cheaply.
CATALOG_SUBMISSIONS_ENABLED = _env_flag("CATALOG_SUBMISSIONS", "1")
CATALOG_MIN_AGE_DAYS = float(os.environ.get("CATALOG_MIN_AGE_DAYS", "3"))
# Older submitters are listed at once (no red flags required); 0 = always review
CATALOG_AUTO_APPROVE_DAYS = float(os.environ.get("CATALOG_AUTO_APPROVE_DAYS", "30"))
CATALOG_MAX_PENDING_PER_USER = int(os.environ.get("CATALOG_MAX_PENDING_PER_USER", "2"))
CATALOG_MAX_PER_WEEK = int(os.environ.get("CATALOG_MAX_PER_WEEK", "5"))
CATALOG_MAX_PENDING_TOTAL = int(os.environ.get("CATALOG_MAX_PENDING_TOTAL", "50"))
# Distinct reporters (each at least CATALOG_MIN_AGE_DAYS old) that hide a listed entry until review
CATALOG_REPORT_THRESHOLD = int(os.environ.get("CATALOG_REPORT_THRESHOLD", "3"))
CATALOG_MAX_REPORTS_PER_DAY = 5  # reports one person (key) may send in a day, over all entries
# A match never rejects by itself: it only stops auto-approval and is shown to the admin
CATALOG_STOPWORDS = [
    w.strip().lower()
    for w in os.environ.get(
        "CATALOG_STOPWORDS",
        "airdrop,giveaway,usdt,signals,pump,casino,betting,forex,onlyfans,escort,18+,porn,"
        "earn money,заработ,казино,ставки,раздача,крипт",
    ).split(",")
    if w.strip()
]


# Echo calls: the bot answers Delta Chat calls and echoes the caller's audio
CALL_ECHO_ENABLED = _env_flag("CALL_ECHO", "1")
CALL_ECHO_WHO = os.environ.get("CALL_ECHO_WHO", "everybody").strip().lower()  # everybody | contacts
CALL_ECHO_DELAY = float(os.environ.get("CALL_ECHO_DELAY", "0"))  # seconds of playback delay
CALL_ECHO_MAX_SECONDS = int(os.environ.get("CALL_ECHO_MAX_SECONDS", "300"))
CALL_ECHO_MAX_CONCURRENT = int(os.environ.get("CALL_ECHO_MAX_CONCURRENT", "2"))
CALL_ECHO_CONNECT_TIMEOUT = 20
# Seconds to wait for the "call ended" message after the caller's media closed
# before reporting a dropped connection (it travels through the relays)
CALL_ECHO_HANGUP_GRACE = 15
# STUN for echo calls: auto = the relay's TURN server doubles as STUN (like the
# Delta Chat apps), off = TURN only, or an explicit host:port / stun:host:port
CALL_ECHO_STUN = os.environ.get("CALL_ECHO_STUN", "auto").strip().lower()
# Days to keep the per-call statistics behind /callstats; 0 = keep none
CALL_ECHO_LOG_DAYS = int(os.environ.get("CALL_ECHO_LOG_DAYS", "30"))
# Extra TURN host names to recognize in callers' relay candidates (comma
# separated); turn.delta.chat, the bot's relays and the monitored relays are
# always known
CALL_TURN_HOSTS = [h.strip().lower() for h in os.environ.get("CALL_TURN_HOSTS", "").split(",") if h.strip()]
# The browser TURN test page (/test-turn): on by default
TURN_TEST_PAGE = _env_flag("TURN_TEST_PAGE", "1")

# Voice meetings (/meet): an audio bridge on top of calls. Switched on by the
# admin with /meets on (off by default). Every participant costs an Opus
# decode + encode, so places are a budget shared by all rooms: one room can use
# all MEET_TOTAL_SLOTS, two rooms get half each, and a second room is refused
# while the first one is fuller than that.
MEET_TOTAL_SLOTS = int(os.environ.get("MEET_TOTAL_SLOTS", "8"))
MEET_MAX_ROOMS = int(os.environ.get("MEET_MAX_ROOMS", "2"))
MEET_MAX_PARTICIPANTS = int(os.environ.get("MEET_MAX_PARTICIPANTS", "8"))  # per room
MEET_IDLE_MINUTES = int(os.environ.get("MEET_IDLE_MINUTES", "60"))  # after the last person left
MEET_MAX_HOURS = float(os.environ.get("MEET_MAX_HOURS", "6"))  # hard limit per room
MEET_RING_SECONDS = int(os.environ.get("MEET_RING_SECONDS", "45"))  # /join: how long the bot rings
MEET_MAX_ROOMS_PER_USER = int(os.environ.get("MEET_MAX_ROOMS_PER_USER", "1"))
# Background audio in meetings (/radio, /play): level relative to the voices,
# and how far it drops while someone talks
MEET_MUSIC_VOLUME = float(os.environ.get("MEET_MUSIC_VOLUME", "0.35"))
MEET_MUSIC_DUCK = float(os.environ.get("MEET_MUSIC_DUCK", "0.3"))
PLAY_MAX_BYTES = 100 * 1024 * 1024  # largest file /play decodes

# Call monitoring between relays (cmcall), the call-side twin of the cmping monitor
CMCALL_MONITOR_INTERVAL = int(os.environ.get("CMCALL_MONITOR_INTERVAL", "3600"))  # 0 disables
CMCALL_MONITOR_DURATION = int(os.environ.get("CMCALL_MONITOR_DURATION", "5"))  # seconds of beeps per call
CMCALL_DEGRADED_LOSS_PCT = float(os.environ.get("CMCALL_DEGRADED_LOSS_PCT", "10"))
CMCALL_NOTICES = os.environ.get("CMCALL_NOTICES", "1").strip().lower() in ("1", "true", "yes", "on")
CMCALL_ALERTS = os.environ.get("CMCALL_ALERTS", "0").strip().lower() in ("1", "true", "yes", "on")

# Quorum verdicts from a paired Uptime node (verdict.py): off until the owner turns it on. With the flag off,
# or with no bound source, the monitors work exactly as without it.
VERDICT_ENABLED = _env_flag("UPTIME_VERDICT", "0")
VERDICT_DEADLINE = max(10, min(600, int(os.environ.get("VERDICT_DEADLINE", "120"))))  # seconds to wait for an answer
VERDICT_CHECKS = [c for c in (x.strip() for x in os.environ.get("VERDICT_CHECKS", "imaps993,smtps465").split(","))
                  if c in ("smtp25", "smtps465", "tcp587", "imaps993", "tcp443")][:3] or ["imaps993", "smtps465"]
# 1: Uptime runs on the same host network as this bot, so a single voter's "up" proves nothing (needs 2 voters)
VERDICT_SAME_NETWORK = _env_flag("VERDICT_SAME_NETWORK", "0")

DOMAIN_REGEX = re.compile(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+$')

REGULAR_MAIL_DOMAINS = {
    "yandex.ru", "yandex.com", "ya.ru",
    "mail.ru", "list.ru", "bk.ru", "inbox.ru", "internet.ru",
    "rambler.ru"
}

# Age indicator: each circle/square = 1 week of bot knowing the user
_AGE_CIRCLES = ["🔴", "🟠", "🟡", "🟢", "🔵", "🟣", "🟤", "⚫", "⚪"]
_AGE_SQUARES = ["🟥", "🟧", "🟨", "🟩", "🟦", "🟪", "🟫", "⬛", "⬜"]
