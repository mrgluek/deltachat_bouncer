"""Mutable runtime state shared across modules.

Everything here is either a lock, a cache, or a live handle set once the bot
connects (dc_bot_instance/dc_accid). Other modules must always go through
`state.<name>` (never `from state import <name>`) for any value that gets
*rebound* at runtime (dc_bot_instance, dc_accid, the cmping/index caches,
etc.) - a bare import would freeze a stale reference the moment the module
loads. Values that are only ever mutated in place (dict/list/lock contents)
are safe either way, but we use `state.<name>` consistently for clarity.
"""
import os
import threading

import config
import database
import ratelimit
from ttl_cache import TTLCache

dc_bot_instance = None
dc_accid = None

# Anti-spam: {chat_id: timestamp}
_chat_bounce_anti_spam: dict[int, float] = {}
_chat_top_anti_spam: dict[int, float] = {}
_chat_invite_anti_spam: dict[int, float] = {}
_newgroup_anti_spam: dict[int, float] = {}  # keyed by sender contact id, not chat
_join_request_anti_spam: dict[int, float] = {}  # /chat<ID> join requests, keyed by sender contact id
_chat_anti_spam = _chat_bounce_anti_spam  # alias for backwards compatibility
_chat_relays_anti_spam: dict[int, float] = {}
_chat_search_anti_spam: dict[int, float] = {}
_chat_cmping_anti_spam: dict[int, float] = {}
_virus_anti_spam: dict[int, float] = {}  # keyed by sender contact id
_virus_cooldown_notified: dict[int, float] = {}  # sender -> notified cooldown window
_command_queue_lock = threading.Lock()
_command_pending: dict[str, int] = {}
_sender_pending: dict[tuple, int] = {}  # (queue name, sender id) -> jobs waiting + running
_chat_slap_anti_spam: dict[int, float] = {}
_mention_anti_spam: dict[tuple[int, int], float] = {}  # keyed by (chat id, sender id)
_chat_me_anti_spam: dict[int, float] = {}
_report_buckets = ratelimit.SenderBuckets(config.CATALOG_MAX_REPORTS_PER_DAY / 1440.0, config.CATALOG_MAX_REPORTS_PER_DAY)
# Away notices are private messages from the bot: per (recipient key, away user key) and per recipient key
_away_pair_buckets = ratelimit.SenderBuckets(60.0 / config.AWAY_RENOTIFY_SECONDS, 1)
_away_recipient_buckets = ratelimit.SenderBuckets(config.AWAY_NOTICES_PER_HOUR / 60.0, config.AWAY_NOTICES_PER_HOUR)
_chat_sticker_anti_spam: dict[int, float] = {}
_chat_stickernobg_anti_spam: dict[int, float] = {}
_rembg_global_lock = threading.Lock()
_domain_locks: dict[str, threading.Lock] = {}
_domain_locks_lock = threading.Lock()
_cmping_global_lock = threading.Lock()
_chat_cmcall_anti_spam: dict[int, float] = {}
_chat_cmpinglist_anti_spam: dict[int, float] = {}
_chat_cmcallstatus_anti_spam: dict[int, float] = {}
_cmcall_global_lock = threading.Lock()

# Echo call service (calls.EchoCallManager), set in on_start when enabled
echo_call_manager = None
# Voice meetings (meet.MeetManager), created on first /meet or /join
meet_manager = None

# Protect related monitoring state; never hold across database/RPC/network calls.
_monitor_lock = threading.RLock()

# CMCall monitoring state
_cmcall_monitor_idx_db = database.get_config("cmcall_monitor_index")
_cmcall_monitor_index = int(_cmcall_monitor_idx_db) if _cmcall_monitor_idx_db is not None else 0
_cmcall_monitor_running = False

# Persistent rembg / u2net models storage
if os.getenv("DC_DB_DIR"):
    _default_u2net_dir = os.path.join(os.getenv("DC_DB_DIR"), "u2net")
    os.environ.setdefault("U2NET_HOME", _default_u2net_dir)
    os.environ.setdefault("REMBG_HOME", _default_u2net_dir)

CHANNEL_MEDIA_DIR = os.path.join(os.getenv("DC_DB_DIR", "data"), "channel_media")
os.makedirs(CHANNEL_MEDIA_DIR, exist_ok=True)
# Group FAQ: saved answer files, throttling and the FAQ Bot presence cache
FAQ_MEDIA_DIR = os.path.join(os.getenv("DC_DB_DIR", "data"), "faq")
_faq_anti_spam: dict[tuple[int, str], float] = {}  # (chat_id, topic) -> last answer
_faq_bot_cache: dict[int, tuple[float, bool]] = {}  # chat_id -> (checked_at, present)
bot_invite_link_cache = {}
_avatar_miss_cache: dict[str, float] = {}  # channel token -> until when "no picture" is remembered
index_page_html_cache = None

# VirusTotal global lock and rate-limiting
_vt_global_lock = threading.Lock()
_vt_last_request_time = 0.0

# /ip lookups: cache (key -> (time, text)), queue counter and the lock that serializes requests
_ip_lookup_lock = threading.Lock()
_ip_lookup_queue_lock = threading.Lock()
_ip_lookup_cache: dict[str, tuple[float, str]] = {}
_ip_lookup_pending = 0
_ip_lookup_last_time = 0.0
_censys_cache: dict[str, tuple[float, dict | None]] = {}  # ip -> (time, host record)

# /dns: cache (key -> (time, text)) and the number of queued + running reports
_dns_lock = threading.Lock()
_dns_cache: dict[str, tuple[float, str]] = {}
_dns_pending = 0

# /whois: cache, queue counter, per-server pacing and bootstrap data
_whois_lock = threading.Lock()
_whois_cache: dict[str, tuple[float, str]] = {}
_whois_pending = 0
_whois_host_locks: dict[str, threading.Lock] = {}
_whois_host_last: dict[str, float] = {}
_whois_bootstrap: dict[str, tuple[float, list]] = {}  # IANA RDAP: dns / ipv4 / ipv6 / asn
_whois_servers: dict[str, str | None] = {}            # TLD -> port-43 server
_whois_psl = None                                     # (fetched_at, Public Suffix List rules)

# CMPing monitoring state
_cmping_monitor_idx_db = database.get_config("cmping_monitor_index")
_cmping_monitor_index = int(_cmping_monitor_idx_db) if _cmping_monitor_idx_db is not None else 0
_cmping_monitor_running = False

_cmping_last_results: dict[tuple, dict] = database.get_all_cmping_results()
_cmping_server_status: dict[str, bool] = {}
_cmping_server_errors: dict[str, str] = {}
_cmping_incident_last_edit_state = {}


def _set_cmping_server_status(server: str, is_healthy: bool, error: str | None = None):
    global _cmping_server_status, _cmping_server_errors
    with _monitor_lock:
        _cmping_server_status[server] = is_healthy
        while len(_cmping_server_status) > 500:
            _cmping_server_status.pop(next(iter(_cmping_server_status)), None)
        if error:
            _cmping_server_errors[server] = error
            while len(_cmping_server_errors) > 500:
                _cmping_server_errors.pop(next(iter(_cmping_server_errors)), None)
        elif error is not None or is_healthy:
            _cmping_server_errors.pop(server, None)


def cmping_status_of(domains) -> dict[str, bool]:
    """Health of just these servers ({domain: healthy}; servers without a status are left out).

    Cheap enough for every message: no copy of the whole monitoring state."""
    with _monitor_lock:
        return {d: _cmping_server_status[d] for d in domains if d in _cmping_server_status}


def cmping_status_snapshot() -> dict[str, bool]:
    with _monitor_lock:
        return dict(_cmping_server_status)


def _snapshot_cmping_state():
    """Copy a consistent monitoring view for formatting outside the lock."""
    with _monitor_lock:
        return {
            "results": {key: dict(result) for key, result in _cmping_last_results.items()},
            "status": dict(_cmping_server_status),
            "errors": dict(_cmping_server_errors),
            "index": _cmping_monitor_index,
            "incident_edits": dict(_cmping_incident_last_edit_state),
        }


# Delayed-command debouncing (e.g. /bounce retried before its cooldown queue fires)
_pending_delayed_commands: dict[str, tuple[threading.Timer, list[int]]] = {}
_pending_delayed_lock = threading.Lock()

# Channel web-preview caches
_channel_preview_cache = TTLCache()  # key -> (expires_at, etag, html)
_channel_rss_cache = TTLCache()  # key -> (expires_at, etag, rss_xml)
_qr_cache: dict[str, tuple[bytes, str]] = {}  # key -> (bytes, content_type)


def get_bot_invite_link() -> str:
    if "link" in bot_invite_link_cache:
        return bot_invite_link_cache["link"]
    cfg_link = database.get_config("bot_invite_link")
    if cfg_link:
        return cfg_link
    if dc_bot_instance and dc_accid:
        try:
            link = dc_bot_instance.rpc.get_chat_securejoin_qr_code(dc_accid, None)
            if link:
                bot_invite_link_cache["link"] = link
                return link
        except Exception as e:
            import config
            config.logger.warning(f"Could not get securejoin link: {e}")
    return ""
