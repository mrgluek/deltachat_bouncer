"""Generic Delta Chat RPC helpers shared across command/handler modules.

Admin/fingerprint checks, message sending with transport-stat tracking,
reactions, the delayed-command debouncer, and small chat-lookup utilities.
"""
import ipaddress
import logging
import os
import pathlib
import re
import sqlite3
import threading
import time

from deltachat2 import MsgData

import config
import database
from netutil import is_public_ip
import dc_fingerprint
import state
from config import logger
from outbox import outbox, PRIO_ALERT, PRIO_REPLY, PRIO_LOW  # noqa: F401  (priorities for callers)


def one_line(text: str, limit: int) -> str:
    """Text chosen by somebody else, as one line of at most `limit` characters."""
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[:max(0, limit - 1)].rstrip() + "…"


# A slash that Delta Chat would show as a tappable command; the slashes of a URL or a path are left alone
_COMMAND_SLASH_RE = re.compile(r"(?<![\w/:.])/(?=[A-Za-z])")


def quote_untrusted(text: str, limit: int) -> str:
    """Somebody's text inside a notice of the bot: one line, capped, and no tappable command in it."""
    return _COMMAND_SLASH_RE.sub("\u2215", one_line(text, limit))


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def safe_error_text(text, limit: int = 300) -> str:
    """Error text that came from a relay or a tool, before it is stored or shown: one line without control
    characters, commands, links or Markdown emphasis. Words, addresses and "@" stay (the monitors read them)."""
    if not isinstance(text, str):
        text = str(text or "")
    text = _CONTROL_RE.sub(" ", text[:limit * 4])
    text = text.replace("://", ": ").replace("*", "").replace("`", "")
    return quote_untrusted(text, limit)


def sender_key(bot, accid, contact_id) -> str:
    """What limits are counted by: the contact's key fingerprint (one person can have several contacts),
    the contact id only when the core shows no key. The fingerprint is cached for an hour, a missing one for
    _NO_KEY_CACHE_SECONDS: this is asked before the limit, for every command."""
    cache_key = (accid, contact_id)
    if _cache_get(_no_key_cache, cache_key, bot.rpc, _NO_KEY_CACHE_SECONDS):
        return f"id:{contact_id}"
    try:
        fp = _get_contact_fingerprint(bot, accid, contact_id)
    except Exception:
        fp = None
    if isinstance(fp, str) and fp:
        return fp
    _cache_put(_no_key_cache, cache_key, bot.rpc, True)
    return f"id:{contact_id}"


def is_current_member(bot, accid, chat_id, contact_id) -> bool:
    """Read from the core, not from the member cache: a removed member must not count for another minute."""
    try:
        return contact_id in bot.rpc.get_chat_contacts(accid, chat_id)
    except Exception as e:
        logger.warning(f"Could not read the members of chat {chat_id}: {e}")
        return False


def withdraw_invite_link(bot, accid, chat_id, link: str | None = None) -> bool:
    """Withdraws the bot's invite link of a chat (the core keeps one per chat): links handed out before stop
    working. `link`: a particular one the bot stored, else the current one."""
    try:
        link = link or bot.rpc.get_chat_securejoin_qr_code(accid, chat_id)
        qr_info = bot.rpc.check_qr(accid, link)
        if qr_info.get("kind") != "withdrawVerifyGroup":
            return False
        bot.rpc.set_config_from_qr(accid, link)
        logger.info(f"Withdrew the invite link of chat {chat_id}")
        return True
    except Exception as e:
        logger.error(f"Failed to withdraw the invite link of chat {chat_id}: {e}")
        return False


def sender_may_command(bot, accid, msg) -> bool:
    """A command sent into a group counts only from a current member, under their own name."""
    import moderation  # it imports this module
    chat_id = getattr(msg, "chat_id", None)
    if not isinstance(chat_id, int):
        return True  # not a message of a chat
    # The type of a chat never changes: cached, so a command in a private chat costs no RPC here
    chat_type = moderation._chat_type_map(bot, accid, [chat_id]).get(chat_id)
    if chat_type is None:
        return False
    if chat_type != "Group":
        return True
    override = getattr(msg, "override_sender_name", None)
    if isinstance(override, str) and override:
        return False
    return is_current_member(bot, accid, chat_id, msg.from_id)


def _start_command_worker(bot, accid, msg, command, limit, target, args, react=True):
    """Reserve running + waiting capacity before creating a command thread."""
    with state._command_queue_lock:
        full = state._command_pending.get(command, 0) >= limit
        if not full:
            state._command_pending[command] = state._command_pending.get(command, 0) + 1
    if full:
        _send(bot, accid, msg.chat_id, "⏳ Too many requests are waiting, please try again in a minute.")
        return

    def release():
        with state._command_queue_lock:
            state._command_pending[command] -= 1

    def run(*worker_args):
        try:
            target(*worker_args)
        finally:
            release()

    try:
        if react:
            _react(bot, accid, msg.id, "⏳")
        threading.Thread(target=run, args=args, daemon=True).start()
    except BaseException:
        release()
        raise


# ── Shared reads: batched RPC and short-lived caches ──
# Several commands used to read a member list with one get_contact (and one
# get_contact_encryption_info) per member, on the event thread. The helpers below fetch contacts and
# messages in one call per batch (get_contacts_by_ids / get_messages; a per-item fallback keeps working
# if the core lacks them) and keep the member list for MEMBER_CACHE_SECONDS. Cache entries remember the
# rpc object they came from, so a different bot instance (tests) never sees them.

_cache_lock = threading.Lock()
_member_cache: dict = {}
_enc_info_cache: dict = {}
_membership_cache: dict = {}
_CACHE_MAX = 4096


def clear_read_caches():
    with _cache_lock:
        _member_cache.clear()
        _enc_info_cache.clear()
        _membership_cache.clear()
        _fp_cache.clear()
        _no_key_cache.clear()


def _cache_get(cache, key, rpc, ttl):
    with _cache_lock:
        entry = cache.get(key)
    if entry and entry[1] is rpc and time.time() - entry[0] < ttl:
        return entry[2]
    return None


def _cache_put(cache, key, rpc, value):
    now = time.time()
    with _cache_lock:
        if len(cache) >= _CACHE_MAX:
            for k in sorted(cache, key=lambda k: cache[k][0])[:_CACHE_MAX // 4]:
                cache.pop(k, None)
        cache[key] = (now, rpc, value)


_fallback_warned: set = set()


def _warn_fallback_once(method, error):
    """The first fallback per process and method is logged at WARNING: a core that always falls back to
    one call per item would otherwise only show in the load."""
    if method in _fallback_warned:
        logger.debug(f"{method} unavailable, reading one by one: {error}")
        return
    _fallback_warned.add(method)
    logger.warning(f"{method} failed ({error}); reading one by one from now on when it fails "
                   f"(this is logged once per process)")


def get_contacts_map(bot, accid, ids) -> dict:
    """{contact_id: contact} in one get_contacts_by_ids call; ids it did not return are read one by one."""
    ids = list(dict.fromkeys(ids))
    out = {}
    if not ids:
        return out
    try:
        res = bot.rpc.get_contacts_by_ids(accid, ids)
        if isinstance(res, dict):
            for key, value in res.items():
                try:
                    if isinstance(value, dict) and "address" in value:
                        out[int(key)] = value
                except (TypeError, ValueError):
                    continue
    except Exception as e:
        _warn_fallback_once("get_contacts_by_ids", e)
    if not out:
        _warn_fallback_once("get_contacts_by_ids", "no usable result")
    for cid in ids:
        if cid not in out:
            try:
                out[cid] = bot.rpc.get_contact(accid, cid)
            except Exception:
                continue
    return out


_core_db_paths: dict = {}  # accid -> (rpc, path of the account database)


def get_member_add_times(bot, accid, chat_id) -> dict | None:
    """{contact_id: when the core has the contact added to this group} for the current members, one
    query for the whole chat. The JSON-RPC API does not give it, so it is read (read-only) from the
    account database; 0 means the core does not know. None if it cannot be read."""
    try:
        cached = _core_db_paths.get(accid)
        if cached is None or cached[0] is not bot.rpc:
            path = bot.rpc.get_info(accid).get("database_dir")
            if not isinstance(path, str) or not path:
                raise ValueError("the core did not give the account database path")
            cached = _core_db_paths[accid] = (bot.rpc, path)
        uri = pathlib.Path(os.path.abspath(cached[1])).as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        try:
            return dict(conn.execute(
                "SELECT contact_id, add_timestamp FROM chats_contacts "
                "WHERE chat_id = ? AND add_timestamp >= remove_timestamp", (chat_id,)).fetchall())
        finally:
            conn.close()
    except Exception as e:
        config.logger.error(f"Could not read member add times of chat {chat_id} from the core database: {e}")
        return None


def get_messages_map(bot, accid, ids) -> dict:
    """{message_id: message} in one get_messages call; ids it did not return are read one by one."""
    ids = list(dict.fromkeys(ids))
    out = {}
    if not ids:
        return out
    try:
        res = bot.rpc.get_messages(accid, ids)
        if isinstance(res, dict):
            for key, value in res.items():
                try:
                    if isinstance(value, dict) and value.get("kind", "message") == "message" and "from_id" in value:
                        out[int(key)] = value
                except (TypeError, ValueError):
                    continue
    except Exception as e:
        _warn_fallback_once("get_messages", e)
    if not out:
        _warn_fallback_once("get_messages", "no usable result")
    for mid in ids:
        if mid not in out:
            try:
                out[mid] = bot.rpc.get_message(accid, mid)
            except Exception:
                continue
    return out


def iter_recent_messages(bot, accid, chat_id, limit, before_msg_id=None, chunk=None):
    """Yield (msg_id, message) newest first, at most `limit` messages (None: all), read `chunk` at a time."""
    chunk = chunk or config.RPC_BATCH_SIZE
    msg_ids = bot.rpc.get_message_ids(accid, chat_id, False, False)
    ids = [m for m in (msg_ids[-limit:] if limit else msg_ids) if before_msg_id is None or m < before_msg_id]
    ids.reverse()
    for i in range(0, len(ids), chunk):
        part = ids[i:i + chunk]
        loaded = get_messages_map(bot, accid, part)
        for mid in part:
            if mid in loaded:
                yield mid, loaded[mid]


def get_chat_members(bot, accid, chat_id, include_self=True) -> list | None:
    """Members as [(contact_id, contact)] (the bot included unless include_self is False, other special
    ids left out), cached for MEMBER_CACHE_SECONDS. None when the member list cannot be read."""
    ttl = config.MEMBER_CACHE_SECONDS
    key = (accid, chat_id, include_self)
    cached = _cache_get(_member_cache, key, bot.rpc, ttl)
    if cached is not None:
        return cached
    try:
        member_ids = bot.rpc.get_chat_contacts(accid, chat_id)
    except Exception as e:
        logger.error(f"Failed to get chat contacts for chat {chat_id}: {e}")
        return None
    wanted = [cid for cid in member_ids if cid > 9 or (include_self and cid == config.DC_CONTACT_ID_SELF)]
    contacts = get_contacts_map(bot, accid, wanted)
    members = [(cid, contacts[cid]) for cid in wanted if cid in contacts]
    _cache_put(_member_cache, key, bot.rpc, members)
    return members


def get_chat_member_ids(bot, accid, chat_id):
    """Member ids of a chat, cached for MEMBER_CACHE_SECONDS (None if unreadable)."""
    key = (accid, chat_id, "ids")
    cached = _cache_get(_member_cache, key, bot.rpc, config.MEMBER_CACHE_SECONDS)
    if cached is not None:
        return cached
    try:
        ids = set(bot.rpc.get_chat_contacts(accid, chat_id))
    except Exception as e:
        logger.error(f"Failed to get chat contacts for chat {chat_id}: {e}")
        return None
    _cache_put(_member_cache, key, bot.rpc, ids)
    return ids


def contact_attr(contact, name, default=None):
    if isinstance(contact, dict):
        return contact.get(name, default)
    return getattr(contact, name, default)


def get_contact_enc_info(bot, accid, contact_id) -> str:
    """get_contact_encryption_info (it lists every address of the contact), cached for
    ENC_INFO_CACHE_SECONDS. Errors give "" and are not cached."""
    key = (accid, contact_id)
    cached = _cache_get(_enc_info_cache, key, bot.rpc, config.ENC_INFO_CACHE_SECONDS)
    if cached is not None:
        return cached
    try:
        info = bot.rpc.get_contact_encryption_info(accid, contact_id) or ""
    except Exception:
        return ""
    if not isinstance(info, str):
        return ""
    _cache_put(_enc_info_cache, key, bot.rpc, info)
    return info


def find_last_message_from(bot, accid, chat_id, contact_id, before_msg_id=None, limit=500):
    """Id of contact_id's latest non-info message before before_msg_id among the last `limit`, or None.
    Messages are read in batches, newest first, and the scan stops at the first hit."""
    try:
        for mid, m in iter_recent_messages(bot, accid, chat_id, limit, before_msg_id):
            if contact_attr(m, "from_id") == contact_id and not contact_attr(m, "is_info", False):
                return mid
    except Exception as e:
        logger.error(f"Failed to scan messages in chat {chat_id}: {e}")
    return None


def run_heavy(bot, accid, msg, command, target, *args):
    """Run a command that reads many members or messages off the event thread (like /cmping), with a
    bounded number of workers per command. The tests set BOUNCER_HEAVY_INLINE=1 to run it in place."""
    if os.environ.get("BOUNCER_HEAVY_INLINE") == "1":
        target(*args)
        return
    _start_command_worker(bot, accid, msg, command, config.HEAVY_COMMAND_MAX_QUEUED, target, args, react=False)


def acquire_sender_slot(queue: str, sender: int) -> bool:
    """Reserve one of the config.QUEUE_MAX_PER_SENDER places a sender may hold in a shared queue
    (/ip, /dns, /whois): one account used to be able to fill the whole queue. False when none is free."""
    limit = config.QUEUE_MAX_PER_SENDER
    if limit <= 0 or not isinstance(sender, int):
        return True
    with state._command_queue_lock:
        held = state._sender_pending.get((queue, sender), 0)
        if held >= limit:
            return False
        state._sender_pending[(queue, sender)] = held + 1
    return True


def release_sender_slot(queue: str, sender) -> None:
    if config.QUEUE_MAX_PER_SENDER <= 0 or not isinstance(sender, int):
        return
    with state._command_queue_lock:
        held = state._sender_pending.get((queue, sender), 0) - 1
        if held > 0:
            state._sender_pending[(queue, sender)] = held
        else:
            state._sender_pending.pop((queue, sender), None)


def _relay_domain_valid(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False
    except ValueError:
        import config
        return bool(config.DOMAIN_REGEX.fullmatch(host))


def _public_relay(host):
    """Resolve in a worker, refusing missing, mixed or non-public addresses."""
    import dns.exception
    import dns.resolver
    import dnscheck

    if not _relay_domain_valid(host):
        return False
    resolver = dnscheck.make_resolver()
    addresses = []
    try:
        for rtype in ("A", "AAAA"):
            try:
                addresses.extend(ipaddress.ip_address(r.to_text())
                                 for r in resolver.resolve(host, rtype, lifetime=3))
            except dns.resolver.NoAnswer:
                pass
    except (dns.exception.DNSException, ValueError):
        return False
    # Yggdrasil (200::/7) is an overlay network this host cannot reach; relays that also
    # publish such an AAAA record are judged by their remaining addresses.
    ygg = ipaddress.ip_network("200::/7")
    addresses = [ip for ip in addresses if not (ip.version == 6 and ip in ygg)]
    return bool(addresses) and all(is_public_ip(ip) for ip in addresses)


def _check_public_relays(bot, accid, chat_id, hosts):
    for host in dict.fromkeys(hosts):
        if not _public_relay(host):
            _send(bot, accid, chat_id, f"❌ {host} does not point to a public address.")
            return False
    return True


def _get_domain_lock(domain: str) -> threading.Lock:
    with state._domain_locks_lock:
        if domain not in state._domain_locks:
            state._domain_locks[domain] = threading.Lock()
        return state._domain_locks[domain]


def _prune_anti_spam_dicts():
    """Prune anti-spam entries older than 3600 seconds to prevent memory growth."""
    now = time.time()
    cutoff = now - 3600
    for spam_dict in (
        state._chat_bounce_anti_spam,
        state._chat_top_anti_spam,
        state._chat_invite_anti_spam,
        state._newgroup_anti_spam,
        state._join_request_anti_spam,
        state._chat_relays_anti_spam,
        state._chat_search_anti_spam,
        state._chat_cmping_anti_spam,
        state._virus_anti_spam,
        state._virus_cooldown_notified,
        state._chat_cmcall_anti_spam,
        state._chat_cmpinglist_anti_spam,
        state._chat_cmcallstatus_anti_spam,
        state._chat_slap_anti_spam,
        state._mention_anti_spam,
        state._chat_sticker_anti_spam,
        state._chat_stickernobg_anti_spam,
        state._faq_anti_spam,
    ):
        expired = [cid for cid, ts in list(spam_dict.items()) if ts < cutoff]
        for cid in expired:
            spam_dict.pop(cid, None)


def _prune_domain_locks(active_domains: set[str]):
    """Remove locks for domains that are no longer monitored."""
    with state._domain_locks_lock:
        stale = [d for d in list(state._domain_locks.keys()) if d not in active_domains]
        for d in stale:
            state._domain_locks.pop(d, None)


def _get_bot_domains(bot, accid) -> list[str]:
    """Get the bot's transport domains. Returns a list of domain strings."""
    bot_domains = []
    try:
        transports = bot.rpc.list_transports(accid)
    except Exception:
        transports = []

    for t in transports:
        addr = t.get('addr', '') if isinstance(t, dict) else getattr(t, 'addr', '')
        if addr:
            domain = addr.split('@')[-1] if '@' in addr else addr
            domain = domain.strip().lower()
            if domain and domain not in bot_domains:
                bot_domains.append(domain)

    # Fallback to configured active address domain
    if not bot_domains:
        try:
            addr = dc_fingerprint.get_self_addr(bot.rpc, accid)
            if addr:
                domain = addr.split('@')[-1] if '@' in addr else addr
                domain = domain.strip().lower()
                if domain and domain not in bot_domains:
                    bot_domains.append(domain)
        except Exception:
            pass

    return bot_domains


# Age indicator: each circle/square = 1 week of bot knowing the user
_AGE_CIRCLES = ["🔴", "🟠", "🟡", "🟢", "🔵", "🟣", "🟤", "⚫", "⚪"]
_AGE_SQUARES = ["🟥", "🟧", "🟨", "🟩", "🟦", "🟪", "🟫", "⬛", "⬜"]


def _get_contact_age_indicator(contact_id: int, is_multi_chat: bool = False) -> str:
    """Return a colored circle emoji (or square if member of multiple community chats)
    based on how long the bot has known this contact.
    🔴/🟥 = <1 week, 🟠/🟧 = 1-2 weeks, ... ⚪/⬜ = 8+ weeks."""
    now = time.time()
    first_seen = database.get_contact_first_seen(contact_id)
    if first_seen is None:
        database.ensure_contact_first_seen(contact_id, now)
        first_seen = now
    weeks = int((now - first_seen) / (7 * 24 * 3600))
    palette = _AGE_SQUARES if is_multi_chat else _AGE_CIRCLES
    idx = min(weeks, len(palette) - 1)
    return palette[idx]


# ── Admin helpers ──

_fp_cache: dict = {}
_no_key_cache: dict = {}  # (accid, contact id) without a key, for sender_key() only
_NO_KEY_CACHE_SECONDS = 60
_FP_CACHE_SECONDS = 3600


def _get_contact_fingerprint(bot, accid, contact_id, contact=None):
    """The contact's key fingerprint, or None; see dc_fingerprint. `contact` is unused, kept for callers.

    A found fingerprint is kept for an hour (a contact id belongs to one key; the autokick and ban
    passes ask for the same contacts again and again, and each ask is a get_contact_encryption_info
    in the core). A missing one is not cached."""
    key = (accid, contact_id)
    cached = _cache_get(_fp_cache, key, bot.rpc, _FP_CACHE_SECONDS)
    if cached is not None:
        return cached
    fp = dc_fingerprint.get_contact_fingerprint(bot.rpc, accid, contact_id)
    if fp:
        _cache_put(_fp_cache, key, bot.rpc, fp)
    return fp


def admin_key_contact_id(bot, accid):
    """The admin's contact WITH their key, for messages to the admin.

    The core keeps an address-only contact and one contact per key for each address, and
    lookup_contact_id_by_addr / create_contact give the address-only one: current cores cannot
    send to it ("e2e encryption unavailable"), so admin notices were lost. The key contact with
    the fingerprint saved by /initadmin is preferred, then the most recently seen key contact of
    the admin address (another device of the admin), then the old lookup (older cores)."""
    email = (database.get_config("admin_dc_email") or "").strip().lower()
    if not email:
        return None
    admin_fp = re.sub(r"[^0-9A-F]", "", (database.get_admin_fingerprint() or "").upper())
    try:
        candidates = bot.rpc.get_contact_ids(accid, 0, email) or []
    except Exception as e:
        logger.debug(f"Could not list admin contacts: {e}")
        candidates = []
    key_contacts = []
    for cid in candidates:
        try:
            c = bot.rpc.get_contact(accid, cid)
            get_val = c.get if isinstance(c, dict) else (lambda k, d=None, _c=c: getattr(_c, k, d))
            if (get_val("address") or "").strip().lower() != email or get_val("is_key_contact", True) is False:  # key gone in core 2.71: absent = key contact
                continue
            if admin_fp and admin_fp in (_get_contact_fingerprint(bot, accid, cid, c) or "").split(","):
                return cid
            key_contacts.append((get_val("last_seen", 0) or 0, cid))
        except Exception:
            continue
    if key_contacts:
        return max(key_contacts)[1]
    try:
        return bot.rpc.lookup_contact_id_by_addr(accid, email) or None
    except Exception:
        return None


_legacy_admin_warned = False


def _is_dc_admin(bot, accid, contact_id, contact=None):
    """Check if the given contact is the bot administrator (by email or fingerprint)."""
    try:
        # Safety check: bot itself is never the admin
        if contact_id == 1:
            return False

        # 1. Check fingerprint (strongest). It needs no contact record: the fingerprint (cached) decides.
        admin_fp = database.get_admin_fingerprint()
        if not admin_fp and not contact:
            try:
                contact = bot.rpc.get_contact(accid, contact_id)
            except Exception:
                pass
        if not admin_fp and not contact:
            return False
        if admin_fp:
            c_fp = _get_contact_fingerprint(bot, accid, contact_id, contact=contact)
            if logger.isEnabledFor(logging.DEBUG):
                logger.debug(f"Admin check (FP) for {contact_id}: stored={admin_fp}, contact={c_fp}")
            if c_fp:
                if admin_fp.upper() in c_fp.upper().split(','):
                    return True

            if logger.isEnabledFor(logging.DEBUG):
                logger.debug(f"Admin check: Fingerprint mismatch or missing for {contact_id}")
            return False

        # 2. Check email
        sender_email = contact.address
        admin_email = database.get_config("admin_dc_email")
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug(f"Admin check (Email) for {contact_id}: stored={admin_email}, contact={sender_email}")
        global _legacy_admin_warned
        if admin_email and not _legacy_admin_warned:
            _legacy_admin_warned = True  # once per run: this check is made for every contact in a list
            logger.warning("Legacy admin has no fingerprint; authorization uses email only. "
                           "Use set_admin.py to configure the admin fingerprint.")
        if admin_email and sender_email and admin_email.lower().strip() == sender_email.lower().strip():
            return True

    except Exception as e:
        logger.error(f"Critical error in admin check: {e}")
    return False


def _is_contact_autokick_ignored(bot, accid, contact_id, contact=None, ignored_fps=None) -> bool:
    """Check if the contact's cryptographic fingerprint is in the autokick ignore list.
    ignored_fps: the list already read (a set), so a pass over many members makes no query per member."""
    if ignored_fps is not None and not ignored_fps:
        return False  # nothing is ignored: no fingerprint to look up
    try:
        c_fp = _get_contact_fingerprint(bot, accid, contact_id, contact=contact)
        if c_fp:
            for fp in c_fp.upper().split(','):
                clean = fp.strip()
                if not clean:
                    continue
                if ignored_fps is not None:
                    if clean in ignored_fps:
                        return True
                elif database.is_fingerprint_autokick_ignored(clean):
                    return True
    except Exception as e:
        logger.error(f"Error checking autokick ignore for contact {contact_id}: {e}")
    return False


def _get_user_badges(bot, accid, contact_id: int, contact=None) -> str:
    """Return badges for special user roles/statuses:
    👑 = bot admin
    ⭐ = autokick ignored
    💤 = away
    """
    badges = []
    try:
        if _is_dc_admin(bot, accid, contact_id, contact=contact):
            badges.append("👑")
    except Exception:
        pass
    try:
        if _is_contact_autokick_ignored(bot, accid, contact_id, contact=contact):
            badges.append("⭐")
    except Exception:
        pass
    try:
        if database.get_away_status(contact_id):
            badges.append("💤")
    except Exception:
        pass
    return " ".join(badges)


def _get_chat_autokick_warn_threshold(autokick_days: int) -> int:
    """Calculate the inactivity threshold in days when warnings start.
    If autokick > 7 days: warnings start at autokick - 7 days.
    If autokick <= 7 days: warnings start at autokick - 1 days (minimum 1 day).
    """
    if autokick_days > 7:
        return autokick_days - 7
    return max(1, autokick_days - 1)


def _send_now(bot, accid, chat_id, msg_data):
    """send_msg right now (inside an outbox job); errors are logged and give None."""
    try:
        return bot.rpc.send_msg(accid, chat_id, msg_data)
    except Exception as e:
        if "not a member of the chat" in str(e).lower():
            logger.warning(f"Cannot send message to chat {chat_id}: bot is not a member of the chat.")
        else:
            logger.error(f"Failed to send message to chat {chat_id}: {e}")
        return None


def _result(fut, wait: bool):
    """The job's result if it ran already (outbox not started, as in tests) or wait is set, else None."""
    if wait or fut.done():
        return fut.result()
    return None


def queue_msg(bot, accid, chat_id, msg_data, priority=PRIO_REPLY, wait=False, label=None):
    """Sends a prepared MsgData through the paced outbox (see outbox.py).

    wait=True blocks until it was sent and returns the msg_id - for a message that is edited
    later, or whose file is deleted right after (the core reads the file when it sends)."""
    fut = outbox.submit(lambda: _send_now(bot, accid, chat_id, msg_data), priority=priority,
                        label=label or f"message to chat {chat_id}", wait=wait)
    return _result(fut, wait)


def _send(bot, accid, chat_id, text, reply_to_id=None, file=None, viewtype=None, priority=PRIO_REPLY, wait=False):
    """Queues a text (optionally with a file) in the paced outbox; default priority: a reply.

    Returns the msg_id only with wait=True or when sent right away (tests), else None."""
    msg_data = MsgData(text=text)
    if reply_to_id:
        msg_data.quoted_message_id = reply_to_id
    if file:
        msg_data.file = file
        msg_data.viewtype = viewtype or "File"
    return queue_msg(bot, accid, chat_id, msg_data, priority=priority, wait=wait)


def _edit_or_send(bot, accid, chat_id, msg_id, text, priority=PRIO_REPLY, key=None, reply_to_id=None,
                  on_new_id=None, wait=False):
    """Queues an edit of msg_id, or a new message if there is none or the edit fails.

    msg_id may be a callable returning the current id: it is read when the job runs, so a first
    message still waiting is merged with later updates (same key) and goes out once, as a new
    message with the latest text. on_new_id(new_id) stores a new message's id. key defaults to
    the message (a newer edit of it replaces a queued one)."""
    def job():
        current = msg_id() if callable(msg_id) else msg_id
        if current:
            try:
                bot.rpc.send_edit_request(accid, current, text)
                return current
            except Exception as e:
                logger.warning(f"Editing message {current} in chat {chat_id} failed (sending a new one): {e}")
        msg_data = MsgData(text=text)
        if reply_to_id:
            msg_data.quoted_message_id = reply_to_id
        new_id = _send_now(bot, accid, chat_id, msg_data)
        if new_id and on_new_id:
            on_new_id(new_id)
        return new_id

    if key is None and msg_id and not callable(msg_id):
        key = ("edit", msg_id)
    fut = outbox.submit(job, priority=priority, key=key, label=f"edit/message in chat {chat_id}", wait=wait)
    return _result(fut, wait)


def _react(bot, accid, msg_id, reaction, priority=PRIO_REPLY):
    """Queues a reaction; keyed by message, so a ⏳ still waiting is replaced by the final one."""
    def job():
        try:
            bot.rpc.send_reaction(accid, msg_id, [reaction] if reaction else [])
        except Exception as e:
            logger.warning(f"Failed to send reaction {reaction}: {e}")
    outbox.submit(job, priority=priority, key=("reaction", msg_id), label=f"reaction {reaction} on {msg_id}")


def reaction_text(icon: str, text: str) -> str:
    """Reaction that reads "<icon> text". The core accepts any string of under 30 bytes without
    ASCII whitespace as a reaction, so the space is a no-break space (U+00A0) and the text is cut."""
    out = icon + "\u00a0"
    for ch in text:
        if len((out + ch).encode("utf-8")) >= 30:
            break
        out += ch
    return out.rstrip("\u00a0")


def _react_or_send(bot, accid, chat_id, msg_id, icon, text, fallback_text, reply_to_id=None, priority=PRIO_REPLY):
    """Says "<icon> text" as a reaction on the user's message instead of a reply; when the
    reaction cannot be sent, sends fallback_text as before. Keyed by message like _react, so a
    later reaction (the final ☑️) replaces one still waiting."""
    def job():
        try:
            bot.rpc.send_reaction(accid, msg_id, [reaction_text(icon, text)])
        except Exception as e:
            logger.warning(f"Reaction \"{icon} {text}\" on {msg_id} failed, replying instead: {e}")
            _send(bot, accid, chat_id, fallback_text, reply_to_id=reply_to_id)  # inline: we are in the outbox thread
    outbox.submit(job, priority=priority, key=("reaction", msg_id), label=f"reaction {icon} on {msg_id}")


def command_on_cooldown(bot, accid, msg, command_key, spam_dict, seconds, handler_fn, *args) -> bool:
    """The usual per-chat cooldown (admins exempt): True when the command was put off to run once
    the cooldown is over (handler_fn is then called again with skip_cooldown=True), else the cooldown
    is started and False is returned."""
    now = time.time()
    if not _is_dc_admin(bot, accid, msg.from_id):
        diff = now - spam_dict.get(msg.chat_id, 0)
        if diff < seconds:
            _queue_delayed_command(bot, accid, msg, command_key, max(1, int(seconds - diff)), handler_fn,
                                   *args, skip_cooldown=True)
            return True
    spam_dict[msg.chat_id] = now
    return False


def _queue_delayed_command(bot, accid, msg, command_key: str, remaining_sec: float, handler_fn, *args, **kwargs) -> bool:
    """React with ⏳ and queue the command to execute once remaining_sec expires.
    When execution finishes, changes reaction to ☑️ on all queued messages.
    Suppresses duplicate executions if already pending for this chat.
    """
    _react(bot, accid, msg.id, "⏳")
    key = f"{command_key}:{msg.chat_id}"

    with state._pending_delayed_lock:
        if key in state._pending_delayed_commands:
            timer, msg_ids = state._pending_delayed_commands[key]
            if msg.id not in msg_ids:
                msg_ids.append(msg.id)
            return True

        msg_ids = [msg.id]

        def _runner():
            with state._pending_delayed_lock:
                entry = state._pending_delayed_commands.pop(key, None)
                final_msg_ids = entry[1] if entry else msg_ids
            try:
                handler_fn(*args, **kwargs)
                for mid in final_msg_ids:
                    _react(bot, accid, mid, "☑️")
            except Exception as e:
                logger.error(f"Error running delayed command {command_key} for chat {msg.chat_id}: {e}")
                for mid in final_msg_ids:
                    _react(bot, accid, mid, "❌")

        timer = threading.Timer(max(0.01, float(remaining_sec)), _runner)
        timer.daemon = True
        state._pending_delayed_commands[key] = (timer, msg_ids)
        timer.start()
        return True


def clear_pending_delayed_commands():
    """Cancel and clear all pending delayed command timers."""
    with state._pending_delayed_lock:
        for timer, _ in state._pending_delayed_commands.values():
            try:
                timer.cancel()
            except Exception:
                pass
        state._pending_delayed_commands.clear()


def find_contact_in_chat(bot, accid, chat_id, name_or_address):
    if not name_or_address:
        return None
    name_or_address_lower = name_or_address.strip().lower()

    # Try looking up by address directly first
    try:
        cid = bot.rpc.lookup_contact_id_by_addr(accid, name_or_address)
        if cid and cid != 1:
            return cid
    except Exception:
        pass

    # Search chat contacts by comparing attributes
    try:
        contacts = bot.rpc.get_chat_contacts(accid, chat_id)
        for contact_id in contacts:
            if contact_id == 1:
                continue
            try:
                contact = bot.rpc.get_contact(accid, contact_id)
                c_name = getattr(contact, 'name', None) or ""
                c_disp = getattr(contact, 'display_name', None) or ""
                c_addr = getattr(contact, 'address', None) or ""

                if (c_name.strip().lower() == name_or_address_lower or
                    c_disp.strip().lower() == name_or_address_lower or
                    c_addr.strip().lower() == name_or_address_lower):
                    return contact_id
            except Exception:
                continue
    except Exception as e:
        logger.error(f"Error searching chat contacts for {name_or_address}: {e}")

    return None


def is_bot_address(address: str, bot_addrs) -> bool:
    """True if address is one of bot_addrs (full address or bare local part)."""
    addr = (address or "").strip().lower()
    if not addr:
        return False
    local_part = addr.split("@", 1)[0]
    return any(a == addr or ("@" not in a and a == local_part) for a in bot_addrs)


def _membership_map(bot, accid) -> dict:
    """{contact_id: number of monitored chats they are in}: one get_chat_contacts per monitored chat,
    read at most once per MEMBERSHIP_CACHE_SECONDS (it used to be read for every /chat<ID> request and
    every welcome greeting)."""
    cached = _cache_get(_membership_cache, accid, bot.rpc, config.MEMBERSHIP_CACHE_SECONDS)
    if cached is not None:
        return cached
    counts: dict = {}
    for chat_id in database.get_all_monitored_chats():
        try:
            for cid in set(bot.rpc.get_chat_contacts(accid, chat_id)):
                counts[cid] = counts.get(cid, 0) + 1
        except Exception:
            continue
    _cache_put(_membership_cache, accid, bot.rpc, counts)
    return counts


def get_user_chat_count(bot, accid, contact_id):
    return _membership_map(bot, accid).get(contact_id, 0)


def _extract_first_url(text: str) -> str | None:
    """Extract the first http/https URL from text, stripping trailing punctuation."""
    if not text:
        return None
    match = re.search(r'(https?://[^\s<>"]+)', text)
    if not match:
        return None
    url = match.group(1).rstrip(".,!?:;)'\"")
    return url if url else None


def _get_msg_file_info(bot, accid, msg, max_bytes=None) -> dict | None:
    """Extract local file path and filename from a Delta Chat message object, downloading if needed."""
    if not msg:
        return None

    raw_id = getattr(msg, "id", None) if not isinstance(msg, dict) else msg.get("id")
    msg_id = raw_id if isinstance(raw_id, int) else None

    file_path = getattr(msg, "file", None) if not isinstance(msg, dict) else msg.get("file")
    if not isinstance(file_path, str):
        file_path = None

    file_name = getattr(msg, "filename", None) if not isinstance(msg, dict) else msg.get("filename")
    if not isinstance(file_name, str):
        file_name = None

    declared_size = msg.get("file_bytes") if isinstance(msg, dict) else getattr(msg, "file_bytes", None)
    if max_bytes is not None:
        if ((isinstance(declared_size, int) and declared_size > max_bytes) or
                (file_path and os.path.isfile(file_path) and os.path.getsize(file_path) > max_bytes)):
            logger.warning(f"Channel media skipped for msg {msg_id}: attachment size limit exceeded")
            return {"skipped": True}

    if file_path and os.path.exists(file_path):
        name = file_name or os.path.basename(file_path)
        return {"path": file_path, "filename": name}

    raw_ds = getattr(msg, "download_state", None) if not isinstance(msg, dict) else msg.get("download_state")
    d_state = str(raw_ds).lower() if raw_ds is not None else ""
    raw_vt = getattr(msg, "view_type", None) if not isinstance(msg, dict) else msg.get("view_type")
    view_type = raw_vt.lower() if isinstance(raw_vt, str) else ""
    raw_fb = getattr(msg, "file_bytes", None) if not isinstance(msg, dict) else msg.get("file_bytes")
    file_bytes = raw_fb if isinstance(raw_fb, int) and not isinstance(raw_fb, bool) else 0

    has_attachment = (
        bool(file_path)
        or bool(file_name)
        or file_bytes > 0
        or any(t in view_type for t in ("file", "image", "audio", "video", "voice", "gif", "sticker"))
        or any(s in d_state for s in ("available", "inprogress", "10", "100", "1000"))
    )

    if has_attachment and msg_id and bot and hasattr(bot, "rpc"):
        try:
            if hasattr(bot.rpc, "download_full_message"):
                bot.rpc.download_full_message(accid, msg_id)
            elif hasattr(bot.rpc, "download_msg"):
                bot.rpc.download_msg(accid, msg_id)
        except Exception as e:
            logger.warning(f"Failed to trigger download for msg {msg_id}: {e}")

        start = time.time()
        while time.time() - start < 30.0:
            time.sleep(0.5)
            try:
                cur = bot.rpc.get_message(accid, msg_id)
                cur_path = getattr(cur, "file", None) if not isinstance(cur, dict) else cur.get("file")
                if isinstance(cur_path, str) and os.path.exists(cur_path):
                    if max_bytes is not None and os.path.getsize(cur_path) > max_bytes:
                        logger.warning(f"Channel media skipped for msg {msg_id}: attachment size limit exceeded")
                        return {"skipped": True}
                    cur_name = getattr(cur, "filename", None) if not isinstance(cur, dict) else cur.get("filename")
                    return {"path": cur_path, "filename": cur_name if isinstance(cur_name, str) else os.path.basename(cur_path)}
                raw_cur_ds = getattr(cur, "download_state", None) if not isinstance(cur, dict) else cur.get("download_state")
                cur_ds = str(raw_cur_ds).lower() if raw_cur_ds is not None else ""
                if "failure" in cur_ds or cur_ds == "20":
                    logger.warning(f"Download failed for msg {msg_id}")
                    break
            except Exception:
                break

    return None
