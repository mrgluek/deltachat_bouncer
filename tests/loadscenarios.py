"""Production-size scenarios for the load gate: what one message, command or pass costs in RPC calls,
database connections and CPU. Each function returns {label: Measure}. The scale tests assert bounds
on them (tests/test_audit_load.py); scripts/measure_audit_load.py prints them.

Setup is not measured. Nothing here touches the network or a real core.
"""
import asyncio
import contextlib
import os
import time
from unittest.mock import patch

import database
import state

from tests import loadkit as lk

BIG = 1000          # chat id of the first big group (300 members, 1,500 messages in the last day)
SENDER = 40         # a member of BIG


@contextlib.contextmanager
def world(**kw):
    cleanup = lk.fresh_database()
    database.set_admin_fingerprint(lk.ADMIN_FP)
    core = lk.build_world(**kw)
    core.write_account_db(os.path.join(os.path.dirname(database.DB_PATH), "dc.db"))
    database.ensure_contacts_first_seen_batch(list(core.contacts), time.time() - 400 * lk.DAY)
    bot = lk.make_bot(core)
    try:
        with lk.quiet_sends() as sent:
            yield core, bot, sent
    finally:
        cleanup()


def _clear_command_state():
    for name in dir(state):
        value = getattr(state, name)
        if name.endswith("_anti_spam") and isinstance(value, dict):
            value.clear()


def away_message(messages=50):
    """A message in a 300-member group, nobody away / two members of the group away."""
    import handlers
    out = {}
    with world() as (core, bot, sent), patch("relay_notes.maybe_note_for_message", lambda *a, **k: None):
        members = [m for m in core.chats[BIG]["members"] if m > 9]
        with lk.Measure(core) as m:
            for i in range(messages):
                handlers.handle_all_messages(bot, lk.ACCID, lk.event_for(BIG, members[i % 50], "hello"))
        out["nobody away, per message"] = (m, messages)
        database.set_away_status(members[100], "lunch")
        database.set_away_status(members[101], "walk")
        with lk.Measure(core) as m:
            for i in range(messages):
                handlers.handle_all_messages(bot, lk.ACCID, lk.event_for(BIG, members[i % 50], "hello"))
        out["2 members away, per message"] = (m, messages)
        # two people away who are not in this chat: the cached member ids rule them out, no RPC at all
        database.remove_away_status(members[100])
        database.remove_away_status(members[101])
        outsiders = [c for c in core.contacts if c > 9 and c not in core.chats[BIG]["members"]][:2]
        for cid in outsiders:
            database.set_away_status(cid, "away")
        for i in range(2):  # warm the member id cache
            handlers.handle_all_messages(bot, lk.ACCID, lk.event_for(BIG, members[i], "hello"))
        with lk.Measure(core) as m:
            for i in range(messages):
                handlers.handle_all_messages(bot, lk.ACCID, lk.event_for(BIG, members[i % 50], "hello"))
        out["2 members away elsewhere, per message"] = (m, messages)
    return out


def autokick_overview():
    """One autokick overview of a 300-member group, 5 % of them past the warning threshold."""
    import moderation
    out = {}
    with world(inactive_share=0.05) as (core, bot, sent):
        database.set_chat_monitored_since(BIG, time.time() - 100 * lk.DAY)
        database.set_chat_autokick(BIG, 90)
        with lk.Measure(core) as m:
            overview = moderation._get_chat_autokick_overview(bot, lk.ACCID, BIG, 90)
        out["overview of 300 members"] = (m, 1)
        out["_overview"] = overview
        with lk.Measure(core) as m:
            moderation._get_chat_autokick_overview(bot, lk.ACCID, BIG, 90)
        out["same overview again"] = (m, 1)
    return out


class _StopLoop(Exception):
    pass


def _one_monitor_pass(bot):
    import moderation

    def fake_sleep(seconds):
        if seconds >= 3600:
            raise _StopLoop()

    with patch.object(moderation.time, "sleep", fake_sleep):
        try:
            moderation._background_monitor_loop(bot, lk.ACCID)
        except _StopLoop:
            pass


def monitor_pass():
    """The hourly monitor over 282 chats: 10 groups of 300 with autokick, 2 banned people, 100 catalog chats."""
    out = {}
    with world(inactive_share=0.05) as (core, bot, sent):
        now = time.time()
        for chat_id in list(core.chats)[:10]:
            database.set_chat_monitored_since(chat_id, now - 100 * lk.DAY)
            database.set_chat_autokick(chat_id, 90)
        for chat_id in list(core.chats)[10:150]:
            database.set_chat_monitored_since(chat_id, now - 100 * lk.DAY)
        for chat_id in list(core.chats)[:100]:
            database.add_catalog_chat(chat_id, f"Chat {chat_id}", "d", 0)
        database.add_banned_fingerprint(lk.peer_fp(9001), contact_id=9001)
        database.add_banned_fingerprint(lk.peer_fp(9002), contact_id=9002)
        with lk.Measure(core) as m:
            _one_monitor_pass(bot)
        out["first pass"] = (m, 1)
        with lk.Measure(core) as m:
            _one_monitor_pass(bot)
        out["second pass"] = (m, 1)
    return out


def _admin_exempt():
    import dc_helpers
    return patch.object(dc_helpers, "_is_dc_admin", lambda *a, **k: False)


def slap():
    import commands
    out = {}
    with world() as (core, bot, sent), _admin_exempt():
        _clear_command_state()
        with lk.Measure(core) as m:
            commands.slap_command(bot, lk.ACCID, lk.event_for(BIG, SENDER, "/slap nonexistentperson"))
        out["/slap, name nobody has"] = (m, 1)
        _clear_command_state()
        members = [x for x in core.chats[BIG]["members"] if x > 9]
        target = members[250]
        with lk.Measure(core) as m:
            commands.slap_command(bot, lk.ACCID, lk.event_for(BIG, SENDER, f"/slap Member {target}"))
        out["/slap, member who wrote a while ago"] = (m, 1)
    return out


def mention():
    import mentions
    out = {}
    with world() as (core, bot, sent):
        state._mention_anti_spam.clear()
        members = [x for x in core.chats[BIG]["members"] if x > 9]
        with lk.Measure(core) as m:
            for i in range(10):  # the same sender, a nick nobody has
                mentions.handle_mention(bot, lk.ACCID, lk.event_for(BIG, SENDER, "@Nobodyhere hi", msg_id=900 + i).msg)
        out["@nick nobody has, 10 messages"] = (m, 10)
        state._mention_anti_spam.clear()
        with lk.Measure(core) as m:
            mentions.handle_mention(bot, lk.ACCID, lk.event_for(BIG, SENDER, f"@Member{members[250]} hi").msg)
        out["@nick of a member, 1 message"] = (m, 1)
    return out


def top():
    import moderation
    out = {}
    with world() as (core, bot, sent), _admin_exempt():
        _clear_command_state()
        with lk.Measure(core) as m:
            moderation.top_command(bot, lk.ACCID, lk.event_for(BIG, SENDER, "/top"))
        out["/top, 1,500 messages in 24 h"] = (m, 1)
    return out


def search_and_relays():
    import commands
    out = {}
    with world() as (core, bot, sent), _admin_exempt():
        _clear_command_state()
        with lk.Measure(core) as m:
            commands.search_command(bot, lk.ACCID, lk.event_for(BIG, SENDER, "/search relay5.example"), skip_cooldown=True)
        out["/search, 300 members"] = (m, 1)
        with lk.Measure(core) as m:
            commands.search_command(bot, lk.ACCID, lk.event_for(BIG, SENDER, "/search relay6.example"), skip_cooldown=True)
        out["/search again"] = (m, 1)
    with world() as (core, bot, sent), _admin_exempt():
        _clear_command_state()
        with lk.Measure(core) as m:
            commands.relays_command(bot, lk.ACCID, lk.event_for(BIG, SENDER, "/relays"), skip_cooldown=True)
        out["/relays, 300 members"] = (m, 1)
        with lk.Measure(core) as m:
            commands.relays_command(bot, lk.ACCID, lk.event_for(BIG, SENDER, "/relays"), skip_cooldown=True)
        out["/relays again"] = (m, 1)
    return out


def relay_lists():
    """/cmpinglist and /cmcallstatus with 40 relays."""
    import cmcall_monitor
    import cmping_commands
    import relaygeo
    out = {}
    with world() as (core, bot, sent), _admin_exempt(), \
            patch.object(relaygeo, "_load", lambda: {}), patch.object(relaygeo, "_entry", lambda d: {}), \
            patch.object(relaygeo, "flag", lambda d: ""), patch.object(relaygeo, "country", lambda d: ""):
        servers = [f"relay{i}.example" for i in range(40)]
        now = time.time()
        for s in servers:
            database.add_cmping_monitor(s)
        for i, s in enumerate(servers):
            for k in range(20):
                database.add_cmping_history(s, servers[(i + 1) % 40], 200 + i * 10 + k, now - k)
            database.set_cmcall_server_status(s, "ok", None)
        _clear_command_state()
        with patch("cmping_commands.dc_helpers._get_bot_domains", lambda b, a: []), \
                patch("cmcall_monitor.dc_helpers._get_bot_domains", lambda b, a: []):
            with lk.Measure(core) as m:
                cmping_commands.cmpinglist_command(bot, lk.ACCID, lk.event_for(BIG, SENDER, "/cmpinglist"))
            out["/cmpinglist, 40 relays"] = (m, 1)
            _clear_command_state()
            with lk.Measure(core) as m:
                cmcall_monitor.cmcallstatus_command(bot, lk.ACCID, lk.event_for(BIG, SENDER, "/cmcallstatus"))
            out["/cmcallstatus, 40 relays"] = (m, 1)
    return out


def join_requests(requests=20):
    """/chat<ID> for a private group, from 20 different people, and 10 times from one person."""
    import handlers
    out = {}
    with world() as (core, bot, sent), _admin_exempt():
        now = time.time()
        for chat_id in core.chats:
            database.set_chat_monitored_since(chat_id, now)
        target = 1000 + 281
        core.chats[900] = {"type": "Single", "members": [5000], "name": "direct"}
        database.add_catalog_chat(target, "Private", "d", 20)
        database.update_catalog_chat_privacy(target, 1)
        item = database.get_catalog_chat_by_chat_id(target)
        # strangers, not in any chat
        for cid in range(5000, 5000 + requests + 1):
            core.contacts[cid] = lk.make_contact(cid, now)
        state._join_request_anti_spam.clear() if hasattr(state, "_join_request_anti_spam") else None
        with lk.Measure(core) as m:
            for i in range(requests):
                handlers.handle_all_messages(bot, lk.ACCID, lk.event_for(
                    900, 5000 + i, f"/chat{item['id']} please let me in {i}"))
        out["/chat<ID>, 20 different people"] = (m, requests)
        posted = [t for c, t in sent if c == target]
        out["_posted_20"] = len(posted)
        sent.clear()
        state._join_request_anti_spam.clear() if hasattr(state, "_join_request_anti_spam") else None
        with lk.Measure(core) as m:
            for i in range(10):
                if hasattr(state, "_join_request_anti_spam"):
                    state._join_request_anti_spam.clear()  # the cooldown is measured apart
                handlers.handle_all_messages(bot, lk.ACCID, lk.event_for(
                    900, 5000 + requests, f"/chat{item['id']} again {i}"))
        out["/chat<ID>, 10 times from one person"] = (m, 10)
        out["_posted_one_person"] = len([t for c, t in sent if c == target])
    return out


def activitypub_delivery(followers=1000, delay=0.002):
    """One post to a channel with 1,000 followers on 1,000 different inboxes (each answers in `delay` s)."""
    import activitypub
    out = {}
    cleanup = lk.fresh_database()
    try:
        token = database.add_catalog_channel(77, "Channel", "d", 5, "https://i.delta.chat/#x", is_public=1)
        for i in range(followers):
            database.add_ap_follower(token, f"https://host{i}.example/users/u", f"https://host{i}.example/inbox")
        active = {"now": 0, "max": 0}

        async def fake_deliver(inbox, body, key, key_id):
            active["now"] += 1
            active["max"] = max(active["max"], active["now"])
            await asyncio.sleep(delay)
            active["now"] -= 1
            return True

        post = {"text": "hello", "msg_id": 1, "posted_at": time.time(), "media": []}
        core = lk.FakeCore()
        with patch.object(activitypub, "deliver_to_inbox", fake_deliver), lk.Measure(core) as m:
            t0 = time.time()
            asyncio.run(activitypub._deliver_post(token, post, "https://example.org"))
            wall = time.time() - t0
        out["post to 1,000 followers"] = (m, 1)
        out["_wall_seconds"] = wall
        out["_max_concurrent"] = active["max"]
    finally:
        cleanup()
    return out
