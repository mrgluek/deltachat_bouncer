"""Fix round 1 of the review of PR 15: the real event filter, setup-error classes, stale rows, fail-open planning,
the guard per kind, regions per check, sanitized texts, the cmcall scale test and the nits."""
import os
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

_TMP = tempfile.TemporaryDirectory(prefix="test_verdict_round1_")
os.environ["DB_PATH"] = os.path.join(_TMP.name, "bouncer.db")
os.environ["DC_DB_DIR"] = _TMP.name
os.environ.setdefault("BOUNCER_HEAVY_INLINE", "1")

try:
    import deltachat2  # noqa: F401
except ImportError:
    sys.modules["deltachat2"] = MagicMock()
try:
    import deltabot_cli  # noqa: F401
except ImportError:
    class MockBotCli:
        def __init__(self, *args, **kwargs):
            pass

        def on(self, *args, **kwargs):
            return lambda func: func

    sys.modules["deltabot_cli"] = MagicMock(BotCli=MockBotCli)

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

import cmcall_monitor  # noqa: E402
import cmping  # noqa: E402
import config  # noqa: E402
import database  # noqa: E402
import state  # noqa: E402
import verdict  # noqa: E402
from verdictkit import (SOURCE_CHAT, SOURCE_FP, Counter, World, msg_from, pair, relay,  # noqa: E402
                        response_frame, result)

A, B = relay(1), relay(2)
SRC, DST = relay(0), relay(1)


# --------------------------------------------------------------------------
# finding 1: the real filter lets a bot's messages through to the hook
# --------------------------------------------------------------------------


def real_hooks():
    try:
        import handlers  # noqa: F401  (registers the hooks)
        from deltachat2 import NewMsgEvent, events
        hooks = list(config.dc_cli._hooks)
        assert isinstance(events.NewMessage(), events.NewMessage) and NewMsgEvent
    except Exception:
        return None
    return hooks


def bot_msg(chat_id, text, from_id=9, is_bot=True):
    return SimpleNamespace(id=1, chat_id=chat_id, from_id=from_id, text=text, show_padlock=True, is_info=False,
                           is_bot=is_bot, quote=None)


def matching(hooks, msg):
    from deltachat2 import NewMsgEvent, events
    event = NewMsgEvent(command="", payload="", msg=msg)
    return event, [f for f, flt in hooks
                   if isinstance(flt, events.NewMessage) and not flt.command and flt.filter(event)]


class TestRealFilter(unittest.TestCase):
    def setUp(self):
        self.hooks = real_hooks()
        if not self.hooks:
            self.skipTest("the real deltachat2 / deltabot_cli are not installed")
        import handlers
        self.handlers = handlers
        self.w = World(n=5, sources=1)
        self.addCleanup(self.w.close)

    def deliver(self, msg):
        """What the dispatcher does: every matching hook of ours, once."""
        event, funcs = matching(self.hooks, msg)
        for f in funcs:
            if f in (self.handlers.handle_source_message, self.handlers.handle_all_messages):
                f(self.w.bot, 1, event)
        return funcs

    def test_a_bot_message_reaches_the_source_hook_and_not_the_default_one(self):
        funcs = matching(self.hooks, bot_msg(SOURCE_CHAT, "x"))[1]
        self.assertIn(self.handlers.handle_source_message, funcs)
        self.assertNotIn(self.handlers.handle_all_messages, funcs)  # NewMessage() is is_bot=False

    def test_verdict_response_from_a_bot_is_used(self):
        self.w.cycle({A: "client"})
        req = self.w.requests()[0]
        text = response_frame(req, [result(A)])
        self.deliver(bot_msg(SOURCE_CHAT, text))
        ticket = self.w.tickets[0]
        self.assertEqual([r.status for r in ticket.reqs], ["answered"])
        self.w.resolve_all()
        self.assertEqual(self.w.rows()[A]["state"], "unreachable")

    def test_hello_ack_from_a_bot_binds(self):
        w = World(n=3, sources=0)
        self.addCleanup(w.close)
        database.add_uptime_source(SOURCE_FP, "", "Main", SOURCE_CHAT)
        with verdict._lock:
            verdict._chats[SOURCE_CHAT] = SOURCE_FP
        ack = verdict.frame("HELLO_ACK", {"v": 1, "node_name": "Node-DE", "version": "3.3.0", "caps": ["verdict1"]})
        event, funcs = matching(self.hooks, bot_msg(SOURCE_CHAT, ack))
        self.handlers.handle_source_message(w.bot, 1, event)
        self.assertEqual(database.get_uptime_sources()[0]["state"], "bound")

    def test_a_message_is_not_handled_twice(self):
        # a message from a user (not a bot) matches both hooks; only the source hook processes it
        self.w.cycle({A: "client"})
        req = self.w.requests()[0]
        text = response_frame(req, [result(A)])
        msg = bot_msg(SOURCE_CHAT, text, is_bot=False)
        funcs = self.deliver(msg)
        self.assertIn(self.handlers.handle_all_messages, funcs)
        self.assertIn(self.handlers.handle_source_message, funcs)
        ticket = self.w.tickets[0]
        self.assertEqual(len(ticket.answers[A]), 1)
        with patch("verdict.on_message", wraps=verdict.on_message) as spy, \
                patch("relay_notes.maybe_note_for_message") as notes:
            self.deliver(bot_msg(SOURCE_CHAT, "hello, send /help", is_bot=False))
        self.assertEqual(spy.call_count, 1)
        notes.assert_not_called()  # the swallow branch: no relay note for a source chat

    def test_cost_of_the_hook_for_an_ordinary_group_message(self):
        bot = MagicMock()
        msg = bot_msg(4242, "hello everyone", from_id=77, is_bot=False)
        event, _funcs = matching(self.hooks, msg)
        with Counter() as c:
            for _ in range(100):
                self.handlers.handle_source_message(bot, 1, event)
        self.assertEqual((c.reads, c.writes), (0, 0))
        self.assertEqual(bot.rpc.mock_calls, [])
        self.assertFalse(verdict.is_source_chat(4242))


# --------------------------------------------------------------------------
# finding 2: which setup errors are client path
# --------------------------------------------------------------------------


class TestSetupErrorClasses(unittest.TestCase):
    d = f"abc123@{DST}"
    s = f"xyz789@{SRC}"

    def test_client_path_naming_the_target(self):
        for text in (
            f"Timeout or error waiting for profiles to be online: {self.d} not online after 45s",
            f"{self.d} not online after 45s",
            f"Timeout or error waiting for profiles to be online: Profile setup error: IMAP connect error to {DST}: "
            f"connection refused",
            f"Failed to setup receiver profile 1 on {DST}: could not connect to {DST} (timed out)",
        ):
            with self.subTest(text=text):
                self.assertEqual(cmping.classify_setup_error(text, SRC, DST), "dst")

    def test_naming_the_source(self):
        for text in (f"Timeout or error waiting for profiles to be online: {self.s} not online after 45s",
                     f"Failed to setup sender profile on {SRC}: could not connect (timed out)"):
            with self.subTest(text=text):
                self.assertEqual(cmping.classify_setup_error(text, SRC, DST), "src")

    def test_everything_else_is_not_client_path(self):
        for text in (
            f"Failed to setup receiver profile 1 on {DST}: Account creation failed for {DST}",   # registration
            f"Failed to setup sender profile on {SRC}: Account creation failed for {SRC}",
            f"Timeout or error waiting for profiles to be online: Profile setup error: login failed for {self.d}",
            f"Timeout or error waiting for profiles to be online: Profile setup error: authentication failed {DST} "
            f"connection reset",
            f"Timeout or error waiting for profiles to be online: Profile setup error: certificate verify failed "
            f"for {DST}: connection reset",
            "Timeout or error waiting for profiles to be online: abc@unknown.example.net not online after 45s",  # no host of ours
            f"{self.d} not online after 45s; {self.s} not online after 45s",                                   # both
            f"Timeout or error waiting for profiles to be online: Profile setup error: quota exceeded on {DST}",
            "Unknown failure", "", None,
        ):
            with self.subTest(text=text):
                self.assertIsNone(cmping.classify_setup_error(text, SRC, DST))

    def test_a_host_that_only_contains_the_name_does_not_match(self):
        longer = f"abc@x{DST} not online after 45s"
        self.assertIsNone(cmping.classify_setup_error(longer, SRC, DST))

    def pair(self, error, setup_error=True):
        fail = {"success": False, "error": error}
        with patch("cmping.run_cmping", return_value=([fail, fail], setup_error)), patch("cmping.time.sleep"):
            return cmping._run_monitor_pair("p", SRC, DST)[2]

    def test_run_monitor_pair_returns_the_side(self):
        self.assertEqual(self.pair(f"{self.d} not online after 45s"), "dst")
        self.assertEqual(self.pair(f"{self.s} not online after 45s"), "src")
        self.assertIsNone(self.pair(f"Failed to setup receiver profile 1 on {DST}: Account creation failed for {DST}"))
        self.assertIsNone(self.pair(f"{self.d} not online after 45s", setup_error=False))  # delivery loss path

    def test_cycle_defers_only_the_target_it_names(self):
        w = World(n=6, sources=1)
        self.addCleanup(w.close)

        def outcome(side, error):
            def fn(src, dst):
                if dst != A:
                    return ({"success": True, "avg": 1.0, "checked_at": time.time()},) * 2 + (None,)
                r = {"success": False, "error": error, "checked_at": time.time()}
                return dict(r), dict(r), side
            return fn

        w.cycle(outcome("dst", f"{self.d} not online after 45s"))
        self.assertEqual(len(w.requests()), 1)
        for side in ("src", None):
            with self.subTest(side=side):
                w.cycle(outcome(side, "x"))
                self.assertEqual(w.requests(), [])
                self.assertFalse(w.status(A))   # today's path at once


# --------------------------------------------------------------------------
# finding 3: stale rows
# --------------------------------------------------------------------------


class TestStaleRows(unittest.TestCase):
    def setUp(self):
        self.w = World(n=6, sources=1)
        self.addCleanup(self.w.close)

    def unreachable(self):
        self.w.cycle({A: "client"})
        self.w.answer(self.w.requests()[0], {A: "up"})
        self.w.resolve_all()
        self.assertEqual(self.w.rows()[A]["state"], "unreachable")

    def test_a_delivery_loss_down_removes_the_row(self):
        self.unreachable()
        self.w.cycle({A: "loss"})
        self.assertFalse(self.w.status(A))
        self.assertEqual(self.w.rows(), {})
        self.assertNotIn(A, verdict.unreachable_hosts("cmping"))

    def test_no_ticket_because_half_the_relays_fail_removes_the_row(self):
        self.unreachable()
        self.w.cycle({relay(i): "client" for i in range(1, 4)})  # 3 of 6: nothing is asked
        self.assertEqual(self.w.requests(), [])
        self.assertFalse(self.w.status(A))
        self.assertEqual(self.w.rows(), {})

    def test_note_down_writes_only_when_a_row_exists(self):
        with Counter() as c:
            verdict.note_down("cmping", [relay(i) for i in range(100)])
        self.assertEqual(c.total, 0)
        self.unreachable()
        with Counter() as c:
            verdict.note_down("cmping", [A, B, relay(3)])
        self.assertEqual((c.reads, c.writes), (0, 1))
        self.assertEqual(self.w.rows(), {})

    def test_confirmations_must_be_consecutive(self):
        self.w.cycle({A: "client"})
        self.w.resolve_all()                              # no answer: down
        self.w.cycle({A: "client"})
        self.w.answer(self.w.requests()[0], {A: "up"})
        self.w.resolve_all()
        self.assertEqual(self.w.rows()[A]["streak"], 1)
        self.w.cycle({A: "client"})                        # the next confirmation comes 3 cycles later
        self.w.answer(self.w.requests()[0], {A: "up"})
        self.w.verdict.resolve(self.w.tickets[0], now=time.time() + 3 * config.CMPING_MONITOR_INTERVAL)
        self.assertFalse(self.w.status(A))                # not closed: the first one was too old
        self.assertEqual(self.w.rows()[A]["streak"], 1)
        self.w.cycle({A: "client"})                        # and now two in a row
        self.w.answer(self.w.requests()[0], {A: "up"})
        self.w.resolve_all()
        self.assertTrue(self.w.status(A))

    def test_restart_with_an_open_incident_and_a_stale_unreachable_row(self):
        """Case (c) of the review: the rebuild after a restart used to mark the relay healthy while its downtime
        event was open, so the incident never closed."""
        self.w.cycle({A: "client"})
        self.w.resolve_all()
        self.assertTrue(self.w.open_downs()[A])
        # a row from before the fix: unreachable although an incident is open
        database.set_cmping_verdicts_many([{"host": A, "kind": "cmping", "state": "unreachable", "since": int(time.time()),
                                            "checked_at": int(time.time()), "source": "N", "detail": "{}"}])
        verdict.reset_state()
        verdict.startup()
        self.assertIn(A, verdict.unreachable_hosts("cmping"))
        state._cmping_server_status.clear()               # a fresh process
        self.w.cycle({})                                   # the relay passes
        self.assertTrue(self.w.status(A))
        self.assertFalse(self.w.open_downs()[A])           # the incident is closed
        self.assertFalse(database.get_all_active_cmping_incidents())

    def test_restart_with_an_unreachable_row_and_no_incident_stays_healthy(self):
        self.unreachable()
        state._cmping_server_status.clear()
        verdict.reset_state()
        verdict.startup()
        self.w.cycle({})
        self.assertTrue(self.w.status(A))
        self.assertFalse(any(self.w.open_downs().values()))


# --------------------------------------------------------------------------
# findings 4 and 5: fail-open planning, the guard per kind
# --------------------------------------------------------------------------


class TestFailOpenPlanning(unittest.TestCase):
    def test_cmping_cycle_survives_a_failing_source_read(self):
        w = World(n=6, sources=1)
        self.addCleanup(w.close)
        with patch("database.get_uptime_sources", side_effect=RuntimeError("database is locked")):
            w.cycle({A: "client"})
        self.assertEqual(w.requests(), [])
        self.assertFalse(w.status(A))          # evaluated on today's path
        self.assertTrue(w.open_downs()[A])
        self.assertTrue(database.get_all_active_cmping_incidents())

    def test_cmping_cycle_survives_an_error_in_planning(self):
        w = World(n=6, sources=1)
        self.addCleanup(w.close)
        with patch("cmping.plan_failures", side_effect=ValueError("bad")):
            w.cycle({A: "client"})
        self.assertFalse(w.status(A))

    def test_cmcall_cycle_survives_a_failing_source_read(self):
        w = World(n=6, sources=1)
        self.addCleanup(w.close)
        with patch("config.CMCALL_NOTICES", False), patch("config.CMCALL_ALERTS", True), \
                patch("database.get_uptime_sources", side_effect=RuntimeError("database is locked")):
            state._cmcall_monitor_index = 0
            res = lambda a, b: {"ok": False, "stage": "setup", "checked_at": time.time(),  # noqa: E731
                                "error": f"profile x@{b} did not come to go online in 45s",
                                "caller_turn": "turn:a", "callee_turn": "turn:b"} if b == A else \
                {"ok": True, "stage": None, "error": None, "checked_at": time.time(), "caller_turn": "turn:a",
                 "callee_turn": "turn:b", "caller_stats": {}, "callee_stats": {}}
            cmcall_monitor.cmcall_monitor_cycle(w.bot, 1, run=res)
        self.assertEqual(database.get_cmcall_server(A).get("status"), "down")


class TestGuardPerKind(unittest.TestCase):
    def test_a_cmcall_request_right_after_a_cmping_one_is_not_blocked(self):
        w = World(n=6, sources=1)
        self.addCleanup(w.close)
        w.cycle({A: "client"})
        self.assertEqual(len(w.requests()), 1)
        w.sends.sent.clear()
        with patch("config.CMCALL_NOTICES", False), patch("config.CMCALL_ALERTS", True):
            state._cmcall_monitor_index = 0
            state._cmcall_monitor_running = False

            def run(a, b):
                if b == B:
                    return {"ok": False, "stage": "setup", "checked_at": time.time(), "caller_turn": "t", "callee_turn": "t",
                            "error": f"profile x@{b} did not come to go online in 45s"}
                return {"ok": True, "stage": None, "error": None, "checked_at": time.time(), "caller_turn": "t",
                        "callee_turn": "t", "caller_stats": {}, "callee_stats": {}}

            cmcall_monitor.cmcall_monitor_cycle(w.bot, 1, run=run)
        reqs = w.requests()
        self.assertEqual([r["kind"] for r in reqs], ["cmcall"])
        # but the same kind twice within 10 minutes is still blocked
        with patch("config.CMCALL_NOTICES", False), patch("config.CMCALL_ALERTS", True):
            w.sends.sent.clear()
            state._cmcall_monitor_index = 0
            state._cmcall_monitor_running = False
            cmcall_monitor.cmcall_monitor_cycle(w.bot, 1, run=run)
        self.assertEqual(w.requests(), [])


# --------------------------------------------------------------------------
# finding 6: regions per check (the design's example response, 4.2)
# --------------------------------------------------------------------------


def design_example(host_a, host_b):
    return {"v": 1, "req_id": "x", "ts": 1796400004, "status": "ok", "node_name": "Node-DE", "version": "3.3.0",
            "caps": ["verdict1", "crosscheck"],
            "results": [
                {"host": host_a, "verdict": "up", "basis": "monitor", "voters": 5, "age": 41,
                 "checks": [
                     {"id": "imaps993", "verdict": "up", "basis": "monitor", "age": 41,
                      "regions": [["Node-DE", "down", None, "Timeout"], ["Node-RU", "up", 41, None],
                                  ["Node-US", "up", 90, None], ["Node-NL", "up", 35, None], ["Node-SG", "up", 120, None]]},
                     {"id": "smtps465", "verdict": "up", "basis": "monitor", "age": 41,
                      "regions": [["Node-DE", "down", None, "Timeout"], ["Node-RU", "up", 44, None], ["Node-US", "up", 95, None]]}]},
                {"host": host_b, "verdict": "unknown", "basis": "none", "voters": 0, "age": 0, "checks": [],
                 "note": "crosscheck_limited"}]}


class TestRegionsPerCheck(unittest.TestCase):
    def test_design_example_regions_are_merged_by_node(self):
        res, why = verdict.validate_response(design_example(A, B), [A, B])
        self.assertIsNone(why)
        regions = {r[0]: r for r in res[0]["regions"]}
        self.assertEqual(list(regions), ["Node-DE", "Node-RU", "Node-US", "Node-NL", "Node-SG"])
        self.assertEqual(regions["Node-RU"][2], 41)  # equal status: the first check's value
        self.assertEqual(res[1]["regions"], [])
        self.assertEqual(res[0]["checks"], ["imaps993", "smtps465"])

    def test_worst_status_wins_per_node(self):
        merged = verdict.merge_regions([[["N1", "up", 10, None], ["N2", "up", 5, None]],
                                        [["N1", "degraded", 900, None], ["N2", "unknown", None, None], ["N3", "down", None, "x"]]])
        self.assertEqual({r[0]: r[1] for r in merged}, {"N1": "degraded", "N2": "up", "N3": "down"})

    def test_host_level_regions_are_not_read(self):
        res = verdict.clean_result({"verdict": "up", "voters": 3, "regions": [["Node-X", "up", 1, None]], "checks": []})
        self.assertEqual(res["regions"], [])

    def test_displays_with_the_design_example(self):
        w = World(n=8, sources=1)
        self.addCleanup(w.close)
        w.cycle({A: "client", B: "client"})
        req = w.requests()[0]
        self.assertEqual(req["hosts"], [A, B])
        body = design_example(A, B)
        body["req_id"] = req["req_id"]
        w.verdict.on_message(w.bot, 1, msg_from(SOURCE_CHAT, verdict.frame("VERDICT_RESP", body)))
        w.resolve_all()
        self.assertEqual(w.rows()[A]["state"], "unreachable")
        self.assertFalse(w.status(B))                     # unknown: today's path
        row = w.rows()[A]
        self.assertIn("(4/5 regions,", verdict.format_list_suffix(row))
        block = verdict.format_status_block(A, row)
        self.assertIn("**Node-RU**: 🟢 41ms", block)
        self.assertIn("**Node-DE** (Uptime local): 🔴 Timeout", block)
        self.assertIn("checks: imaps:993, smtps:465", block)
        self.assertEqual(block.count("🛰️ **Node-"), 4)


# --------------------------------------------------------------------------
# finding 7: texts from a source are cleaned
# --------------------------------------------------------------------------


class TestSanitizedTexts(unittest.TestCase):
    EVIL = "**Node**\n`x` /contact12 [a](https://evil.example/p) <b>"

    def test_clean_text(self):
        out = verdict.clean_text(self.EVIL, 80)
        self.assertRegex(out, r"^[A-Za-z0-9 ._:()-]*$")
        self.assertNotIn("/contact", out)
        self.assertNotIn("\n", out)
        self.assertNotIn("://", out)
        self.assertEqual(verdict.clean_text(None, 10), "")
        self.assertLessEqual(len(verdict.clean_text("a" * 500, 40)), 40)

    def test_nothing_unclean_is_stored_or_shown(self):
        w = World(n=6, sources=1)
        self.addCleanup(w.close)
        w.cycle({A: "client"})
        req = w.requests()[0]
        r = result(A, regions=[[self.EVIL, "down", None, self.EVIL], ["Node-RU", "up", 41, None], ["Node-US", "up", 9, None]])
        text = response_frame(req, [r], node=self.EVIL)
        w.verdict.on_message(w.bot, 1, msg_from(SOURCE_CHAT, text))
        w.resolve_all()
        row = w.rows()[A]
        for blob in (row["source"], row["detail"], verdict.format_status_block(A, row), verdict.format_list_suffix(row)):
            self.assertNotIn("/contact12", blob)
            self.assertNotIn("https://", blob)
            self.assertNotIn("`", blob)
        self.assertRegex(row["source"], r"^[A-Za-z0-9 ._:()-]*$")
        block = verdict.format_status_block(A, row)
        self.assertEqual(len(block.splitlines()), 4 + 3)  # header, since, region title, this bot, + 3 regions: no injected line

    def test_error_reason_is_cleaned_in_last_error(self):
        w = World(n=6, sources=1)
        self.addCleanup(w.close)
        w.cycle({A: "client"})
        req = w.requests()[0]
        text = response_frame(req, [], status="error", error="rate\nlimited /contact12 *bold*")
        w.verdict.on_message(w.bot, 1, msg_from(SOURCE_CHAT, text))
        w.resolve_all()
        err = database.get_uptime_sources()[0]["last_error"]
        self.assertRegex(err, r"^[A-Za-z0-9 ._:()-]*$")
        self.assertIn("rate", err)


# --------------------------------------------------------------------------
# finding 9: an unreadable key is not a key change
# --------------------------------------------------------------------------


class TestUnreadableKey(unittest.TestCase):
    def test_none_fingerprint_drops_quietly(self):
        w = World(n=6, sources=1)
        self.addCleanup(w.close)
        w.cycle({A: "client"})
        req = w.requests()[0]
        w.fingerprints[9] = None
        w.sends.sent.clear()
        with Counter() as c:
            w.answer(req, {A: "up"})
        self.assertEqual((c.reads, c.writes), (0, 0))
        self.assertIsNone(database.get_uptime_sources()[0]["last_error"])
        self.assertEqual(w.sends.sent, [])               # no admin warning
        self.assertEqual([r.status for r in w.tickets[0].reqs], ["pending"])

    def test_a_different_readable_key_is_still_a_key_change(self):
        w = World(n=6, sources=1)
        self.addCleanup(w.close)
        w.cycle({A: "client"})
        w.fingerprints[9] = "C3" * 20
        w.answer(w.requests()[0], {A: "up"})
        self.assertEqual(database.get_uptime_sources()[0]["last_error"], "key changed")


# --------------------------------------------------------------------------
# finding 10: cmcall scale test
# --------------------------------------------------------------------------

N = 150
FAILING = [relay(i) for i in range(1, 31)]


def call_ok():
    return {"ok": True, "stage": None, "error": None, "caller_turn": "turn:a", "callee_turn": "turn:b",
            "caller_stats": {"rtp": {"loss_pct": 0.1}}, "callee_stats": {"rtp": {"loss_pct": 0.1}}}


def call_setup_fail(host):
    return {"ok": False, "stage": "setup", "error": f"profile x@{host} did not come to go online in 45s",
            "caller_turn": "turn:a", "callee_turn": "turn:b"}


class TestCmcallScale(unittest.TestCase):
    def setUp(self):
        self.w = World(n=N, sources=1)
        self.addCleanup(self.w.close)
        for p in (patch("config.CMCALL_NOTICES", False), patch("config.CMCALL_ALERTS", True)):
            p.start()
            self.addCleanup(p.stop)

    def cycle(self, w=None, failing=FAILING):
        w = w or self.w
        state._cmcall_monitor_index = 0
        state._cmcall_monitor_running = False
        w.verdict._last_sent.clear()
        w.tickets.clear()
        w.sends.sent.clear()
        calls = {"n": 0}

        def run(a, b):
            calls["n"] += 1
            host = b if a == relay(0) else a
            res = call_setup_fail(host) if host in failing else call_ok()
            return dict(res, checked_at=time.time())

        cmcall_monitor.cmcall_monitor_cycle(w.bot, 1, run=run)

    def test_cycle_and_resolution_are_bounded(self):
        w = self.w
        with Counter() as flag_on:
            self.cycle()
        reqs = w.requests()
        self.assertEqual(len(reqs), 1)
        self.assertEqual(sorted(reqs[0]["hosts"]), sorted(FAILING))
        self.assertEqual(reqs[0]["kind"], "cmcall")
        w.answer(reqs[0], {})
        with Counter() as c:
            w.resolve_all()
        self.assertLessEqual(c.reads, 6, "a few reads in total, not one per relay")
        self.assertLessEqual(c.writes, 3, "one verdict write, one source write, no per-relay write")
        self.assertEqual(len([r for r in database.get_cmping_verdicts() if r["kind"] == "cmcall"]), 30)
        self.assertEqual(database.get_open_cmcall_events(), [])
        # the cycle with the flag off, same failures (a second world, after the first one is done)
        w.close()
        w2 = World(n=N, sources=1, verdict_on=False)
        self.addCleanup(w2.close)
        with Counter() as flag_off:
            self.cycle(w2)
        self.assertLessEqual(flag_on.reads, flag_off.reads + 1)  # + the one source read

    def test_sync_alerts_reads_the_statuses_once(self):
        with patch("database.get_cmcall_server", wraps=database.get_cmcall_server) as one, \
                patch("database.get_all_cmcall_servers", wraps=database.get_all_cmcall_servers) as many:
            cmcall_monitor.sync_alerts(self.w.bot, 1, self.w.servers)
        self.assertEqual(one.call_count, 0)
        self.assertEqual(many.call_count, 1)

    def test_no_answer_is_the_old_path_without_a_read_per_relay(self):
        w = self.w
        self.cycle()
        w.resolve_all()
        self.assertEqual(len(database.get_open_cmcall_events()), 30)
        self.assertEqual(sum(1 for h in FAILING if database.get_cmcall_server(h)["status"] == "down"), 30)

    def test_naive_read_per_server_is_caught(self):
        w = self.w
        self.cycle()
        w.answer(w.requests()[0], {})

        def naive_prepare(self_, hosts):
            for h in self_.servers:   # one read per server
                database.get_cmcall_server(h)
            self_._infos = database.get_all_cmcall_servers()

        with patch.object(cmcall_monitor.CallBackend, "prepare", naive_prepare), Counter() as c:
            w.resolve_all()
        self.assertGreater(c.reads, 6)  # the bound above would fail


# --------------------------------------------------------------------------
# finding 12 nits and finding 8
# --------------------------------------------------------------------------


class TestNits(unittest.TestCase):
    def test_hosts_are_trimmed_until_the_request_fits(self):
        w = World(n=3, sources=1)
        self.addCleanup(w.close)
        hosts = [f"{'a' * 60}.{'b' * 60}.{'c' * 60}.{'d' * 56}{i:02d}.org" for i in range(50)]
        self.assertTrue(all(verdict.valid_host(h) for h in hosts))
        ticket = verdict.submit(w.bot, 1, "cmping", {h: "setup: x" for h in hosts}, total=1000, sources=database.get_uptime_sources())
        self.assertIsNotNone(ticket)
        text = w.sends.requests()[0][1]
        self.assertLessEqual(len(text.encode()), verdict.MAX_REQ_BYTES)
        self.assertEqual(w.requests()[0]["hosts"], ticket.hosts)
        self.assertEqual(ticket.hosts, hosts[:len(ticket.hosts)])
        self.assertTrue(0 < len(ticket.hosts) < 50)

    def test_trimmed_hosts_take_todays_path(self):
        w = World(n=60, sources=1)
        self.addCleanup(w.close)
        long_names = [f"{'a' * 60}.{'b' * 60}.{'c' * 60}.{'d' * 56}{i:02d}.org" for i in range(40)]
        fillers = [relay(100 + i) for i in range(40)]
        servers = w.servers[:1] + long_names + fillers
        with patch("dc_helpers._get_bot_domains", return_value=servers[:1]), \
                patch("database.get_all_cmping_monitors", return_value=servers[1:]):
            w.cycle(lambda src, dst: pair("client") if dst in long_names[:35] else pair("ok"))
        asked = w.requests()[0]["hosts"]
        self.assertLess(len(asked), 35)
        left_out = [h for h in long_names[:35] if h not in asked]
        self.assertTrue(left_out)
        self.assertTrue(all(w.status(h) is False for h in left_out))
        self.assertTrue(all(w.status(h) for h in asked))

    def test_pending_source_is_removed_at_startup(self):
        w = World(n=3, sources=1)
        self.addCleanup(w.close)
        database.add_uptime_source("D4" * 20, "", "half paired", 600)
        verdict.startup()
        self.assertEqual([r["state"] for r in database.get_uptime_sources()], ["bound"])
        self.assertNotIn(600, verdict._chats)

    def test_mark_restored_clears_the_errors(self):
        w = World(n=6, sources=1)
        self.addCleanup(w.close)
        w.cycle({A: "client"})
        w.resolve_all()
        self.assertIn(A, state._cmping_server_errors)
        for _ in range(2):
            w.cycle({A: "client"})
            w.answer(w.requests()[0], {A: "up"})
            w.resolve_all()
        self.assertTrue(w.status(A))
        self.assertNotIn(A, state._cmping_server_errors)

    def test_unreachable_hosts_is_read_once_per_incident_sync(self):
        w = World(n=6, sources=1)
        self.addCleanup(w.close)
        w.cycle({relay(1): "loss", relay(2): "loss"})
        with patch("verdict.unreachable_hosts", wraps=verdict.unreachable_hosts) as spy:
            cmping._sync_cmping_incident_alerts(w.bot, 1, w.servers)
        self.assertEqual(spy.call_count, 1)

    def test_flag_off_startup_writes_only_when_rows_exist(self):
        w = World(n=3, sources=1, verdict_on=False)
        self.addCleanup(w.close)
        with Counter() as c:
            verdict.startup()
        self.assertEqual(c.writes, 0)
        self.assertEqual(c.reads, 2)  # sources, verdict rows
        database.set_cmping_verdicts_many([{"host": A, "kind": "cmping", "state": "unreachable", "since": 1,
                                            "checked_at": int(time.time()), "source": "N", "detail": "{}"}])
        with Counter() as c:
            verdict.startup()
        self.assertEqual(c.writes, 1)
        self.assertEqual(database.get_cmping_verdicts(), [])


if __name__ == "__main__":
    unittest.main()
