"""Uptime verdicts: wire format, pairing, answers that must be dropped, decisions, displays, the call monitor,
and the proof that the monitors are unchanged with the flag off or without a bound source."""
import json
import os
import random
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

_TMP = tempfile.TemporaryDirectory(prefix="test_verdict_")
os.environ["DB_PATH"] = os.path.join(_TMP.name, "bouncer.db")
os.environ["DC_DB_DIR"] = _TMP.name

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
import cmping_commands  # noqa: E402
import config  # noqa: E402
import database  # noqa: E402
import relay_notes  # noqa: E402
import state  # noqa: E402
import verdict  # noqa: E402
from verdictkit import (SOURCE2_CHAT, SOURCE2_FP, SOURCE_CHAT, SOURCE_FP, World, msg_from, pair, relay,  # noqa: E402
                        response_frame, result)

A, B = relay(1), relay(2)


# --------------------------------------------------------------------------
# wire format
# --------------------------------------------------------------------------


class TestWireFormat(unittest.TestCase):
    def test_frame_roundtrip_and_marker(self):
        text = verdict.frame("VERDICT_REQ", {"v": 1, "hosts": ["a.example.org"]})
        self.assertTrue(text.startswith("[UPTIME_SRC_VERDICT_REQ]\n"))
        self.assertTrue(text.endswith("\n[/UPTIME_SRC_VERDICT_REQ]"))
        kind, body = verdict.extract_frame(text, 8192)
        self.assertEqual(kind, "VERDICT_REQ")
        self.assertEqual(json.loads(body), {"v": 1, "hosts": ["a.example.org"]})

    def test_extract_frame_limits_and_garbage(self):
        big = verdict.frame("VERDICT_RESP", {"x": "y" * 200_000})
        self.assertIsNone(verdict.extract_frame(big, verdict.MAX_RESP_BYTES))
        self.assertIsNone(verdict.extract_frame("hello", 1000))
        self.assertIsNone(verdict.extract_frame("[UPTIME_SRC_X]\n{}\n[/UPTIME_SRC_Y]", 1000))
        self.assertIsNone(verdict.extract_frame("[UPTIME_PEER_HELLO]\n{}\n[/UPTIME_PEER_HELLO]", 1000))
        self.assertIsNone(verdict.extract_frame(None, 1000))

    def test_request_fields(self):
        hosts = [relay(i) for i in range(3)]
        with patch("config.VERDICT_CHECKS", ["imaps993", "smtps465"]):
            rid, payload = verdict.build_request("cmping", hosts, {hosts[0]: "setup: x not online"},
                                                 ["verdict1"], 1_800_000_000, 120)
        self.assertRegex(rid, r"^[0-9a-f]{24}$")
        self.assertEqual(payload["v"], 1)
        self.assertEqual(payload["req_id"], rid)
        self.assertEqual((payload["ts"], payload["answer_by"]), (1_800_000_000, 1_800_000_120))
        self.assertEqual(payload["kind"], "cmping")
        self.assertEqual(payload["hosts"], hosts)
        self.assertEqual(payload["checks"], ["imaps993", "smtps465"])
        self.assertFalse(payload["crosscheck"])  # not advertised by the source
        self.assertEqual(payload["local"], {hosts[0]: "setup: x not online"})
        _, with_cc = verdict.build_request("cmping", hosts, {}, ["verdict1", "crosscheck"], 1, 120)
        self.assertTrue(with_cc["crosscheck"])

    def test_request_stays_under_8_kb_with_50_hosts(self):
        hosts = [f"a-very-long-relay-name-{i:03d}-for-the-size-test.subdomain.example.org" for i in range(50)]
        local = {h: "setup: " + "x" * 100 for h in hosts}
        _, payload = verdict.build_request("cmping", hosts, local, ["verdict1"], 1_800_000_000, 120)
        self.assertLessEqual(len(verdict.frame("VERDICT_REQ", payload).encode()), verdict.MAX_REQ_BYTES)
        self.assertEqual(len(payload["hosts"]), 50)

    def test_valid_host(self):
        for ok in ("relay.example.org", "a-b.example.net", "xn--bcher-kva.example.org"):
            self.assertTrue(verdict.valid_host(ok), ok)
        for bad in ("Relay.example.org", "relay", "1.2.3.4", "relay.example.org:993", "https://relay.example.org",
                    "relay..example.org", "-a.example.org", "a" * 64 + ".example.org", "", None, "a.b.example.org\n",
                    "[::1]", "x.example.org/", "relay.example.org."):
            self.assertFalse(verdict.valid_host(bad), repr(bad))
        self.assertFalse(verdict.valid_host("a." * 130 + "org"))  # over 253

    def test_defaults_of_the_flags(self):
        self.assertEqual(config.VERDICT_CHECKS, ["imaps993", "smtps465"])
        self.assertEqual(config.VERDICT_DEADLINE, 120)
        self.assertFalse(config.VERDICT_SAME_NETWORK)
        self.assertEqual(config.VERSION, "2.61.0")


class TestDecision(unittest.TestCase):
    def d(self, *answers, same=False):
        return verdict.decide_host([verdict.clean_result(a) for a in answers], same_network=same)

    def test_table(self):
        up = result("h.example.org", "up", 5)
        self.assertIsNotNone(self.d(up))
        self.assertIsNotNone(self.d(result("h", "degraded", 4)))
        self.assertIsNone(self.d(result("h", "down", 5)))
        self.assertIsNone(self.d(result("h", "unknown", 0)))
        self.assertIsNone(self.d(result("h", "refused", 0)))
        self.assertIsNone(self.d())
        self.assertIsNone(self.d(up, result("h", "down", 3)))           # any down wins
        self.assertIsNotNone(self.d(up, result("h", "unknown", 0)))      # an unknown does not veto
        self.assertIsNone(self.d(result("h", "up", 0)))                  # nobody voted

    def test_single_voter(self):
        one = result("h", "up", 1)
        self.assertIsNotNone(self.d(one, same=False))
        self.assertIsNone(self.d(one, same=True))
        self.assertIsNotNone(self.d(result("h", "up", 2), same=True))


class TestResponseValidation(unittest.TestCase):
    hosts = [A, B]

    def test_ok(self):
        res, why = verdict.validate_response({"v": 1, "status": "ok", "results": [result(A), result(B, "down")]}, self.hosts)
        self.assertIsNone(why)
        self.assertEqual([r["verdict"] for r in res], ["up", "down"])

    def test_dropped_whole(self):
        cases = {
            "version": {"v": 2, "status": "ok", "results": [result(A), result(B)]},
            "order": {"v": 1, "status": "ok", "results": [result(B), result(A)]},
            "short": {"v": 1, "status": "ok", "results": [result(A)]},
            "long": {"v": 1, "status": "ok", "results": [result(A), result(B), result("c.example.org")]},
            "other host": {"v": 1, "status": "ok", "results": [result(A), result("x.example.org")]},
            "error": {"v": 1, "status": "error", "error": "rate_limited"},
            "status": {"v": 1, "status": "maybe", "results": []},
            "not a dict": [],
        }
        for name, obj in cases.items():
            with self.subTest(name):
                res, why = verdict.validate_response(obj, self.hosts)
                self.assertIsNone(res)
                self.assertTrue(why)

    def test_clean_result_is_bounded_and_safe(self):
        raw = {"host": A, "verdict": "nonsense", "voters": 10 ** 12,
               "checks": [{"id": "i" * 100, "regions": [["n" * 100, "weird", "x", "e" * 200]] * 30}] * 9}
        res = verdict.clean_result(raw)
        self.assertEqual(res["verdict"], "unknown")
        self.assertEqual(res["voters"], 999)
        self.assertEqual(len(res["regions"]), 1)  # the same node in every check: one line
        self.assertEqual(res["regions"][0], ["n" * 40, "unknown", None, "e" * 60])
        self.assertEqual(len(res["checks"]), 3)


# --------------------------------------------------------------------------
# answers that must be dropped
# --------------------------------------------------------------------------


class TestDroppedAnswers(unittest.TestCase):
    def setUp(self):
        self.w = World(n=5, sources=2)
        self.addCleanup(self.w.close)
        self.w.cycle({A: "client"})
        self.req = next(r for r in self.w.requests() if r["_chat"] == SOURCE_CHAT)
        self.ticket = self.w.tickets[0]

    def answered(self):
        return [r.status for r in self.ticket.reqs]

    def test_valid_answer_is_used(self):
        self.assertTrue(self.w.answer(self.req, {A: "up"}))
        self.assertEqual(self.answered().count("answered"), 1)

    def _real_msg(self, text, **extra):
        # A real deltachat2 AttrDict, as the bot gets it from the core
        from deltachat2 import AttrDict
        d = {"id": 1, "chat_id": SOURCE_CHAT, "from_id": 9, "text": text, "is_info": False, "quote": None}
        d.update(extra)
        return AttrDict(d)

    def test_core_271_message_without_show_padlock_counts_as_encrypted(self):
        # Core 2.71 removed Message.show_padlock and delivers only encrypted messages
        text = response_frame(self.req, [result(A)])
        msg = self._real_msg(text)
        self.assertFalse(hasattr(msg, "show_padlock"))
        self.assertTrue(self.w.verdict.on_message(self.w.bot, 1, msg))
        self.assertEqual(self.answered().count("answered"), 1)

    def test_core_266_show_padlock_still_decides(self):
        text = response_frame(self.req, [result(A)])
        self.w.verdict.on_message(self.w.bot, 1, self._real_msg(text, show_padlock=False))
        self.assertEqual(self.answered().count("answered"), 0)
        self.w.verdict.on_message(self.w.bot, 1, self._real_msg(text, show_padlock=True))
        self.assertEqual(self.answered().count("answered"), 1)

    def test_swallows_everything_in_a_source_chat(self):
        # Plain text (an Uptime that greets with its help text), info messages, other frames: all swallowed
        for text in ("Welcome! Send /help", "[UPTIME_PEER_HELLO]\n{}\n[/UPTIME_PEER_HELLO]", ""):
            self.assertTrue(self.w.verdict.on_message(self.w.bot, 1, msg_from(SOURCE_CHAT, text)))
        self.assertTrue(self.w.verdict.on_message(self.w.bot, 1, msg_from(SOURCE_CHAT, "x", is_info=True)))
        self.assertEqual(self.answered().count("answered"), 0)

    def test_not_a_source_chat_is_not_ours(self):
        self.assertFalse(self.w.verdict.on_message(self.w.bot, 1, msg_from(999, "hello")))
        self.assertFalse(self.w.verdict.on_message(self.w.bot, 1, msg_from(999, response_frame(self.req, [result(A)]))))

    def test_unencrypted_is_dropped(self):
        text = response_frame(self.req, [result(A)])
        self.w.verdict.on_message(self.w.bot, 1, msg_from(SOURCE_CHAT, text, encrypted=False))
        self.assertEqual(self.answered().count("answered"), 0)

    def test_key_change_is_dropped_and_recorded(self):
        text = response_frame(self.req, [result(A)])
        self.w.fingerprints[9] = "C3" * 20  # the chat's contact now has another key
        self.w.verdict.on_message(self.w.bot, 1, msg_from(SOURCE_CHAT, text, from_id=9))
        self.assertEqual(self.answered().count("answered"), 0)
        row = next(r for r in database.get_uptime_sources() if r["fingerprint"] == SOURCE_FP)
        self.assertEqual(row["last_error"], "key changed")
        # the admin is told once a day
        self.w.verdict.on_message(self.w.bot, 1, msg_from(SOURCE_CHAT, text, from_id=9))

    def test_unknown_or_wrong_req_id(self):
        bad = dict(self.req, req_id="0" * 24)
        self.w.answer(bad, {A: "up"})
        self.assertEqual(self.answered().count("answered"), 0)

    def test_wrong_chat(self):
        # the answer to source A's request arrives in source B's chat (and from B's key)
        self.w.answer(self.req, {A: "up"}, chat=SOURCE2_CHAT, from_id=10)
        self.assertEqual(self.answered().count("answered"), 0)

    def test_other_key_in_the_right_chat(self):
        self.w.fingerprints[10] = SOURCE2_FP
        self.w.answer(self.req, {A: "up"}, from_id=10)  # B's key in A's chat
        self.assertEqual(self.answered().count("answered"), 0)

    def test_oversize_response(self):
        pad = [result(A)]
        pad[0]["note"] = "x" * 140_000
        self.w.answer(self.req, {A: pad[0]})
        self.assertEqual(self.answered().count("answered"), 0)

    def test_mismatched_hosts_dropped_whole(self):
        self.w.answer(self.req, {A: result("other.example.org", "up")})
        self.assertEqual(self.answered().count("answered"), 0)
        self.assertIn("mismatched response", [r.error for r in self.ticket.reqs])

    def test_error_response_is_a_failed_request_not_a_verdict(self):
        text = response_frame(self.req, [], status="error", error="rate_limited", retry_after=60)
        self.w.verdict.on_message(self.w.bot, 1, msg_from(SOURCE_CHAT, text))
        self.assertEqual(self.answered().count("answered"), 0)
        self.w.resolve_all()
        self.assertFalse(self.w.status(A))  # fail-open: today's path

    def test_duplicate_is_ignored(self):
        self.w.answer(self.req, {A: "up"})
        self.w.answer(self.req, {A: "down"})  # a second answer for the same request changes nothing
        self.assertEqual(len(self.ticket.answers[A]), 1)
        self.assertEqual(self.ticket.answers[A][0][1]["verdict"], "up")

    def test_two_sources_disagree_any_down_wins(self):
        other = next(r for r in self.w.requests() if r["_chat"] == SOURCE2_CHAT)
        self.w.answer(self.req, {A: "up"})
        self.w.answer(other, {A: "down"})
        self.w.resolve_all()
        self.assertFalse(self.w.status(A))

    def test_a_response_to_an_old_ticket_after_memory_is_gone(self):
        self.w.resolve_all()
        for k in list(self.w.verdict._recent):
            ticket, req, _until = self.w.verdict._recent[k]
            self.w.verdict._recent[k] = (ticket, req, time.time() - 1)  # past the 15 minutes
        self.w.answer(self.req, {A: "up"})
        self.assertEqual(self.w.rows(), {})


# --------------------------------------------------------------------------
# pairing and commands
# --------------------------------------------------------------------------


class TestPairing(unittest.TestCase):
    def setUp(self):
        self.w = World(n=3, sources=0)
        self.addCleanup(self.w.close)
        self.bot = self.w.bot
        self.bot.rpc.check_qr.return_value = {"kind": "askVerifyContact", "fingerprint": SOURCE_FP,
                                              "addr": "up@example.org"}
        self.bot.rpc.secure_join.return_value = SOURCE_CHAT
        self.bot.rpc.get_chat_contacts.return_value = [1, 9]
        self.link = f"https://i.delta.chat/#{SOURCE_FP}&a=up%40example.org"

    def run_worker(self):
        fn, _name = self.w.spawned.pop()
        t = threading.Thread(target=fn)
        t.start()
        return t

    def ack(self, **kw):
        payload = {"v": 1, "node_name": "Node-DE", "version": "3.3.0", "caps": ["verdict1", "crosscheck"], "ts": int(time.time())}
        payload.update(kw)
        return self.w.verdict.on_message(self.bot, 1, msg_from(SOURCE_CHAT, verdict.frame("HELLO_ACK", payload)))

    def wait_for(self, cond, what, timeout=5.0):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return
            time.sleep(0.01)
        self.fail(f"timed out waiting for {what}")

    def hello_sent(self):
        return [(c, t) for c, t in self.w.sends.sent if "[UPTIME_SRC_HELLO]" in t]

    def test_pairing_happy_path(self):
        reply = verdict.start_pairing(self.bot, 1, 42, self.link, "tok_123456789012", "Main")
        self.assertIn("Pairing", reply)
        rows = database.get_uptime_sources()
        self.assertEqual((rows[0]["state"], rows[0]["fingerprint"], rows[0]["name"]), ("pending", SOURCE_FP, "Main"))
        t = self.run_worker()
        self.wait_for(self.hello_sent, "HELLO")
        chat, text = self.hello_sent()[0]
        self.assertEqual(chat, SOURCE_CHAT)
        _kind, body = verdict.extract_frame(text, 10 ** 5)
        hello = json.loads(body)
        self.assertEqual((hello["v"], hello["token"], hello["name"], hello["version"], hello["caps"]),
                         (1, "tok_123456789012", "Bouncer", "2.61.0", ["verdict1"]))
        self.assertTrue(self.ack())
        t.join(5)
        row = database.get_uptime_sources()[0]
        self.assertEqual((row["state"], row["version"], row["node_name"], row["chat_id"]), ("bound", "3.3.0", "Node-DE", SOURCE_CHAT))
        self.assertIn("verdict1", verdict.caps_of(row))
        self.assertTrue(any("source linked" in t for _c, t in self.w.sends.sent if _c == 42))

    def test_no_ack_removes_the_row_and_tells_the_admin(self):
        verdict.start_pairing(self.bot, 1, 42, self.link, "tok_123456789012", "")
        with patch("verdict.ACK_WAIT_SECONDS", 0.2), patch("verdict.HELLO_RETRY_SECONDS", 0.2):
            self.run_worker().join(5)
        self.assertEqual(database.get_uptime_sources(), [])
        self.assertNotIn(SOURCE_CHAT, verdict._chats)
        self.assertTrue(any("did not answer" in t and "3.3.0" in t for c, t in self.w.sends.sent if c == 42))

    def test_ack_from_another_key_does_not_bind(self):
        verdict.start_pairing(self.bot, 1, 42, self.link, "tok_123456789012", "")
        t = self.run_worker()
        self.wait_for(self.hello_sent, "HELLO")
        self.w.fingerprints[9] = "D4" * 20
        self.ack()
        self.assertEqual(database.get_uptime_sources()[0]["state"], "pending")
        self.w.fingerprints[9] = SOURCE_FP
        self.ack()
        t.join(5)
        self.assertEqual(database.get_uptime_sources()[0]["state"], "bound")

    def test_unencrypted_ack_does_not_bind(self):
        verdict.start_pairing(self.bot, 1, 42, self.link, "tok_123456789012", "")
        t = self.run_worker()
        self.wait_for(self.hello_sent, "HELLO")
        text = verdict.frame("HELLO_ACK", {"v": 1, "node_name": "N", "version": "3.3.0", "caps": ["verdict1"]})
        verdict.on_message(self.bot, 1, msg_from(SOURCE_CHAT, text, encrypted=False))
        self.assertEqual(database.get_uptime_sources()[0]["state"], "pending")
        self.ack()
        t.join(5)

    def test_hello_waits_until_the_key_is_there(self):
        self.bot.rpc.get_chat_contacts.return_value = [1]  # SecureJoin not finished: no contact yet
        verdict.start_pairing(self.bot, 1, 42, self.link, "tok_123456789012", "")
        with patch("verdict.ACK_WAIT_SECONDS", 0.1), patch("verdict.HELLO_RETRY_SECONDS", 0.1):
            self.run_worker().join(5)
        self.assertEqual(self.hello_sent(), [])  # nothing sent without the bound key

    def test_refusals(self):
        self.bot.rpc.check_qr.return_value = {"kind": "askVerifyGroup", "fingerprint": SOURCE_FP}
        self.assertIn("not a Delta Chat contact", verdict.start_pairing(self.bot, 1, 42, self.link, "tok_123456789012", ""))
        self.bot.rpc.check_qr.return_value = {"kind": "askVerifyContact"}
        self.assertIn("not a Delta Chat contact", verdict.start_pairing(self.bot, 1, 42, self.link, "tok_123456789012", ""))
        self.bot.rpc.check_qr.side_effect = RuntimeError("bad qr")
        self.assertIn("Cannot read", verdict.start_pairing(self.bot, 1, 42, "junk", "tok_123456789012", ""))
        self.assertEqual(database.get_uptime_sources(), [])

    def test_third_source_and_duplicate_refused(self):
        self.w.bind(SOURCE_FP, SOURCE_CHAT, "A")
        self.assertIn("already added", verdict.start_pairing(self.bot, 1, 42, self.link, "tok_123456789012", ""))
        self.w.bind(SOURCE2_FP, SOURCE2_CHAT, "B")
        self.bot.rpc.check_qr.return_value = {"kind": "askVerifyContact", "fingerprint": "E5" * 20}
        self.assertIn("At most 2", verdict.start_pairing(self.bot, 1, 42, self.link, "tok_123456789012", ""))
        self.assertEqual(len(database.get_uptime_sources()), 2)

    def test_parse_addsource(self):
        self.assertEqual(verdict.parse_addsource("https://i.delta.chat/#AB token=abcdefgh12 My node"),
                         ("https://i.delta.chat/#AB", "abcdefgh12", "My node"))
        self.assertEqual(verdict.parse_addsource("link token=abcdefgh12"), ("link", "abcdefgh12", ""))
        for bad in ("", "link", "link token=", "link token=short", "link token=bad token!!"):
            self.assertIsNone(verdict.parse_addsource(bad), bad)

    def test_commands_are_admin_only(self):
        event = MagicMock()
        event.msg = msg_from(5, "/addsource x")
        event.payload = "link token=abcdefgh12"
        with patch("dc_helpers._is_dc_admin", return_value=False):
            cmping_commands.addsource_command(self.bot, 1, event)
            cmping_commands.sources_command(self.bot, 1, event)
            cmping_commands.rmsource_command(self.bot, 1, event)
        texts = [t for c, t in self.w.sends.sent if c == 5]
        self.assertEqual(len(texts), 3)
        self.assertTrue(all("Only the bot administrator" in t for t in texts))
        self.assertEqual(database.get_uptime_sources(), [])

    def test_sources_and_rmsource(self):
        self.w.bind(SOURCE_FP, SOURCE_CHAT, "Main")
        self.w.bind(SOURCE2_FP, SOURCE2_CHAT, "Spare")
        text = verdict.format_sources(database.get_uptime_sources())
        self.assertIn("Main", text)
        self.assertIn(SOURCE2_FP[-8:], text)
        self.assertNotIn(SOURCE2_FP, text)  # only the last 8 digits are ever shown
        event = MagicMock()
        event.msg = msg_from(5, "/rmsource")
        event.payload = SOURCE2_FP[-8:].lower()
        with patch("dc_helpers._is_dc_admin", return_value=True):
            cmping_commands.rmsource_command(self.bot, 1, event)
        self.assertEqual([r["name"] for r in database.get_uptime_sources()], ["Main"])
        self.assertNotIn(SOURCE2_CHAT, verdict._chats)
        event.payload = "main"
        with patch("dc_helpers._is_dc_admin", return_value=True):
            cmping_commands.rmsource_command(self.bot, 1, event)
        self.assertEqual(database.get_uptime_sources(), [])

    def test_rmsource_drops_pending_requests(self):
        self.w.bind(SOURCE_FP, SOURCE_CHAT, "Main")
        self.w.cycle({A: "client"})
        ticket = self.w.tickets[0]
        verdict.remove_source(database.get_uptime_sources()[0])
        self.assertTrue(ticket.event.is_set())  # nothing left to wait for
        self.w.resolve_all()
        self.assertFalse(self.w.status(A))  # resolved as no answer


# --------------------------------------------------------------------------
# the monitors are unchanged without verdicts
# --------------------------------------------------------------------------


def snapshot(w):
    return {"status": dict(state._cmping_server_status), "downs": w.open_downs(),
            "incidents": len(database.get_all_active_cmping_incidents()),
            "results": sorted((k, v.get("success")) for k, v in state._cmping_last_results.items())}


def random_outcomes(rng, servers):
    kinds = ["ok"] * 6 + ["client", "loss"]
    return {s: rng.choice(kinds) for s in servers}


class TestUnchangedPath(unittest.TestCase):
    """With UPTIME_VERDICT off, or with no bound source, a cycle does exactly what it did before."""

    def run_script(self, **world_kw):
        w = World(n=7, **world_kw)
        self.addCleanup(w.close)
        rng = random.Random(7)
        out = []
        with patch("database.get_uptime_sources", wraps=database.get_uptime_sources) as srcs:
            for i in range(12):
                w.cycle(random_outcomes(rng, w.servers[1:]), source_index=i % 7)
                out.append(snapshot(w))
                self.assertEqual(w.requests(), [])
                self.assertEqual(w.tickets, [])
            calls = srcs.call_count
        return out, calls, w

    def test_flag_off_with_a_bound_source_equals_flag_on_without_sources(self):
        off, calls_off, w1 = self.run_script(verdict_on=False, sources=1)
        on, calls_on, w2 = self.run_script(verdict_on=True, sources=0)
        self.assertEqual(off, on)
        self.assertEqual(calls_off, 0)           # flag off: the sources are not even read
        self.assertLessEqual(calls_on, 12)       # flag on, no source: one read per failing cycle, none otherwise
        self.assertTrue(any(s["incidents"] for s in off))  # the script did open incidents

    def test_flag_off_does_not_touch_verdict_tables_or_send(self):
        w = World(n=5, verdict_on=False, sources=1)
        self.addCleanup(w.close)
        w.cycle({A: "client", B: "loss"})
        self.assertEqual(w.requests(), [])
        self.assertEqual(database.get_cmping_verdicts(), [])
        self.assertFalse(w.status(A))
        self.assertFalse(w.status(B))
        self.assertEqual(w.verdict.read_rows(), {})
        with patch("database.get_cmping_verdicts") as read:
            w.verdict.read_rows()
            read.assert_not_called()

    def test_plan_matches_the_evaluation(self):
        """plan_failures decides which relays are marked down; keep it in step with the real evaluation."""
        w = World(n=8, verdict_on=True, sources=0)
        self.addCleanup(w.close)
        rng = random.Random(11)
        planned_log, downs_log = [], []
        real_plan = cmping.plan_failures
        real_down = database.record_cmping_server_down

        def plan(*a, **kw):
            res = real_plan(*a, **kw)
            planned_log.append(set(res))
            return res

        def down(server, *a, **kw):
            downs_log.append(server)
            return real_down(server, *a, **kw)

        with patch("cmping.plan_failures", side_effect=plan), patch("database.record_cmping_server_down", side_effect=down):
            for i in range(60):
                state._cmping_server_status.clear()
                for key in list(state._cmping_last_results):
                    del state._cmping_last_results[key]
                downs_log.clear()
                outcomes = random_outcomes(rng, w.servers[1:])
                if i % 5 == 0:
                    outcomes = {s: rng.choice(["client", "loss"]) for s in w.servers[1:]}  # the source fails everywhere
                w.cycle(outcomes, source_index=i % 8)
                self.assertEqual(set(downs_log), planned_log[-1], f"cycle {i}: {outcomes}")

    def test_cmcall_plan_matches_the_evaluation(self):
        w = World(n=2, sources=0)
        self.addCleanup(w.close)
        rng = random.Random(5)
        servers = [relay(i) for i in range(6)]
        for trial in range(120):
            for s in servers:
                database.set_cmcall_server_status(s, "ok", None)
            source = servers[trial % 6]
            results = []
            for dst in [s for s in servers if s != source]:
                kind = rng.choice(["ok", "ok", "ok", "client", "ice", "noturn"])
                res = {"ok": kind == "ok", "stage": None if kind == "ok" else "setup" if kind == "client" else "ice",
                       "error": None if kind == "ok" else f"profile x@{dst} did not come to go online" if kind == "client" else "ICE failed",
                       "caller_turn": "turn:x" if kind != "noturn" else "none (no TURN)", "callee_turn": "turn:y"}
                results.append((dst, source, dst, res))
            plan = cmcall_monitor.plan_down(source, results)
            cmcall_monitor.evaluate_cycle(source, results)
            down = {s for s in servers if database.get_cmcall_server(s).get("status") == "down"}
            self.assertEqual(set(plan), down, f"trial {trial}")


# --------------------------------------------------------------------------
# call monitor
# --------------------------------------------------------------------------


def call_ok():
    return {"ok": True, "stage": None, "error": None, "caller_turn": "turn:1.1.1.1:3478", "callee_turn": "turn:2.2.2.2:3478",
            "caller_stats": {"rtp": {"loss_pct": 0.1}}, "callee_stats": {"rtp": {"loss_pct": 0.1}}}


def call_fail(stage, error):
    return {"ok": False, "stage": stage, "error": error, "caller_turn": "turn:1.1.1.1:3478", "callee_turn": "turn:2.2.2.2:3478"}


class TestCallMonitor(unittest.TestCase):
    def setUp(self):
        self.w = World(n=5, sources=1)
        self.addCleanup(self.w.close)
        p = patch("config.CMCALL_NOTICES", False)
        p.start()
        self.addCleanup(p.stop)
        p = patch("config.CMCALL_ALERTS", True)
        p.start()
        self.addCleanup(p.stop)

    def cycle(self, fails):
        state._cmcall_monitor_index = 0
        state._cmcall_monitor_running = False
        self.w.verdict._last_sent.clear()
        self.w.tickets.clear()
        self.w.sends.sent.clear()

        def run(a, b):
            kind = fails.get(b if a == relay(0) else a)
            res = call_ok() if kind is None else kind(b if a == relay(0) else a)
            return dict(res, checked_at=time.time())

        cmcall_monitor.cmcall_monitor_cycle(self.w.bot, 1, run=run)

    def setup_fail(self, host):
        return call_fail("setup", f"profile x@{host} did not come to go online in 45s")

    def status(self, host):
        return database.get_cmcall_server(host).get("status")

    def test_setup_failure_is_asked_and_deferred(self):
        self.cycle({A: self.setup_fail})
        reqs = self.w.requests()
        self.assertEqual([r["hosts"] for r in reqs], [[A]])
        self.assertEqual(reqs[0]["kind"], "cmcall")
        self.assertNotEqual(self.status(A), "down")
        self.w.answer(reqs[0], {A: "up"})
        self.w.resolve_all()
        self.assertNotEqual(self.status(A), "down")
        self.assertEqual({r["host"]: r["state"] for r in database.get_cmping_verdicts() if r["kind"] == "cmcall"},
                         {A: "unreachable"})
        self.assertEqual(database.get_open_cmcall_events(), [])
        # shown in /cmpinglist as unreachable for calls, not failing
        self.assertIn(A, self.w.verdict.read_rows()["cmcall"])

    def test_no_answer_is_the_old_path(self):
        self.cycle({A: self.setup_fail})
        self.w.resolve_all()
        self.assertEqual(self.status(A), "down")
        self.assertEqual([e["server"] for e in database.get_open_cmcall_events()], [A])

    def test_failures_after_the_setup_are_never_asked(self):
        for stage, error in (("ice", "ICE/DTLS did not connect"), ("signaling", "no answer"), ("media", "no audio"),
                             ("setup", "profile did not configure")):
            with self.subTest(stage=stage):
                self.cycle({A: lambda h, s=stage, e=error: call_fail(s, e)})
                self.assertEqual(self.w.requests(), [])
                self.assertEqual(self.status(A), "down")

    def test_it_passes_again_and_the_row_goes(self):
        self.cycle({A: self.setup_fail})
        self.w.answer(self.w.requests()[0], {A: "up"})
        self.w.resolve_all()
        self.cycle({})
        self.assertEqual([r for r in database.get_cmping_verdicts() if r["kind"] == "cmcall"], [])

    def test_down_closes_after_two_up_verdicts(self):
        self.cycle({A: self.setup_fail})
        self.w.resolve_all()
        self.assertEqual(self.status(A), "down")
        for expected in ("down", "ok"):
            self.cycle({A: self.setup_fail})
            self.w.answer(self.w.requests()[0], {A: "up"})
            self.w.resolve_all()
            self.assertEqual(self.status(A), expected)


# --------------------------------------------------------------------------
# displays
# --------------------------------------------------------------------------


class TestDisplays(unittest.TestCase):
    def setUp(self):
        self.w = World(n=5, sources=1)
        self.addCleanup(self.w.close)
        self.w.cycle({A: "client"})
        self.w.answer(self.w.requests()[0], {A: "up"})
        self.w.resolve_all()
        self.row = self.w.rows()[A]

    def test_list_suffix_and_legend(self):
        text = verdict.format_list_suffix(self.row)
        self.assertIn("unreachable from this node, UP by quorum (4/5 regions,", text)
        self.assertIn("other regions reach it", verdict.LIST_LEGEND)

    def test_status_block_is_the_multi_region_format(self):
        block = verdict.format_status_block(A, self.row)
        self.assertIn(f"🟠 **{A}** — unreachable from this node, UP by quorum", block)
        self.assertIn("answer from Node-DE", block)
        self.assertIn("checks: imaps:993", block)
        self.assertIn("🛰️ **Multi-Region Check:**", block)
        self.assertIn("• 📍 **this bot** (Local): 🔴 both directions failed", block)
        self.assertIn("**Node-RU**: 🟢 41ms", block)
        self.assertIn("**Node-DE** (Uptime local): 🔴 Timeout", block)

    def test_cmpinglist_and_cmpingstatus(self):
        event = MagicMock()
        event.msg = msg_from(5, "/cmpinglist")
        event.payload = ""
        with patch("dc_helpers.command_on_cooldown", return_value=False), patch("relaygeo.flag", return_value=""), \
                patch("relaygeo.whitelisted_many", return_value=set()), patch("relaygeo.country", return_value=None):
            cmping_commands.cmpinglist_command(self.w.bot, 1, event)
            text = self.w.sends.sent[-1][1]
            self.assertIn(f"{A}", text)
            self.assertIn("🟠 unreachable from this node, UP by quorum", text)
            self.assertIn(verdict.LIST_LEGEND, text)
            self.assertEqual(text.count("unreachable from this node"), 1)
        event.msg = msg_from(5, "/cmpingstatus")
        cmping_commands.cmpingstatus_command(self.w.bot, 1, event)
        self.assertIn("**Multi-Region Check:**", self.w.sends.sent[-1][1])

    def test_relay_notes_lists_only_unreachable_relays_of_the_members(self):
        found = relay_notes.unreachable_domains({A, B, "other.example.org"})
        self.assertEqual(set(found), {A})
        with patch("config.VERDICT_ENABLED", False):
            self.assertEqual(relay_notes.unreachable_domains({A}), {})

    def test_an_unreachable_relay_is_not_a_down_relay(self):
        self.assertEqual(relay_notes.down_domains({A, B}), {})
        self.assertTrue(state.cmping_status_of([A])[A])

    def test_old_rows_expire(self):
        self.assertIn(A, verdict.read_rows()["cmping"])
        self.assertNotIn(A, verdict.read_rows(now=time.time() + verdict.UNREACHABLE_TTL + 60)["cmping"])


# --------------------------------------------------------------------------
# the waiter
# --------------------------------------------------------------------------


class TestWaiter(unittest.TestCase):
    def test_waiter_resolves_at_the_deadline_without_polling(self):
        w = World(n=5, sources=1)
        self.addCleanup(w.close)
        with patch("config.VERDICT_DEADLINE", 0.3), patch("verdict.SPAWN", side_effect=verdict._spawn):
            w.cycle({A: "client"})
            ticket = w.tickets[0]
            self.assertTrue(w.status(A))  # pending: not down yet
            self.assertTrue(ticket.done.wait(5))
        self.assertTrue(ticket.resolved)
        self.assertFalse(w.status(A))      # deadline: today's path, incident opened
        self.assertTrue(w.open_downs()[A])
        self.assertTrue(database.get_all_active_cmping_incidents())

    def test_waiter_wakes_when_all_sources_answered(self):
        w = World(n=5, sources=1)
        self.addCleanup(w.close)
        with patch("verdict.SPAWN", side_effect=verdict._spawn):
            w.cycle({A: "client"})
            ticket = w.tickets[0]
            started = time.time()
            w.answer(w.requests()[0], {A: "up"})
            self.assertTrue(ticket.event.wait(5))
            self.assertTrue(ticket.done.wait(5))
        self.assertTrue(ticket.resolved)
        self.assertLess(time.time() - started, 5)  # not the 120 s deadline
        self.assertEqual(w.rows()[A]["state"], "unreachable")

    def test_waiter_thread_is_named_and_a_daemon(self):
        w = World(n=5, sources=1)
        self.addCleanup(w.close)
        w.cycle({A: "client"})
        self.assertEqual(len(w.spawned), 1)
        self.assertTrue(w.spawned[0][1].startswith("verdict-wait-"))


class TestFailOpen(unittest.TestCase):
    def test_an_error_while_resolving_one_relay_takes_the_normal_path_for_it(self):
        w = World(n=6, sources=1)
        self.addCleanup(w.close)
        w.cycle({A: "client", B: "client"})
        w.answer(w.requests()[0], {})
        real = verdict.decide_host
        calls = []

        def flaky(answers, same_network=None):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("boom")
            return real(answers, same_network)

        with patch("verdict.decide_host", flaky):
            w.resolve_all()
        self.assertFalse(w.status(A))   # the one that failed: marked down
        self.assertTrue(w.status(B))    # the other one: resolved from its answer
        self.assertEqual(set(w.rows()), {B})


class TestRateGuardAndOtherGuards(unittest.TestCase):
    def test_one_request_per_source_per_ten_minutes(self):
        w = World(n=5, sources=1)
        self.addCleanup(w.close)
        w.cycle({A: "client"})
        self.assertEqual(len(w.requests()), 1)
        # a second failing cycle right after: the guard skips the source, today's path
        state._cmping_monitor_running = False
        state._cmping_monitor_index = 0
        w.sends.sent.clear()
        with patch("cmping._run_monitor_pair", side_effect=lambda p, s, d: pair("client" if d == A else "ok")), patch("cmping.time.sleep"):
            cmping._cmping_monitor_cycle(w.bot, 1, "cmping")
        self.assertEqual(w.requests(), [])
        self.assertFalse(w.status(A))

    def test_half_the_relays_failing_sends_nothing(self):
        w = World(n=6, sources=1)
        self.addCleanup(w.close)
        w.cycle({relay(1): "client", relay(2): "client", relay(3): "client"})  # 3 of 6 relays
        self.assertEqual(w.requests(), [])
        self.assertFalse(w.status(relay(1)))

    def test_a_source_without_the_capability_gets_nothing(self):
        w = World(n=5, sources=0)
        self.addCleanup(w.close)
        w.bind(SOURCE_FP, SOURCE_CHAT, "Old", caps=("crosscheck",))
        w.cycle({A: "client"})
        self.assertEqual(w.requests(), [])

    def test_a_pending_source_gets_nothing(self):
        w = World(n=5, sources=0)
        self.addCleanup(w.close)
        database.add_uptime_source(SOURCE_FP, "", "x", SOURCE_CHAT)
        w.cycle({A: "client"})
        self.assertEqual(w.requests(), [])

    def test_crosscheck_false_unless_advertised(self):
        w = World(n=5, sources=0)
        self.addCleanup(w.close)
        w.bind(SOURCE_FP, SOURCE_CHAT, "NoCC", caps=("verdict1",))
        w.cycle({A: "client"})
        self.assertFalse(w.requests()[0]["crosscheck"])

    def test_send_failure_fails_open_at_once(self):
        w = World(n=5, sources=1)
        self.addCleanup(w.close)
        with patch("dc_helpers._send_now", return_value=None):
            w.cycle({A: "client"})
        self.assertTrue(w.tickets[0].event.is_set())
        w.resolve_all()
        self.assertFalse(w.status(A))


if __name__ == "__main__":
    unittest.main()
