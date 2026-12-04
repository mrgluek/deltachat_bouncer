"""Fix round 2 of PR 15: the local reachability gate (this bot's own TCP + TLS check of port 993 before a relay stays a
suspect), confirmations counted by cycle, and the 8 KB edge of the request."""
import errno
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

_TMP = tempfile.TemporaryDirectory(prefix="test_verdict_round2_")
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
import config  # noqa: E402
import database  # noqa: E402
import state  # noqa: E402
import verdict  # noqa: E402
from verdictkit import Counter, World, pair, relay  # noqa: E402

A, B = relay(1), relay(2)
REACHED = (False, "reached it (TLS handshake completed)")
BLOCKED = (True, "connection timed out")


class TestGate(unittest.TestCase):
    def setUp(self):
        self.w = World(n=6, sources=1)
        self.addCleanup(self.w.close)

    def test_probe_succeeds_so_the_relay_takes_todays_path(self):
        self.w.probe_results[A] = REACHED
        self.w.cycle({A: "client"})
        self.assertEqual(self.w.requests(), [])          # nothing is asked
        self.assertFalse(self.w.status(A))               # marked down at once
        self.assertTrue(self.w.open_downs()[A])
        self.assertTrue(database.get_all_active_cmping_incidents())
        self.assertEqual(self.w.probed, [A])

    def test_probe_fails_so_the_relay_is_deferred(self):
        self.w.cycle({A: "client"})
        self.assertEqual(self.w.requests()[0]["hosts"], [A])
        self.assertTrue(self.w.status(A))
        self.assertEqual(self.w.probed, [A])

    def test_only_the_blocked_ones_are_asked(self):
        self.w.probe_results[B] = REACHED
        self.w.cycle({A: "client", B: "client"})
        self.assertEqual(self.w.requests()[0]["hosts"], [A])
        self.assertTrue(self.w.status(A))
        self.assertFalse(self.w.status(B))
        self.assertEqual(sorted(self.w.probed), [A, B])

    def test_probe_raises_so_that_host_takes_todays_path(self):
        def probe(host):
            if host == A:
                raise RuntimeError("boom")
            return BLOCKED
        with patch("verdict.probe_host", side_effect=probe):
            self.w.cycle({A: "client", B: "client"})
        self.assertEqual(self.w.requests()[0]["hosts"], [B])
        self.assertFalse(self.w.status(A))
        self.assertTrue(self.w.status(B))

    def test_a_relay_already_unreachable_whose_probe_now_succeeds_gets_an_incident(self):
        self.w.cycle({A: "client"})
        self.w.answer(self.w.requests()[0], {A: "up"})
        self.w.resolve_all()
        self.assertEqual(self.w.rows()[A]["state"], "unreachable")
        self.w.probe_results[A] = REACHED                # this node reaches it, but cmping still fails
        self.w.cycle({A: "client"})
        self.assertEqual(self.w.requests(), [])
        self.assertFalse(self.w.status(A))
        self.assertTrue(self.w.open_downs()[A])
        self.assertEqual(self.w.rows(), {})              # and the row is gone

    def test_zero_probes_when_nothing_would_be_asked(self):
        # clean cycle
        self.w.cycle({})
        self.assertEqual(self.w.probed, [])
        # delivery loss is no suspect
        self.w.cycle({A: "loss"})
        self.assertEqual(self.w.probed, [])
        # 50% rule
        self.w.cycle({relay(i): "client" for i in range(1, 4)})
        self.assertEqual(self.w.probed, [])
        # per-source guard: the first cycle asks (and probes once), the second inside 10 minutes does not
        self.w.cycle({A: "client"})
        self.assertEqual(self.w.probed, [A])
        self.w.probed.clear()
        state._cmping_monitor_running = False
        state._cmping_monitor_index = 0
        with patch("cmping._run_monitor_pair", side_effect=lambda p, s, d: pair("client" if d == A else "ok")), \
                patch("cmping.time.sleep"):
            import cmping
            cmping._cmping_monitor_cycle(self.w.bot, 1, "cmping")
        self.assertEqual(self.w.probed, [])

    def test_zero_probes_with_the_flag_off_or_without_a_usable_source(self):
        for kw in ({"verdict_on": False, "sources": 1}, {"verdict_on": True, "sources": 0}):
            with self.subTest(kw=kw):
                w = World(n=6, **kw)
                self.addCleanup(w.close)
                w.cycle({A: "client"})
                self.assertEqual(w.probed, [])
                self.assertFalse(w.status(A))
        w = World(n=6, sources=0)
        self.addCleanup(w.close)
        database.add_uptime_source("D4" * 20, "", "pending", 600)     # a pending source is not usable
        w.cycle({A: "client"})
        self.assertEqual(w.probed, [])

    def test_the_probe_result_is_shown_in_plain_words_and_sanitized(self):
        with patch("verdict.probe_host", return_value=(True, "connection refused `x` /contact12\nhttp://e.example")):
            self.w.cycle({A: "client"})
        self.w.answer(self.w.requests()[0], {A: "up"})
        self.w.resolve_all()
        block = verdict.format_status_block(A, self.w.rows()[A])
        self.assertIn(f"own check of port {verdict.PROBE_PORT} from here: connection refused", block)
        self.assertNotIn("/contact12", block)
        self.assertNotIn("http://", block)
        self.assertEqual(len([line for line in block.splitlines() if "this bot" in line]), 1)

    def test_a_batch_that_does_not_finish_takes_todays_path(self):
        def slow(host):
            threading.Event().wait(1.0 if host == A else 0)  # (World.cycle patches time.sleep away)
            return BLOCKED
        started = time.time()
        with patch("verdict.PROBE_BATCH_CAP", 0.2), patch("verdict.probe_host", side_effect=slow):
            self.w.cycle({A: "client", B: "client"})
        self.assertLess(time.time() - started, 0.9)       # the cycle did not wait for the slow one
        self.assertEqual(self.w.requests()[0]["hosts"], [B])
        self.assertFalse(self.w.status(A))


class TestProbeHost(unittest.TestCase):
    """The real probe with the network replaced: which failures count as "not reachable from here"."""

    def run_probe(self, connect_exc=None, wrap_exc=None):
        sock = MagicMock()
        sock.__enter__.return_value = sock
        ctx = MagicMock()
        tls = MagicMock()
        tls.__enter__.return_value = tls
        ctx.wrap_socket.return_value = tls
        if wrap_exc is not None:
            ctx.wrap_socket.side_effect = wrap_exc
        with patch("verdict.socket.create_connection", side_effect=connect_exc, return_value=sock), \
                patch("verdict.ssl.create_default_context", return_value=ctx):
            return verdict.probe_host("relay.example.org")

    def test_connection_level_failures_are_blocked(self):
        for exc in (TimeoutError("t"), socket.timeout("t"), ConnectionRefusedError(), ConnectionResetError(),
                    BrokenPipeError(), socket.gaierror(-2, "no name"), OSError(errno.ENETUNREACH, "unreachable"),
                    OSError(errno.EHOSTUNREACH, "no route")):
            with self.subTest(exc=repr(exc)):
                self.assertTrue(self.run_probe(connect_exc=exc)[0])

    def test_handshake_timeout_and_reset_are_blocked(self):
        self.assertTrue(self.run_probe(wrap_exc=ssl.SSLEOFError("EOF"))[0])
        self.assertTrue(self.run_probe(wrap_exc=ssl.SSLError("_ssl.c:1: The handshake operation timed out"))[0])
        self.assertTrue(self.run_probe(wrap_exc=TimeoutError("handshake"))[0])
        self.assertTrue(self.run_probe(wrap_exc=ConnectionResetError())[0])

    def test_reaching_the_relay_is_not_blocked(self):
        self.assertFalse(self.run_probe()[0])                                          # handshake completed
        self.assertFalse(self.run_probe(wrap_exc=ssl.SSLCertVerificationError("bad cert"))[0])
        self.assertFalse(self.run_probe(wrap_exc=ssl.SSLError("alert handshake failure"))[0])


# --------------------------------------------------------------------------
# scale: 150 relays, 30 suspects
# --------------------------------------------------------------------------

N = 150
FAILING = [relay(i) for i in range(1, 31)]


class TestGateScale(unittest.TestCase):
    def setUp(self):
        self.w = World(n=N, sources=1)
        self.addCleanup(self.w.close)
        self.lock = threading.Lock()
        self.live = 0
        self.peak = 0
        self.calls = []

    def fake(self, host):
        with self.lock:
            self.live += 1
            self.peak = max(self.peak, self.live)
            self.calls.append(host)
        threading.Event().wait(0.02)  # a real wait: World.cycle patches time.sleep
        with self.lock:
            self.live -= 1
        return BLOCKED

    def run_cycle(self, failing=FAILING):
        batches = []
        real = verdict.probe_suspects

        def counting(hosts):
            batches.append(list(hosts))
            return real(hosts)

        with patch("verdict.probe_host", side_effect=self.fake), patch("verdict.probe_suspects", counting):
            self.w.cycle(lambda src, dst: pair("client" if dst in failing else "ok"))
        return batches

    def check(self, batches):
        self.assertEqual(len(batches), 1, "one batch per cycle")
        self.assertLessEqual(len(self.calls), 30, "only the suspects are probed")
        self.assertLessEqual(self.peak, 10, "at most 10 at once")
        self.assertEqual(sorted(self.calls), sorted(FAILING))

    def test_30_suspects_one_batch_at_most_10_at_once(self):
        self.check(self.run_cycle())
        self.assertEqual(len(self.w.requests()), 1)
        self.assertGreater(self.peak, 1)  # the pool really ran them side by side

    def test_the_batch_makes_no_database_call(self):
        with patch("verdict.probe_host", side_effect=self.fake), Counter() as c:
            verdict.probe_suspects(FAILING)
        self.assertEqual(c.total, 0)

    def test_a_clean_cycle_probes_nothing(self):
        self.run_cycle(failing=[])
        self.assertEqual(self.calls, [])

    def test_at_most_50_hosts_are_probed(self):
        many = [relay(i) for i in range(1, 61)]   # 60 of 150: under half, over 50
        self.run_cycle(failing=many)
        self.assertLessEqual(len(self.calls), 50)
        self.assertLessEqual(self.peak, 10)

    def test_naive_probe_of_every_relay_is_caught(self):
        real = verdict.probe_suspects
        batches = []

        def naive(hosts):
            batches.append(list(hosts))
            return real(list(self.w.servers))        # every relay, not just the suspects

        with patch("verdict.probe_host", side_effect=self.fake), patch("verdict.probe_suspects", naive):
            self.w.cycle(lambda src, dst: pair("client" if dst in FAILING else "ok"))
        with self.assertRaises(AssertionError):
            self.check(batches)

    def test_naive_one_probe_batch_per_host_is_caught(self):
        real = verdict.probe_suspects
        batches = []

        def naive(hosts):
            out = {}
            for h in hosts:                           # a batch (and a pool) for every host
                batches.append([h])
                out.update(real([h]))
            return out

        with patch("verdict.probe_host", side_effect=self.fake), patch("verdict.probe_suspects", naive):
            self.w.cycle(lambda src, dst: pair("client" if dst in FAILING else "ok"))
        with self.assertRaises(AssertionError):
            self.check(batches)


class TestGateCmcall(unittest.TestCase):
    def setUp(self):
        self.w = World(n=6, sources=1)
        self.addCleanup(self.w.close)
        for p in (patch("config.CMCALL_NOTICES", False), patch("config.CMCALL_ALERTS", True)):
            p.start()
            self.addCleanup(p.stop)

    def cycle(self):
        state._cmcall_monitor_index = 0
        state._cmcall_monitor_running = False
        self.w.verdict._last_sent.clear()
        self.w.tickets.clear()
        self.w.sends.sent.clear()

        def run(a, b):
            host = b if a == relay(0) else a
            if host == A:
                return {"ok": False, "stage": "setup", "checked_at": time.time(), "caller_turn": "t", "callee_turn": "t",
                        "error": f"profile x@{host} did not come to go online in 45s"}
            return {"ok": True, "stage": None, "error": None, "checked_at": time.time(), "caller_turn": "t",
                    "callee_turn": "t", "caller_stats": {}, "callee_stats": {}}

        cmcall_monitor.cmcall_monitor_cycle(self.w.bot, 1, run=run)

    def test_reached_means_todays_path(self):
        self.w.probe_results[A] = REACHED
        self.cycle()
        self.assertEqual(self.w.requests(), [])
        self.assertEqual(database.get_cmcall_server(A).get("status"), "down")

    def test_blocked_means_asked(self):
        self.cycle()
        self.assertEqual(self.w.requests()[0]["kind"], "cmcall")
        self.assertEqual(self.w.probed, [A])


# --------------------------------------------------------------------------
# R2: confirmations counted by cycle
# --------------------------------------------------------------------------


class TestConsecutiveByCycle(unittest.TestCase):
    def setUp(self):
        self.w = World(n=6, sources=1)
        self.addCleanup(self.w.close)
        self.t = 1_900_000_000.0

    def cmping_cycle(self, answer, at):
        self.w.cycle({A: "client"})
        ticket = self.w.tickets[0]
        if answer:
            self.w.answer(self.w.requests()[0], {A: answer})
        self.w.verdict.resolve(ticket, now=at)

    def test_a_long_cmping_cycle_still_closes(self):
        interval, duration = 1800, 900
        with patch("config.CMPING_MONITOR_INTERVAL", interval):
            self.cmping_cycle(None, self.t)                                    # down
            self.cmping_cycle("up", self.t + interval + duration)              # confirmation 1, 2700 s later
            self.assertFalse(self.w.status(A))
            self.cmping_cycle("up", self.t + 2 * (interval + duration))        # confirmation 2: closes
        self.assertTrue(self.w.status(A))
        self.assertFalse(self.w.open_downs()[A])

    def test_a_long_cmcall_cycle_still_closes(self):
        w = self.w
        interval, duration = 3600, 2400
        with patch("config.CMCALL_NOTICES", False), patch("config.CMCALL_ALERTS", True), \
                patch("config.CMCALL_MONITOR_INTERVAL", interval):
            def cycle(answer, at):
                state._cmcall_monitor_index = 0
                state._cmcall_monitor_running = False
                w.verdict._last_sent.clear()
                w.tickets.clear()
                w.sends.sent.clear()

                def run(a, b):
                    host = b if a == relay(0) else a
                    if host == A:
                        return {"ok": False, "stage": "setup", "checked_at": time.time(), "caller_turn": "t",
                                "callee_turn": "t", "error": f"profile x@{host} did not come to go online in 45s"}
                    return {"ok": True, "stage": None, "error": None, "checked_at": time.time(), "caller_turn": "t",
                            "callee_turn": "t", "caller_stats": {}, "callee_stats": {}}

                cmcall_monitor.cmcall_monitor_cycle(w.bot, 1, run=run)
                if answer:
                    w.answer(w.requests()[0], {A: answer})
                w.verdict.resolve(w.tickets[0], now=at)

            cycle(None, self.t)
            self.assertEqual(database.get_cmcall_server(A).get("status"), "down")
            cycle("up", self.t + interval + duration)
            self.assertEqual(database.get_cmcall_server(A).get("status"), "down")
            cycle("up", self.t + 2 * (interval + duration))
        self.assertEqual(database.get_cmcall_server(A).get("status"), "ok")

    def test_a_cycle_in_between_breaks_the_run(self):
        self.cmping_cycle(None, self.t)
        self.cmping_cycle("up", self.t + 1800)
        self.w.verdict.begin_cycle("cmping")                 # a cycle that did not confirm it (not asked, aborted, ...)
        self.cmping_cycle("up", self.t + 5400 - 1)
        self.assertFalse(self.w.status(A))
        self.assertEqual(self.w.rows()[A]["streak"], 1)

    def test_a_stopped_loop_breaks_the_run(self):
        self.cmping_cycle(None, self.t)
        self.cmping_cycle("up", self.t + 1800)
        self.cmping_cycle("up", self.t + 1800 + 4 * config.CMPING_MONITOR_INTERVAL)   # consecutive, but 4 intervals later
        self.assertFalse(self.w.status(A))

    def test_the_cycle_number_is_kept_in_the_row_and_per_kind(self):
        self.cmping_cycle("up", self.t)
        row = self.w.rows()[A]
        self.assertEqual(row["cycle"], self.w.tickets[0].cycle)
        self.assertEqual(verdict.begin_cycle("cmcall"), 1)     # separate counters
        self.assertGreaterEqual(row["cycle"], 1)

    def test_begin_cycle_is_memory_only(self):
        with Counter() as c:
            for _ in range(10):
                verdict.begin_cycle("cmping")
        self.assertEqual(c.total, 0)


# --------------------------------------------------------------------------
# nit: the 8 KB edge
# --------------------------------------------------------------------------


def _sizes(hosts):
    now = 1_800_000_000
    t = len(verdict.frame("VERDICT_REQ", verdict._request_payload("cmping", hosts, ["crosscheck"], now, 120)[1]).encode())
    f = len(verdict.frame("VERDICT_REQ", verdict._request_payload("cmping", hosts, [], now, 120)[1]).encode())
    return t, f


class TestEdge(unittest.TestCase):
    def edge_case(self):
        """50 valid hosts whose request is exactly 8 KB with "crosscheck":true and one byte more with false."""
        for n in range(44, 51):
            for base in range(30, 64):
                for extra in range(1, 64):
                    hosts = [f"{'a' * 60}.{'b' * 60}.{'c' * base}.h{i:02d}.org" for i in range(n - 1)]
                    hosts.append(f"{'a' * 60}.{'b' * 60}.{'c' * extra}.h{n - 1}.org")
                    t, f = _sizes(hosts)
                    if f == verdict.MAX_REQ_BYTES + 1 and t == verdict.MAX_REQ_BYTES and all(map(verdict.valid_host, hosts)):
                        return hosts
        return None

    def test_fit_hosts_measures_the_crosscheck_false_form(self):
        hosts = self.edge_case()
        self.assertIsNotNone(hosts, "an exact edge case exists")
        self.assertEqual(verdict.fit_hosts("cmping", hosts, 1_800_000_000, 120), hosts[:-1])  # the old measurement kept all 50
        trimmed = verdict.fit_hosts("cmping", hosts, 1_800_000_000, 120)
        # a request for a source without the capability fits
        _rid, payload = verdict.build_request("cmping", trimmed, {}, ["verdict1"], 1_800_000_000, 120)
        self.assertLessEqual(len(verdict.frame("VERDICT_REQ", payload).encode()), verdict.MAX_REQ_BYTES)
        self.assertFalse(payload["crosscheck"])

    def test_one_byte_under_the_edge_keeps_every_host(self):
        hosts = self.edge_case()
        hosts[-1] = hosts[-1][1:]   # one byte shorter: the false form is exactly 8 KB
        self.assertEqual(_sizes(hosts)[1], verdict.MAX_REQ_BYTES)
        self.assertEqual(verdict.fit_hosts("cmping", hosts, 1_800_000_000, 120), hosts)


if __name__ == "__main__":
    unittest.main()
