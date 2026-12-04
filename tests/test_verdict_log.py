"""One INFO line per Uptime verdict answer: what it says, what it never contains, its cap, its cost."""
import os
import re
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

_TMP = tempfile.TemporaryDirectory(prefix="test_verdict_log_")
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

import config  # noqa: E402
import database  # noqa: E402
import verdict  # noqa: E402
from verdictkit import SOURCE_CHAT, SOURCE_FP, World, msg_from, relay, response_frame, result  # noqa: E402

A, B, C = relay(1), relay(2), relay(3)
LOGGER = "bouncer_bot"


def answer_lines(cm):
    return [m for m in cm.output if "Verdict answer" in m]


class TestAnswerLog(unittest.TestCase):
    def setUp(self):
        self.w = World(n=8, sources=1)
        self.addCleanup(self.w.close)
        self.w.cycle({A: "client", B: "client", C: "client"})
        for _ in range(100):  # the outbox sends from its own thread
            if self.w.requests():
                break
            time.sleep(0.05)
        self.req = self.w.requests()[0]
        self.ticket = self.w.tickets[0]

    def no_names(self, line):
        for host in (A, B, C, "example.org"):
            self.assertNotIn(host, line)
        self.assertNotIn(SOURCE_FP, line)
        self.assertNotIn(SOURCE_FP[-8:], line)
        self.assertNotRegex(line, r"\b\d{1,3}(\.\d{1,3}){3}\b")

    def test_accepted_up_and_down_and_unknown(self):
        with self.assertLogs(LOGGER, "INFO") as cm:
            self.w.answer(self.req, {A: "up", B: "down", C: "unknown"})
        lines = answer_lines(cm)
        self.assertEqual(len(lines), 1)
        line = lines[0]
        self.assertIn("(cmping): hosts=3 source=", line)
        self.assertIn("status=ok in=", line)
        self.assertIn("0:up/5/monitor/accepted", line)
        self.assertIn("1:down/5/monitor/down", line)
        self.assertIn("2:unknown/5/monitor/unknown", line)
        self.no_names(line)

    def test_one_voter_with_same_network(self):
        one = result(A, "up", voters=1)
        with patch("config.VERDICT_SAME_NETWORK", True), self.assertLogs(LOGGER, "INFO") as cm:
            self.w.answer(self.req, {A: one})
        self.assertIn("0:up/1/monitor/one-voter-same-network", answer_lines(cm)[0])

    def test_one_voter_accepted_on_another_network(self):
        with patch("config.VERDICT_SAME_NETWORK", False), self.assertLogs(LOGGER, "INFO") as cm:
            self.w.answer(self.req, {A: result(A, "up", voters=1)})
        self.assertIn("0:up/1/monitor/accepted", answer_lines(cm)[0])

    def test_error_response(self):
        text = response_frame(self.req, [], status="error", error="rate_limited", retry_after=60)
        with self.assertLogs(LOGGER, "INFO") as cm:
            self.w.verdict.on_message(self.w.bot, 1, msg_from(SOURCE_CHAT, text))
        line = answer_lines(cm)[0]
        self.assertIn("status=error:rate_limited", line)
        self.assertNotIn("[", line)
        self.no_names(line)

    def test_mismatched_response(self):
        with self.assertLogs(LOGGER, "INFO") as cm:
            self.w.answer(self.req, {A: result("other.example.org", "up")})
        line = answer_lines(cm)[0]
        self.assertIn("status=mismatched-response", line)
        self.assertIn("0:-/0/-/mismatch", line)
        self.assertIn("2:-/0/-/mismatch", line)
        self.no_names(line)
        self.assertNotIn("other.example.org", line)

    def test_late_answer_and_duplicate(self):
        self.w.resolve_all()
        with self.assertLogs(LOGGER, "INFO") as cm:
            self.w.answer(self.req, {A: "up"})
        lines = answer_lines(cm)
        self.assertEqual(len(lines), 1)
        self.assertIn("Verdict answer LATE (cmping)", lines[0])
        self.assertIn("0:up/5/monitor/stale", lines[0])
        self.no_names(lines[0])
        with self.assertLogs(LOGGER, "INFO") as cm:
            self.w.answer(self.req, {A: "up"})
        dup = answer_lines(cm)
        self.assertEqual(len(dup), 1)
        self.assertIn("duplicate", dup[0])
        self.no_names(dup[0])

    def test_timeout_line(self):
        with self.assertLogs(LOGGER, "INFO") as cm:
            self.w.resolve_all()
        lines = [m for m in cm.output if "no answer by the deadline" in m]
        self.assertEqual(len(lines), 1)
        self.assertIn("1 of 1 source(s), hosts=3", lines[0])
        self.no_names(lines[0])

    def test_no_line_for_an_answered_request_at_the_deadline(self):
        self.w.answer(self.req, {A: "up"})
        with self.assertLogs(LOGGER, "INFO") as cm:
            self.w.resolve_all()
        self.assertFalse([m for m in cm.output if "no answer by the deadline" in m])

    def test_behaviour_is_unchanged(self):
        self.w.answer(self.req, {A: "up", B: "down", C: "up"})
        self.w.resolve_all()
        self.assertEqual(self.w.rows()[A]["state"], "unreachable")
        self.assertFalse(self.w.status(B))


class TestCapAndCost(unittest.TestCase):
    def make(self, n):
        hosts = [relay(i) for i in range(n)]
        ticket = verdict.Ticket("cmping", hosts, {}, time.time(), time.time() + 120)
        req = verdict.Req("r" * 24, SOURCE_FP, 501, time.time() - 3.2, "Node-DE")
        results = [verdict.clean_result(result(h, "up", voters=5)) for h in hosts]
        return ticket, req, results

    def test_fifty_hosts_are_capped(self):
        ticket, req, results = self.make(50)
        with self.assertLogs(LOGGER, "INFO") as cm:
            verdict._log_answer(ticket, req, "ok", results)
        line = cm.output[0]
        self.assertLess(len(line), 760)  # about 600 characters of tokens plus the prefix
        self.assertIn("more", line)
        self.assertIn("hosts=50", line)
        self.assertNotIn("example.org", line)

    def test_more_than_fifty_hosts(self):
        ticket, req, results = self.make(60)
        toks = verdict._host_tokens(results, False)
        self.assertEqual(len(toks.split(" +")[0].split(" ")) + int(toks.rsplit("+", 1)[1].split()[0]), 60)

    def test_no_database_access_and_nothing_when_info_is_off(self):
        ticket, req, results = self.make(50)
        calls = []
        with patch.object(database, "_connect", side_effect=lambda *a, **k: calls.append(1)), \
                patch.object(database, "get_uptime_sources", side_effect=lambda *a, **k: calls.append(2)):
            with self.assertLogs(LOGGER, "INFO"):
                verdict._log_answer(ticket, req, "ok", results)
            self.assertEqual(calls, [])
            with patch.object(config.logger, "isEnabledFor", return_value=False), \
                    patch.object(verdict, "_host_tokens") as tokens:
                verdict._log_answer(ticket, req, "ok", results)
                tokens.assert_not_called()

    def test_hostile_text_cannot_inject(self):
        ticket, req, results = self.make(1)
        results[0]["basis"] = "x\nrelay001.example.org"
        req.source_name = "Node\nDE"
        with self.assertLogs(LOGGER, "INFO") as cm:
            verdict._log_answer(ticket, req, "error: a b\nc", None)
        self.assertEqual(len(cm.output), 1)
        self.assertNotIn("\n", cm.output[0])
        self.assertRegex(cm.output[0], r"source=NodeDE")


if __name__ == "__main__":
    unittest.main()
