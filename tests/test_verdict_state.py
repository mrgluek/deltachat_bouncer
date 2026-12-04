"""The state machine of "unreachable from this node" (every transition of the table in verdict.py's design),
driven through real monitor cycles with a fake Uptime source."""
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock

_TMP = tempfile.TemporaryDirectory(prefix="test_verdict_state_")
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

from verdictkit import World, relay  # noqa: E402

A, B = relay(1), relay(2)  # the relays the cycles fail; relay(0) is the source of every cycle


class StateBase(unittest.TestCase):
    sources = 1
    n = 5

    def setUp(self):
        self.w = World(n=self.n, sources=self.sources)
        self.addCleanup(self.w.close)

    def ask_and_answer(self, outcomes, verdicts, resolve=True):
        """A cycle, the request(s) it sent, the answers, and the resolution."""
        self.w.cycle(outcomes)
        for req in self.w.requests() if verdicts is not None else []:  # None: the source stays silent
            self.w.answer(req, verdicts)
        if resolve:
            self.w.resolve_all()

    def row(self, host=A):
        return self.w.rows().get(host)

    def incident_open(self):
        return bool(self.w.database.get_all_active_cmping_incidents())


class TestEnterUnreachable(StateBase):
    def test_healthy_to_unreachable_opens_nothing(self):
        self.w.cycle({A: "client"})
        # Deferred: neither marked down nor an incident while the answer is pending
        self.assertTrue(self.w.status(A))
        self.assertEqual(len(self.w.requests()), 1)
        self.assertFalse(any(self.w.open_downs().values()))
        for req in self.w.requests():
            self.w.answer(req, {A: "up"})
        self.w.resolve_all()
        self.assertTrue(self.w.status(A))
        self.assertEqual(self.row()["state"], "unreachable")
        self.assertFalse(any(self.w.open_downs().values()))
        self.assertFalse(self.incident_open())
        # no alert, no notice: the only sends are the verdict request
        self.assertEqual([t for _c, t in self.w.sends.sent if "Incident" in t], [])

    def test_degraded_counts_as_unreachable(self):
        self.ask_and_answer({A: "client"}, {A: "degraded"})
        self.assertEqual(self.row()["state"], "unreachable")
        self.assertTrue(self.w.status(A))

    def test_healthy_to_down_without_an_answer(self):
        self.ask_and_answer({A: "client"}, None, resolve=False)
        self.assertTrue(self.w.status(A))
        self.w.resolve_all()  # deadline: nobody answered
        self.assertFalse(self.w.status(A))
        self.assertTrue(self.w.open_downs()[A])
        self.assertTrue(self.incident_open())
        self.assertIsNone(self.row())

    def test_healthy_to_down_with_a_down_verdict(self):
        self.ask_and_answer({A: "client"}, {A: "down"})
        self.assertFalse(self.w.status(A))
        self.assertTrue(self.w.open_downs()[A])
        self.assertIsNone(self.row())

    def test_unknown_and_refused_take_todays_path(self):
        for v in ("unknown", "refused"):
            with self.subTest(v=v):
                self.setUp()
                self.ask_and_answer({A: "client"}, {A: v})
                self.assertFalse(self.w.status(A))

    def test_delivery_loss_is_never_asked(self):
        self.w.cycle({A: "loss"})
        self.assertEqual(self.w.requests(), [])
        self.assertFalse(self.w.status(A))  # today's path at once
        self.assertTrue(self.w.open_downs()[A])

    def test_single_voter_up_needs_another_network(self):
        one = {"host": A, "verdict": "up", "basis": "monitor", "voters": 1, "age": 5, "checks": [],
               "regions": [["Node-DE", "up", 40, None]]}
        self.ask_and_answer({A: "client"}, {A: one})
        self.assertEqual(self.row()["state"], "unreachable")
        self.setUp()
        from unittest.mock import patch
        with patch("config.VERDICT_SAME_NETWORK", True):
            self.ask_and_answer({A: "client"}, {A: one})
        self.assertFalse(self.w.status(A))
        self.assertIsNone(self.row())

    def test_mixed_cycle_only_client_path_relays_wait(self):
        self.w.cycle({A: "client", B: "loss"})
        self.assertEqual(self.w.requests()[0]["hosts"], [A])
        self.assertFalse(self.w.status(B))  # delivery loss: down at once
        self.assertTrue(self.w.status(A))

    def test_source_failing_everywhere_is_a_suspect_when_all_client_path(self):
        everything = {relay(i): "client" for i in range(1, 5)}
        self.w.cycle(everything)
        # source relay000 failed all 4 targets in the client path: one suspect, the source
        self.assertEqual(self.w.requests()[0]["hosts"], [relay(0)])
        self.assertTrue(self.w.status(relay(0)) in (None, True))
        self.w.answer(self.w.requests()[0], {relay(0): "up"})
        self.w.resolve_all()
        self.assertEqual(self.w.rows()[relay(0)]["state"], "unreachable")
        self.assertFalse(any(self.w.open_downs().values()))

    def test_source_failing_everywhere_with_delivery_loss_is_not_asked(self):
        self.w.cycle({relay(i): "loss" for i in range(1, 5)})
        self.assertEqual(self.w.requests(), [])
        self.assertFalse(self.w.status(relay(0)))


class TestStayAndLeave(StateBase):
    def setUp(self):
        super().setUp()
        self.ask_and_answer({A: "client"}, {A: "up"})
        self.since = self.row()["since"]

    def test_unreachable_to_unreachable_refreshes_and_keeps_since(self):
        first = self.row()["checked_at"]
        self.ask_and_answer({A: "client"}, {A: "up"})
        self.assertEqual(self.row()["state"], "unreachable")
        self.assertEqual(self.row()["since"], self.since)
        self.assertGreaterEqual(self.row()["checked_at"], first)
        self.assertTrue(self.w.status(A))

    def test_unreachable_to_healthy_when_it_passes_locally(self):
        self.w.cycle({})
        self.assertIsNone(self.row())
        self.assertTrue(self.w.status(A))
        self.assertEqual(self.w.requests(), [])  # a clean cycle asks nothing
        self.assertFalse(self.incident_open())

    def test_unreachable_to_down_on_a_down_verdict(self):
        self.ask_and_answer({A: "client"}, {A: "down"})
        self.assertFalse(self.w.status(A))
        self.assertTrue(self.w.open_downs()[A])
        self.assertIsNone(self.row())

    def test_unreachable_to_down_when_the_source_is_silent(self):
        self.ask_and_answer({A: "client"}, None)
        self.assertFalse(self.w.status(A))
        self.assertTrue(self.w.open_downs()[A])
        self.assertIsNone(self.row())

    def test_unreachable_to_down_when_the_failure_is_delivery_loss(self):
        self.w.cycle({A: "loss"})
        self.assertFalse(self.w.status(A))
        # the row stays until the next resolution or expiry, but it does not keep the relay out of the incident
        self.assertTrue(self.w.open_downs()[A])


class TestClosingAnIncident(StateBase):
    def setUp(self):
        super().setUp()
        self.ask_and_answer({A: "client"}, None)  # no answer: down, incident open
        self.assertFalse(self.w.status(A))

    def test_two_confirmations_close_it(self):
        self.ask_and_answer({A: "client"}, {A: "up"})
        self.assertFalse(self.w.status(A))            # one is not enough
        self.assertTrue(self.w.open_downs()[A])
        self.assertEqual(self.row()["state"], "confirming")
        self.assertEqual(self.row()["streak"], 1)
        self.ask_and_answer({A: "client"}, {A: "up"})
        self.assertTrue(self.w.status(A))             # the second closes
        self.assertFalse(self.w.open_downs()[A])
        self.assertFalse(self.incident_open())
        self.assertEqual(self.row()["state"], "unreachable")

    def test_a_bad_answer_resets_the_count(self):
        self.ask_and_answer({A: "client"}, {A: "up"})
        self.ask_and_answer({A: "client"}, {A: "down"})
        self.assertIsNone(self.row())
        self.ask_and_answer({A: "client"}, {A: "up"})
        self.assertFalse(self.w.status(A))            # starts again from one
        self.assertEqual(self.row()["streak"], 1)

    def test_down_to_healthy_when_it_passes_locally(self):
        self.ask_and_answer({A: "client"}, {A: "up"})  # a confirming row exists
        self.w.cycle({})
        self.assertTrue(self.w.status(A))
        self.assertFalse(self.w.open_downs()[A])
        self.assertIsNone(self.row())

    def test_a_late_answer_is_one_confirmation_and_never_closes_alone(self):
        self.w.cycle({A: "client"})
        req = self.w.requests()[0]
        self.w.resolve_all()                           # deadline: nothing came, still down
        self.assertFalse(self.w.status(A))
        self.assertTrue(self.w.answer(req, {A: "up"}))  # arrives late
        self.assertFalse(self.w.status(A))             # not closed by a late answer
        self.assertTrue(self.w.open_downs()[A])
        self.assertEqual(self.row()["streak"], 1)
        self.ask_and_answer({A: "client"}, {A: "up"})  # the next cycle is the second one
        self.assertTrue(self.w.status(A))
        self.assertFalse(self.incident_open())

    def test_a_late_answer_for_an_unreachable_relay_only_refreshes(self):
        self.ask_and_answer({A: "client"}, {A: "up"})
        self.ask_and_answer({A: "client"}, {A: "up"})  # closed, unreachable
        self.w.cycle({A: "client"})
        req = self.w.requests()[0]
        self.w.resolve_all()                            # silent: down again
        self.assertFalse(self.w.status(A))
        self.assertTrue(self.w.open_downs()[A])
        before = self.w.status(A)
        self.w.answer(req, {A: "up"})                   # late: no change of state by itself
        self.assertEqual(self.w.status(A), before)


class TestRestart(StateBase):
    def test_rows_survive_a_restart_and_the_relay_stays_healthy(self):
        self.ask_and_answer({A: "client"}, {A: "up"})
        # the failing result is stored; a fresh process rebuilds the status map from it
        self.w.state._cmping_server_status.clear()
        self.w.verdict.reset_state()
        self.w.verdict.startup()
        self.assertIn(A, self.w.verdict.unreachable_hosts("cmping"))
        self.w.cycle({})  # starts with the map empty
        self.assertTrue(self.w.status(A))

    def test_flag_off_clears_the_rows_at_start(self):
        from unittest.mock import patch
        self.ask_and_answer({A: "client"}, {A: "up"})
        with patch("config.VERDICT_ENABLED", False):
            self.w.verdict.startup()
        self.assertEqual(self.w.rows(), {})


class TestTwoSources(StateBase):
    sources = 2

    def test_one_request_each_and_any_down_wins(self):
        self.w.cycle({A: "client"})
        reqs = self.w.requests()
        self.assertEqual(len(reqs), 2)
        self.w.answer(reqs[0], {A: "up"})
        self.w.answer(reqs[1], {A: "down"})
        self.w.resolve_all()
        self.assertFalse(self.w.status(A))

    def test_one_silent_the_answered_one_decides(self):
        self.w.cycle({A: "client"})
        reqs = self.w.requests()
        self.w.answer(reqs[1], {A: "up"})
        self.w.resolve_all()
        self.assertEqual(self.row()["state"], "unreachable")


if __name__ == "__main__":
    unittest.main()
