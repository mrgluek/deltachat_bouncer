"""Scale tests of the Uptime verdicts (the owner's load gate): production size is about 40 relays, here 150, with 30
client-path failures. Each asserts a bound on requests, queries or writes, not only on the output, and each
has a "naive" twin that runs the same assertion against a per-relay implementation and must FAIL it (so the
bound really detects the mistake it is there for)."""
import json
import os
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

_TMP = tempfile.TemporaryDirectory(prefix="test_verdict_scale_")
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

import cmping_commands  # noqa: E402
import database  # noqa: E402
import state  # noqa: E402
import verdict  # noqa: E402
from verdictkit import Counter, World, msg_from, pair, relay  # noqa: E402

N = 150
FAILING = [relay(i) for i in range(1, 31)]   # 30 client-path failures, the source is relay000


def outcomes(kinds):
    return lambda src, dst: pair(kinds.get(dst, "ok"))


class Calls:
    """Counts calls of database functions the verdict code may use, by name."""

    def __init__(self, *names):
        self.counts = dict.fromkeys(names, 0)
        self.patches = []
        for name in names:
            real = getattr(database, name)

            def wrapper(*a, _n=name, _real=real, **kw):
                self.counts[_n] += 1
                return _real(*a, **kw)
            self.patches.append(patch.object(database, name, side_effect=wrapper))

    def __enter__(self):
        for p in self.patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in self.patches:
            p.stop()


class ScaleBase(unittest.TestCase):
    sources = 1

    def setUp(self):
        self.w = World(n=N, sources=self.sources)
        self.addCleanup(self.w.close)


# --------------------------------------------------------------------------
# 6. one request for 30 failures, nothing for a clean cycle, no per-relay work
# --------------------------------------------------------------------------


class TestScale6Cycle(ScaleBase):
    def check_one_request(self, w, kinds):
        with Calls("get_uptime_sources") as calls:
            w.cycle(outcomes(kinds))
        reqs = w.requests()
        self.assertEqual(len(reqs), 1, "one request per source and failing cycle")
        self.assertLessEqual(len(reqs[0]["hosts"]), 50)
        self.assertEqual(sorted(reqs[0]["hosts"]), sorted(kinds))
        self.assertEqual(calls.counts["get_uptime_sources"], 1, "one source read per cycle")
        # the request is one message of at most 8 KB
        self.assertLessEqual(len(w.sends.requests()[0][1].encode()), verdict.MAX_REQ_BYTES)
        return reqs

    def test_30_failures_one_request(self):
        self.check_one_request(self.w, dict.fromkeys(FAILING, "client"))
        self.assertTrue(all(self.w.status(h) for h in FAILING))  # deferred, not marked down

    def test_two_sources_one_request_each(self):
        w = World(n=N, sources=2)
        self.addCleanup(w.close)
        with Calls("get_uptime_sources") as calls:
            w.cycle(outcomes(dict.fromkeys(FAILING, "client")))
        self.assertEqual(len(w.requests()), 2)
        self.assertEqual(calls.counts["get_uptime_sources"], 1)

    def test_clean_cycle_asks_nothing_and_reads_no_sources(self):
        with Calls("get_uptime_sources") as calls:
            self.w.cycle(outcomes({}))
        self.assertEqual(self.w.requests(), [])
        self.assertEqual(calls.counts["get_uptime_sources"], 0)
        self.assertEqual(self.w.spawned, [])

    def test_delivery_loss_is_not_a_suspect(self):
        with Calls("get_uptime_sources") as calls:
            self.w.cycle(outcomes(dict.fromkeys(FAILING, "loss")))
        self.assertEqual(self.w.requests(), [])
        self.assertEqual(calls.counts["get_uptime_sources"], 0)
        self.assertFalse(any(self.w.status(h) for h in FAILING))  # today's path at once

    def test_only_client_path_failures_are_sent(self):
        kinds = {h: "client" for h in FAILING[:20]}
        kinds.update({h: "loss" for h in FAILING[20:]})
        self.w.cycle(outcomes(kinds))
        self.assertEqual(sorted(self.w.requests()[0]["hosts"]), sorted(FAILING[:20]))

    def test_more_than_50_suspects_are_cut_to_50_and_the_rest_take_todays_path(self):
        many = [relay(i) for i in range(1, 61)]  # 60 of 150: under half, over 50
        self.w.cycle(outcomes(dict.fromkeys(many, "client")))
        hosts = self.w.requests()[0]["hosts"]
        self.assertEqual(len(hosts), 50)
        rest = [h for h in many if h not in hosts]
        self.assertEqual(len(rest), 10)
        self.assertFalse(any(self.w.status(h) for h in rest))
        self.assertTrue(all(self.w.status(h) for h in hosts))

    def test_half_the_relays_failing_sends_nothing(self):
        half = [relay(i) for i in range(1, 76)]  # 75 of 150: our own network is the likely cause
        self.w.cycle(outcomes(dict.fromkeys(half, "client")))
        self.assertEqual(self.w.requests(), [])

    def test_extra_database_work_does_not_grow_with_the_failures(self):
        def cycle_cost(n_fail):
            w = World(n=N, sources=1)
            self.addCleanup(w.close)
            with Counter() as c:
                w.cycle(outcomes(dict.fromkeys([relay(i) for i in range(1, n_fail + 1)], "client")))
            return c.reads, c.writes

        reads5, writes5 = cycle_cost(5)
        reads30, writes30 = cycle_cost(30)
        self.assertEqual(reads30, reads5, "reads per cycle must not depend on the number of failing relays")
        self.assertLessEqual(writes30, writes5, "no write per suspect while waiting (a failing pair writes no history row)")

    def test_resolution_writes_one_batch(self):
        w = self.w
        w.cycle(outcomes(dict.fromkeys(FAILING, "client")))
        w.answer(w.requests()[0], {})
        with Calls("set_cmping_verdicts_many", "record_uptime_source_results", "get_uptime_sources",
                   "get_cmping_verdicts") as calls, Counter() as c:
            w.resolve_all()
        self.assertEqual(calls.counts["set_cmping_verdicts_many"], 1)
        self.assertEqual(calls.counts["record_uptime_source_results"], 1)
        self.assertEqual(calls.counts["get_uptime_sources"], 0)
        self.assertEqual(calls.counts["get_cmping_verdicts"], 0)
        self.assertLessEqual(c.writes, 2, "one batched verdict write + one source write, not one per relay")
        self.assertLessEqual(c.reads, 4)
        self.assertEqual(len(w.rows()), 30)

    def test_resolution_without_an_answer_is_todays_path_per_server_only(self):
        w = self.w
        w.cycle(outcomes(dict.fromkeys(FAILING, "client")))
        with Counter() as c:
            w.resolve_all()
        self.assertFalse(any(w.status(h) for h in FAILING))
        # the existing per-server incident calls: record_cmping_server_down once for each relay when it is marked
        # down and once more for each in the incident sync (that loop is today's, 2 x 30), plus the source write
        self.assertLessEqual(c.writes, 2 * 30 + 3)
        self.assertEqual(w.rows(), {})

    def test_note_healthy_writes_nothing_without_rows(self):
        with Counter() as c:
            verdict.note_healthy("cmping", [relay(i) for i in range(150)])
        self.assertEqual(c.total, 0)

    # -- the naive twins: the same bounds must reject a per-relay implementation --------------------------

    def test_naive_request_per_relay_is_caught(self):
        real_submit = verdict.submit

        def naive_submit(bot, accid, kind, suspects, total, **kw):
            tickets = []
            for host, err in suspects.items():  # one request per relay
                verdict._last_sent.clear()
                tickets.append(real_submit(bot, accid, kind, {host: err}, total, **kw))
            first = next(t for t in tickets if t)
            for t in tickets[1:]:
                if t:
                    first.hosts.extend(t.hosts)
            return first

        with patch("verdict.submit", naive_submit), self.assertRaises(AssertionError):
            self.check_one_request(self.w, dict.fromkeys(FAILING, "client"))

    def test_naive_source_read_per_relay_is_caught(self):
        real_submit = verdict.submit

        def naive_submit(bot, accid, kind, suspects, total, **kw):
            for _ in suspects:  # a source read inside the loop over relays
                database.get_uptime_sources()
            return real_submit(bot, accid, kind, suspects, total, **kw)

        with patch("verdict.submit", naive_submit), self.assertRaises(AssertionError):
            self.check_one_request(self.w, dict.fromkeys(FAILING, "client"))

    def test_naive_write_per_relay_is_caught(self):
        w = self.w
        w.cycle(outcomes(dict.fromkeys(FAILING, "client")))
        w.answer(w.requests()[0], {})

        def naive_commit(writes, deletes):
            for row in writes:  # one write per relay
                database.set_cmping_verdicts_many([row])

        with patch("verdict._commit", naive_commit), Counter() as c:
            w.resolve_all()
        self.assertGreater(c.writes, 2)  # the bound of test_resolution_writes_one_batch would fail


# --------------------------------------------------------------------------
# 7. the deadline
# --------------------------------------------------------------------------


class TestScale7Deadline(ScaleBase):
    def test_no_answer_at_the_deadline_is_todays_path_for_every_relay(self):
        w = self.w
        w.cycle(outcomes(dict.fromkeys(FAILING, "client")))
        self.assertFalse(any(w.open_downs()[h] for h in FAILING))
        downs = []
        real = database.record_cmping_server_down

        def spy(server, *a, **kw):
            downs.append(server)
            return real(server, *a, **kw)

        with patch("database.record_cmping_server_down", side_effect=spy):
            w.resolve_all()                      # the waiter's deadline
        self.assertEqual(sorted(set(downs)), sorted(FAILING))
        self.assertTrue(all(w.open_downs()[h] for h in FAILING))
        incidents = database.get_all_active_cmping_incidents()
        self.assertEqual(len(incidents), 1)       # one incident for the 30, as with no verdicts at all
        self.assertEqual(w.rows(), {})

    def test_late_answer_changes_no_incident_and_counts_once(self):
        w = self.w
        w.cycle(outcomes(dict.fromkeys(FAILING, "client")))
        req = w.requests()[0]
        w.resolve_all()
        incident_before = database.get_all_active_cmping_incidents()
        downs_before = w.open_downs()
        with Counter() as c:
            w.answer(req, {})                     # all "up", after the deadline
        self.assertEqual(database.get_all_active_cmping_incidents(), incident_before)
        self.assertEqual(w.open_downs(), downs_before)
        self.assertTrue(all(not w.status(h) for h in FAILING))
        rows = w.rows()
        self.assertEqual({h: r["streak"] for h, r in rows.items()}, dict.fromkeys(FAILING, 1))
        self.assertLessEqual(c.writes, 2)         # one batch (+ the source bookkeeping), not one per relay
        # a duplicate of the late answer counts nothing more
        w.answer(req, {})
        self.assertEqual({h: r["streak"] for h, r in w.rows().items()}, dict.fromkeys(FAILING, 1))


# --------------------------------------------------------------------------
# 8. /cmpinglist
# --------------------------------------------------------------------------


class TestScale8List(ScaleBase):
    def setUp(self):
        super().setUp()
        rows = [{"host": h, "kind": "cmping", "state": "unreachable", "since": int(time.time()) - 3600,
                 "checked_at": int(time.time()) - 60, "source": "Node-DE",
                 "detail": json.dumps({"verdict": "up", "voters": 5, "regions": [["Node-DE", "down", None, "Timeout"],
                                                                                  ["Node-RU", "up", 41, None]],
                                       "checks": ["imaps993"], "node": "Node-DE"})} for h in FAILING]
        self.rows = rows

    def run_list(self, verdict_on, with_rows):
        w = World(n=N, sources=1, verdict_on=verdict_on)
        self.addCleanup(w.close)
        if with_rows:
            database.set_cmping_verdicts_many(self.rows)
        event = MagicMock()
        event.msg = msg_from(5, "/cmpinglist")
        event.payload = ""
        with patch("dc_helpers.command_on_cooldown", return_value=False), patch("relaygeo.flag", return_value=""), \
                patch("relaygeo.whitelisted_many", return_value=set()), patch("relaygeo.country", return_value=None), \
                Counter() as c:
            cmping_commands.cmpinglist_command(w.bot, 1, event)
        return c, w.sends.sent[-1][1]

    def test_list_costs_one_more_query_than_before(self):
        base, base_text = self.run_list(verdict_on=False, with_rows=True)   # flag off: today's command
        now, text = self.run_list(verdict_on=True, with_rows=True)
        self.assertEqual(text.count("unreachable from this node"), 30)
        self.assertEqual(base_text.count("unreachable from this node"), 0)
        self.assertLessEqual(now.reads, base.reads + 1, f"reads {now.reads} vs {base.reads}")
        self.assertEqual(now.writes, base.writes)

    def test_status_command_one_more_query(self):
        def run(verdict_on):
            w = World(n=N, sources=1, verdict_on=verdict_on)
            self.addCleanup(w.close)
            database.set_cmping_verdicts_many(self.rows)
            event = MagicMock()
            event.msg = msg_from(5, "/cmpingstatus")
            with Counter() as c:
                cmping_commands.cmpingstatus_command(w.bot, 1, event)
            return c, w.sends.sent[-1][1]

        base, _ = run(False)
        now, text = run(True)
        self.assertEqual(text.count("**Multi-Region Check:**"), 30)
        self.assertLessEqual(now.reads, base.reads + 1)

    def test_relays_block_one_more_query(self):
        import relay_notes
        domains = {relay(i) for i in range(N)}
        database.set_cmping_verdicts_many(self.rows)
        with Counter() as c:
            found = relay_notes.unreachable_domains(domains)
        self.assertEqual(len(found), 30)
        self.assertEqual((c.reads, c.writes), (1, 0))

    def test_naive_read_per_relay_is_caught(self):
        base, _ = self.run_list(verdict_on=False, with_rows=True)
        real_suffix = verdict.format_list_suffix

        def naive_suffix(row, now=None):
            database.get_cmping_verdicts()   # a read for every unreachable relay
            return real_suffix(row, now)

        with patch("verdict.format_list_suffix", naive_suffix):
            now, _ = self.run_list(verdict_on=True, with_rows=True)
        self.assertGreater(now.reads, base.reads + 1)  # the bound of test_list_costs_one_more_query would fail


# --------------------------------------------------------------------------
# 9. answers that are dropped, at scale (the cases themselves are in test_verdict.TestDroppedAnswers)
# --------------------------------------------------------------------------


class TestScale9Dropped(ScaleBase):
    sources = 2

    def test_a_dropped_answer_leaves_every_relay_on_todays_path(self):
        w = self.w
        w.cycle(outcomes(dict.fromkeys(FAILING, "client")))
        reqs = w.requests()
        cases = [
            lambda r: w.answer(r, {}, chat=reqs[1]["_chat"] if r is reqs[0] else reqs[0]["_chat"]),   # wrong chat
            lambda r: w.answer(dict(r, req_id="f" * 24), {}),                                          # req_id mismatch
            lambda r: w.answer(r, {FAILING[0]: {"host": "other.example.org"}}),                        # host mismatch
        ]
        for case in cases:
            for r in reqs:
                case(r)
        w.resolve_all()
        self.assertFalse(any(w.status(h) for h in FAILING))
        self.assertEqual(w.rows(), {})


if __name__ == "__main__":
    unittest.main()
