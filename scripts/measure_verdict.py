"""Measure a failing monitor cycle and /cmpinglist on generated data: 150 relays, 30 of them failing in the
client path (cmping's setup_error). Prints CPU time and counted database reads / writes and sends.

Runs on v2.58.2 (before: every failing relay is marked down) and on the verdicts version (after: the 30
relays are deferred, asked about in one request and resolved from the answer), so the numbers are comparable:

    python scripts/measure_verdict.py            # in a checkout of either version
"""
import contextlib
import json
import os
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

TMP = tempfile.TemporaryDirectory(prefix="measure_verdict_")
os.environ["DB_PATH"] = os.path.join(TMP.name, "bouncer.db")
os.environ["DC_DB_DIR"] = TMP.name
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cmping  # noqa: E402
import cmping_commands  # noqa: E402
import config  # noqa: E402
import database  # noqa: E402
import dc_helpers  # noqa: E402
import state  # noqa: E402

try:
    import verdict
except ImportError:
    verdict = None

N, FAIL = 150, 30
PROBES, BATCHES = [], []
RELAYS = [f"relay{i:03d}.example.org" for i in range(N)]
FAILING = RELAYS[1:FAIL + 1]
SRC_FP, SRC_CHAT = "A1" * 20, 501


class Count:
    def __enter__(self):
        self.reads = self.writes = 0
        self._orig = database._connect, database._writer_transaction
        real_connect, real_writer = self._orig

        def connect(*a, **k):
            self.reads += 1
            return real_connect(*a, **k)

        @contextlib.contextmanager
        def writer():
            self.writes += 1
            with real_writer() as conn:
                yield conn

        database._connect, database._writer_transaction = connect, writer
        self.cpu0 = time.process_time()
        return self

    def __exit__(self, *exc):
        self.cpu = time.process_time() - self.cpu0
        database._connect, database._writer_transaction = self._orig


def pair(ok, client=False):
    now = time.time()
    r = {"success": True, "avg": 900.0, "checked_at": now} if ok else \
        {"success": False, "error": "x.example.org not online after 45s", "checked_at": now}
    return (dict(r), dict(r), "dst" if client else None) if verdict else (dict(r), dict(r))


def setup(verdict_on):
    database.close_db()
    database.DB_PATH = os.path.join(TMP.name, f"b{time.time_ns()}.db")
    database.init_db()
    for s in RELAYS[1:]:
        database.add_cmping_monitor(s)
    database.add_cmping_report_chat(77)
    for key in ("_cmping_server_status", "_cmping_server_errors", "_cmping_last_results", "_cmping_incident_last_edit_state"):
        getattr(state, key).clear()
    state._cmping_monitor_index = 0
    state._cmping_monitor_running = False
    sent = []
    patches = [patch("dc_helpers._get_bot_domains", return_value=[RELAYS[0]]),
               patch("dc_helpers._send_now", side_effect=lambda b, a, c, m: sent.append((c, getattr(m, "text", ""))) or len(sent)),
               patch("cmping.time.sleep")]
    if verdict:
        verdict.reset_state()
        patches.append(patch("config.VERDICT_ENABLED", verdict_on))
        patches.append(patch("verdict.SPAWN", side_effect=lambda fn, name: None))
        patches.append(patch("dc_helpers._get_contact_fingerprint", return_value=SRC_FP))
        # the local reachability gate with a fake probe (20 ms each, no network): count and wall time of the batch
        PROBES.clear()
        real_batch = verdict.probe_suspects

        def fake_probe(host):
            threading.Event().wait(0.02)
            PROBES.append(host)
            return True, "connection timed out"

        def timed_batch(hosts):
            t0 = time.perf_counter()
            out = real_batch(hosts)
            BATCHES.append((len(hosts), time.perf_counter() - t0))
            return out

        BATCHES.clear()
        patches.append(patch("verdict.probe_host", side_effect=fake_probe))
        patches.append(patch("verdict.probe_suspects", side_effect=timed_batch))
        database.add_uptime_source(SRC_FP, "", "Uptime", SRC_CHAT)
        database.bind_uptime_source(SRC_FP, json.dumps(["verdict1"]), "3.3.0", "Uptime")
        verdict._chats[SRC_CHAT] = SRC_FP
    for p in patches:
        p.start()
    return sent, patches


def digest():
    status = {h: state._cmping_server_status.get(h) for h in RELAYS}
    downs = sorted(h for h in RELAYS if database.get_open_cmping_downtimes([h]))
    return f"healthy={sum(1 for v in status.values() if v)} down_events={len(downs)}"


def failing_cycle(label, verdict_on, answer="up"):
    sent, patches = setup(verdict_on)
    bot = MagicMock()
    pair_fn = lambda path, src, dst: pair(dst not in FAILING, client=dst in FAILING)  # noqa: E731
    tickets = []
    if verdict and verdict_on:
        real_arm = verdict.arm
        patches.append(patch("verdict.arm", side_effect=lambda t, b, e=None: (tickets.append(t), real_arm(t, b, e))[1]))
        patches[-1].start()
    with patch("cmping._run_monitor_pair", side_effect=pair_fn):
        with Count() as cyc:
            cmping._cmping_monitor_cycle(bot, 1, "cmping")
    cyc_sends = len(sent)
    out = f"{label}: cycle cpu={cyc.cpu * 1000:.0f} ms reads={cyc.reads} writes={cyc.writes} sends={cyc_sends}"
    if verdict and verdict_on:
        out += (f"\n{' ' * len(label)}  local probe: {len(PROBES)} hosts in {len(BATCHES)} batch, wall "
                f"{sum(w for _n, w in BATCHES) * 1000:.0f} ms (fake probe 20 ms each, 10 workers)")
    if tickets:
        t = tickets[0]
        req = json.loads(verdict.extract_frame(sent[0][1], 10 ** 6)[1])
        results = [{"host": h, "verdict": answer, "basis": "monitor", "voters": 5, "age": 40,
                    "checks": [{"id": "imaps993", "verdict": answer,
                                "regions": [["Node-DE", "down", None, "Timeout"], ["Node-RU", "up", 41, None]]}]}
                   for h in req["hosts"]]
        text = verdict.frame("VERDICT_RESP", {"v": 1, "req_id": req["req_id"], "ts": int(time.time()), "status": "ok",
                                              "node_name": "Node-DE", "version": "3.3.0", "caps": ["verdict1"], "results": results})
        msg = SimpleNamespace(id=1, chat_id=SRC_CHAT, from_id=9, text=text, show_padlock=True, is_info=False)
        with Count() as ans:
            verdict.on_message(bot, 1, msg)
        with Count() as res:
            verdict.resolve(t)
        out += (f"\n{' ' * len(label)}  answer cpu={ans.cpu * 1000:.0f} ms reads={ans.reads} writes={ans.writes}"
                f"\n{' ' * len(label)}  resolve cpu={res.cpu * 1000:.0f} ms reads={res.reads} writes={res.writes}"
                f"  (total cpu={(cyc.cpu + ans.cpu + res.cpu) * 1000:.0f} ms reads={cyc.reads + ans.reads + res.reads}"
                f" writes={cyc.writes + ans.writes + res.writes} sends={cyc_sends})")
    print(out)
    print(f"{' ' * len(label)}  state: {digest()}")
    for p in reversed(patches):
        p.stop()
    return bot


def cmpinglist(label, with_rows):
    sent, patches = setup(bool(with_rows))
    if with_rows and verdict:
        now = int(time.time())
        database.set_cmping_verdicts_many([
            {"host": h, "kind": "cmping", "state": "unreachable", "since": now - 3600, "checked_at": now - 60,
             "source": "Node-DE", "detail": json.dumps({"verdict": "up", "voters": 5, "node": "Node-DE", "checks": ["imaps993"],
                                                       "regions": [["Node-DE", "down", None, "Timeout"], ["Node-RU", "up", 41, None]]})}
            for h in FAILING])
    event = SimpleNamespace(msg=SimpleNamespace(id=1, chat_id=5, from_id=2, text="/cmpinglist"), payload="")
    with patch("dc_helpers.command_on_cooldown", return_value=False), patch("relaygeo.flag", return_value=""), \
            patch("relaygeo.whitelisted_many", return_value=set()), patch("relaygeo.country", return_value=None):
        with Count() as c:
            cmping_commands.cmpinglist_command(MagicMock(), 1, event)
    text = sent[-1][1]
    print(f"{label}: cpu={c.cpu * 1000:.0f} ms reads={c.reads} writes={c.writes} sends={len(sent)} "
          f"unreachable lines={text.count('unreachable from this node')}")
    for p in reversed(patches):
        p.stop()


if __name__ == "__main__":
    print(f"version {config.VERSION}, {N} relays, {FAIL} failing in the client path")
    failing_cycle("failing cycle, verdicts off", False)
    if verdict:
        failing_cycle("failing cycle, on, answer up   ", True, "up")
        failing_cycle("failing cycle, on, answer down ", True, "down")
    cmpinglist("/cmpinglist, no unreachable relays", False)
    if verdict:
        cmpinglist("/cmpinglist, 30 unreachable      ", True)
