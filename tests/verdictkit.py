"""Test kit for the Uptime verdicts: a monitor world with N relays, a fake Uptime source and counters.

Used by tests/test_verdict*.py and scripts/measure_verdict.py. Hosts are example.org names only.
"""
import contextlib
import json
import os
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

SOURCE_FP = "A1" * 20            # a source key (40 hex)
SOURCE2_FP = "B2" * 20
SOURCE_CHAT = 501
SOURCE2_CHAT = 502
REPORT_CHAT = 77


def relay(i: int) -> str:
    return f"relay{i:03d}.example.org"


class CountingSends:
    """Counts what the outbox job sends: (chat_id, text) of every send_now."""

    def __init__(self):
        self.sent = []

    def requests(self):
        return [(c, t) for c, t in self.sent if "[UPTIME_SRC_VERDICT_REQ]" in t]


class Counter:
    """Database connections (reads, writes) and calls of a patched function, for the block."""

    def __init__(self):
        self.reads = 0
        self.writes = 0
        self.calls = {}

    def __enter__(self):
        import database
        self.db = database
        real_connect, real_writer = database._connect, database._writer_transaction
        self._orig = (real_connect, real_writer)

        def connect(*a, **kw):
            self.reads += 1
            return real_connect(*a, **kw)

        @contextlib.contextmanager
        def writer():
            self.writes += 1
            with real_writer() as conn:
                yield conn

        database._connect = connect
        database._writer_transaction = writer
        return self

    def __exit__(self, *exc):
        self.db._connect, self.db._writer_transaction = self._orig

    @property
    def total(self):
        return self.reads + self.writes


def msg_from(chat_id, text, from_id=9, encrypted=True, is_info=False):
    return SimpleNamespace(id=1, chat_id=chat_id, from_id=from_id, text=text, show_padlock=encrypted,
                           is_info=is_info, quote=None)


def response_frame(req, results, status="ok", node="Node-DE", **extra):
    import verdict
    payload = {"v": 1, "req_id": req["req_id"], "ts": int(time.time()), "status": status,
               "node_name": node, "version": "3.3.0", "caps": ["verdict1"], "results": results}
    payload.update(extra)
    return verdict.frame("VERDICT_RESP", payload)


def result(host, verdict_="up", voters=5, regions=None):
    regions = regions if regions is not None else [["Node-DE", "down", None, "Timeout"], ["Node-RU", "up", 41, None],
                                                   ["Node-US", "up", 90, None], ["Node-NL", "up", 35, None],
                                                   ["Node-SG", "up", 120, None]]
    # regions live inside each check only (the design's example); never at host level
    return {"host": host, "verdict": verdict_, "basis": "monitor", "voters": voters, "age": 41,
            "checks": [{"id": "imaps993", "verdict": verdict_, "basis": "monitor", "age": 41, "regions": regions}]}


class World:
    """A temporary database, N relays (the first is the bot's own transport), patched sends and a fake
    Uptime that answers requests through verdict.on_message like the real thing would."""

    def __init__(self, n=4, verdict_on=True, sources=1, report_chat=True):
        import config
        import database
        import dc_helpers
        import state
        import verdict
        self.n = n
        self.servers = [relay(i) for i in range(n)]
        self.tmp = tempfile.TemporaryDirectory(prefix="verdictkit_")
        database.close_db()
        self._old_db_path = database.DB_PATH
        database.DB_PATH = os.path.join(self.tmp.name, "bouncer.db")
        database.init_db()
        self.sends = CountingSends()
        self.tickets = []
        self.spawned = []
        self.stack = contextlib.ExitStack()
        enter = self.stack.enter_context
        enter(patch("config.VERDICT_ENABLED", verdict_on))
        enter(patch("dc_helpers._get_bot_domains", side_effect=lambda b, a: [self.servers[0]]))
        enter(patch("dc_helpers._send_now", side_effect=self._send_now))
        enter(patch("dc_helpers._send", side_effect=self._send))
        self.fingerprints = {9: SOURCE_FP, 10: SOURCE2_FP}
        enter(patch("dc_helpers._get_contact_fingerprint", side_effect=lambda bot, accid, cid, contact=None: self.fingerprints.get(cid)))
        verdict.reset_state()
        # no real network in tests: the local reachability gate says "not reachable from here" unless a test decides otherwise
        self.probed = []
        self.probe_results = {}
        enter(patch("verdict.probe_host", side_effect=self._probe))
        enter(patch("verdict.SPAWN", side_effect=lambda fn, name: self.spawned.append((fn, name))))
        real_arm = verdict.arm

        def arm(ticket, backend, errors=None):
            self.tickets.append(ticket)
            return real_arm(ticket, backend, errors)

        enter(patch("verdict.arm", side_effect=arm))
        for key in ("_cmping_server_status", "_cmping_server_errors", "_cmping_last_results",
                    "_cmping_incident_last_edit_state"):
            getattr(state, key).clear()
        state._cmping_monitor_index = 0
        state._cmping_monitor_running = False
        state._cmcall_monitor_index = 0
        state._cmcall_monitor_running = False
        self.state = state
        self.bot = MagicMock()
        self.config, self.database, self.verdict = config, database, verdict
        for s in self.servers[1:]:
            database.add_cmping_monitor(s)
        if report_chat:
            database.add_cmping_report_chat(REPORT_CHAT)
        if sources >= 1:
            self.bind(SOURCE_FP, SOURCE_CHAT, "Uptime A")
        if sources >= 2:
            self.bind(SOURCE2_FP, SOURCE2_CHAT, "Uptime B")

    def close(self):
        self.stack.close()
        self.database.close_db()
        self.database.DB_PATH = self._old_db_path
        self.tmp.cleanup()
        self.verdict.reset_state()

    def _probe(self, host):
        self.probed.append(host)
        return self.probe_results.get(host, (True, "connection timed out"))

    # -- sends ---------------------------------------------------------------

    def _send_now(self, bot, accid, chat_id, msg_data):
        self.sends.sent.append((chat_id, getattr(msg_data, "text", "")))
        return len(self.sends.sent)

    def _send(self, bot, accid, chat_id, text, *a, **kw):
        self.sends.sent.append((chat_id, text))
        return len(self.sends.sent)

    # -- sources -------------------------------------------------------------

    def bind(self, fp, chat_id, name, caps=("verdict1", "crosscheck")):
        db = self.database
        db.add_uptime_source(fp, "", name, chat_id)
        db.bind_uptime_source(fp, json.dumps(list(caps)), "3.3.0", name)
        with self.verdict._lock:
            self.verdict._chats[chat_id] = fp

    def requests(self):
        out = []
        for chat, text in self.sends.requests():
            kind, body = self.verdict.extract_frame(text, 10 ** 6)
            out.append(dict(json.loads(body), _chat=chat))
        return out

    def answer(self, req, verdicts, from_id=None, chat=None, **kw):
        """Deliver a VERDICT_RESP for `req` as the source that got it. verdicts: {host: verdict or dict}."""
        results = []
        for host in req["hosts"]:
            v = verdicts.get(host, "up")
            results.append(v if isinstance(v, dict) else result(host, v))
        chat = chat if chat is not None else req["_chat"]
        from_id = from_id if from_id is not None else (9 if chat == SOURCE_CHAT else 10)
        text = response_frame(req, results, **kw)
        return self.verdict.on_message(self.bot, 1, msg_from(chat, text, from_id=from_id))

    # -- cycles --------------------------------------------------------------

    def cycle(self, outcomes, source_index=0):
        """One cmping cycle. outcomes(src, dst) -> (fwd, bwd, client_path) or a dict {dst: kind} with kind
        'ok' / 'client' (client-path failure) / 'loss' (delivery loss)."""
        import cmping
        self.state._cmping_monitor_index = source_index
        self.state._cmping_monitor_running = False
        self.verdict._last_sent.clear()
        self.sends.sent.clear()
        self.tickets.clear()
        fn = outcomes if callable(outcomes) else (lambda src, dst: pair(outcomes.get(dst, "ok")))
        with patch("cmping._run_monitor_pair", side_effect=lambda path, src, dst: fn(src, dst)), \
                patch("cmping.time.sleep"):
            cmping._cmping_monitor_cycle(self.bot, 1, "cmping")

    def resolve_all(self):
        for t in list(self.tickets):
            self.verdict.resolve(t)

    def status(self, host):
        return self.state._cmping_server_status.get(host)

    def open_downs(self):
        return {s: bool(self.database.get_open_cmping_downtimes([s])) for s in self.servers}

    def rows(self):
        return {r["host"]: r for r in self.database.get_cmping_verdicts() if r["kind"] == "cmping"}


def pair(kind: str):
    """(fwd, bwd, client_path) for a pair outcome."""
    now = time.time()
    if kind == "ok":
        r = {"success": True, "avg": 900.0, "checked_at": now}
        return dict(r), dict(r), False
    if kind in ("client", "client_src"):
        # where the failure points, as _run_monitor_pair decides it: "dst" (the target cannot connect) or "src"
        r = {"success": False, "error": "x.example.org not online after 45s", "checked_at": now}
        return dict(r), dict(r), "dst" if kind == "client" else "src"
    if kind == "loss":
        r = {"success": False, "error": "1 of 1 pings lost", "checked_at": now}
        return dict(r), dict(r), False
    raise ValueError(kind)
