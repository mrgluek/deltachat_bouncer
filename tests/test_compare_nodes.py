import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest

TMP = tempfile.mkdtemp(prefix="cmpnodes_")
os.environ["DB_PATH"] = os.path.join(TMP, "unused.db")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, ROOT)

import compare_nodes as cn  # noqa: E402
import database  # noqa: E402

T0 = 1_800_000_000 - (1_800_000_000 % 3600)  # an hour boundary
H = 3600
RELAYS = ["r1.example", "r2.example", "r3.example", "r4.example"]


def make_db(name):
    """A database with the bot's real schema (database.init_db), as a self-contained file."""
    path = os.path.join(TMP, name)
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(path + suffix):
            os.remove(path + suffix)
    database.close_db()
    database.DB_PATH = path
    database.init_db()
    database.close_db()
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    return path


def put(path, history=(), results=(), events=(), call_results=(), call_events=()):
    conn = sqlite3.connect(path)
    for src, dst, ts in history:
        conn.execute("INSERT INTO cmping_history (src, dst, avg, checked_at) VALUES (?,?,1.0,?)", (src, dst, ts))
    for src, dst, ok, ts in results:
        conn.execute("INSERT OR REPLACE INTO cmping_results (src, dst, success, error, avg, checked_at) "
                     "VALUES (?,?,?,?,1.0,?)", (src, dst, ok, "" if ok else "secret error text", ts))
    for server, down, up in events:
        conn.execute("INSERT INTO cmping_downtime_events (server, went_down_at, went_up_at) VALUES (?,?,?)",
                     (server, down, up))
    for src, dst, ok, ts in call_results:
        conn.execute("INSERT OR REPLACE INTO cmcall_results (src, dst, success, checked_at) VALUES (?,?,?,?)",
                     (src, dst, ok, ts))
    for server, kind, start, end in call_events:
        conn.execute("INSERT INTO cmcall_events (server, kind, started_at, ended_at) VALUES (?,?,?,?)",
                     (server, kind, start, end))
    conn.commit()
    conn.close()


def cycle(hour, relays=RELAYS, skip=()):
    """Successful pairs among `relays` in one hour (history rows), skipping relays in `skip`."""
    ts = T0 + hour * H + 60
    live = [r for r in relays if r not in skip]
    return [(live[i], live[(i + 1) % len(live)], ts + i) for i in range(len(live))]


def history(hours, skip_by_hour=None):
    rows = []
    for h in hours:
        rows += cycle(h, skip=(skip_by_hour or {}).get(h, ()))
    return rows


def run(a_files, b_files):
    return cn.build_report({"a": a_files, "b": b_files})


class CompareNodesTest(unittest.TestCase):
    def pair(self, report, kind="cmping"):
        return report["kinds"][kind]["pairs"][0]

    def test_identical_nodes_no_divergence(self):
        a = make_db("a.db"); b = make_db("b.db")
        put(a, history=history(range(6))); put(b, history=history(range(6)))
        p = self.pair(run([a], [b]))
        self.assertGreater(p["tested"], 0)
        self.assertEqual(p["divergent"], 0)
        self.assertEqual(p["summary"]["days_covered"], 1 if (T0 // 86400 == (T0 + 6 * H) // 86400) else 2)

    def test_real_divergence_consecutive_buckets_and_direction(self):
        a = make_db("a.db"); b = make_db("b.db")
        # r3 is not reached by node a for hours 2-4 (no success on a), b keeps seeing it
        put(a, history=history(range(8), {2: ("r3.example",), 3: ("r3.example",), 4: ("r3.example",)}),
            events=[("r3.example", T0 + 2 * H + 100, T0 + 4 * H + 500)])
        put(b, history=history(range(8)))
        p = self.pair(run([a], [b]))
        rr = p["relays"]["r3.example"]
        self.assertEqual(rr["a_down"], 3)
        self.assertEqual(rr["b_down"], 0)
        self.assertEqual(rr["real"], 3)
        self.assertEqual(rr["noise"], 0)
        self.assertEqual(p["real"], 3)
        self.assertTrue(any(e["real"] and e["direction"] == "a_down" for e in p["episodes"]))

    def test_single_bucket_failure_is_noise(self):
        a = make_db("a.db"); b = make_db("b.db")
        put(a, history=history(range(6), {3: ("r2.example",)}),
            events=[("r2.example", T0 + 3 * H + 100, T0 + 3 * H + 1500)])  # 20 min, one bucket
        put(b, history=history(range(6)))
        p = self.pair(run([a], [b]))
        self.assertEqual(p["divergent"], 1)
        self.assertEqual(p["noise"], 1)
        self.assertEqual(p["real"], 0)

    def test_long_event_in_one_bucket_is_real(self):
        a = make_db("a.db"); b = make_db("b.db")
        # event of 1 h 10 min starting at the end of hour 2; ok evidence missing in hour 3 only
        put(a, history=history(range(6), {3: ("r2.example",)}),
            events=[("r2.example", T0 + 3 * H, T0 + 4 * H + 600)])
        put(b, history=history(range(6)))
        p = self.pair(run([a], [b]))
        self.assertEqual(p["relays"]["r2.example"]["real"], 1)

    def test_b_only_down_direction(self):
        a = make_db("a.db"); b = make_db("b.db")
        put(a, history=history(range(6)))
        put(b, history=history(range(6), {1: ("r4.example",), 2: ("r4.example",)}),
            events=[("r4.example", T0 + 1 * H + 10, T0 + 2 * H + 3000)])
        p = self.pair(run([a], [b]))
        rr = p["relays"]["r4.example"]
        self.assertEqual((rr["a_down"], rr["b_down"], rr["real"]), (0, 2, 2))

    def test_merge_and_dedupe_across_copies(self):
        a1 = make_db("a1.db"); a2 = make_db("a2.db"); b = make_db("b.db")
        rows = history(range(6))
        put(a1, history=rows[: len(rows) // 2 + 3])
        put(a2, history=rows[len(rows) // 2 - 3:])  # overlaps a1: the overlap must not double count
        put(b, history=rows)
        merged, _ = cn.load_node([a1, a2], [])
        full, _ = cn.load_node([b], [])
        self.assertEqual(merged["cmping"].ok, full["cmping"].ok)
        self.assertEqual(self.pair(run([a1, a2], [b]))["divergent"], 0)

    def test_open_event_closed_by_later_copy(self):
        a1 = make_db("a1.db"); a2 = make_db("a2.db")
        put(a1, history=history(range(3)), events=[("r1.example", T0 + 100, None)])
        put(a2, history=history(range(3, 6)), events=[("r1.example", T0 + 100, T0 + 3 * H)])
        d, _ = cn.load_node([a1, a2], [])
        self.assertEqual(d["cmping"].events[("r1.example", "down", T0 + 100)], T0 + 3 * H)

    def test_one_node_only_relays(self):
        a = make_db("a.db"); b = make_db("b.db")
        put(a, history=history(range(4), ), events=[])
        put(b, history=[(s, d, t) for s, d, t in history(range(4)) if "r4.example" not in (s, d)]
            + [("r1.example", "extra.example", T0 + 70)])
        p = self.pair(run([a], [b]))
        self.assertIn("r4.example", p["only_a"])
        self.assertIn("extra.example", p["only_b"])
        self.assertEqual(p["common"], 3)

    def test_no_cycle_hours_excluded(self):
        a = make_db("a.db"); b = make_db("b.db")
        put(a, history=history([0, 1, 2, 3, 4]))
        put(b, history=history([0, 1, 4]))  # b offline in hours 2 and 3
        p = self.pair(run([a], [b]))
        self.assertEqual(p["excluded_no_cycle"], 2)
        self.assertEqual(p["divergent"], 0)

    def test_own_network_suspect_hours_excluded(self):
        a = make_db("a.db"); b = make_db("b.db")
        ev = [(r, T0 + 2 * H + 10, T0 + 2 * H + 3000) for r in RELAYS[:3]]  # 3 of 4 down on a in hour 2
        put(a, history=history([0, 1, 2, 3], {2: tuple(RELAYS[:3])}) + [("r4.example", "r4.example", T0 + 2 * H + 5)][:0],
            events=ev)
        put(b, history=history([0, 1, 2, 3]))
        p = self.pair(run([a], [b]))
        self.assertEqual(p["excluded_suspect"], 1)
        self.assertEqual(p["divergent"], 0)

    def test_failures_blamed_on_source_are_dropped(self):
        a = make_db("a.db"); b = make_db("b.db")
        ts = T0 + 2 * H + 30
        # on a, source r1 fails with all its targets in hour 2: that is r1's fault, not the targets'
        put(a, history=history([0, 1, 3, 4]),
            results=[("r1.example", "r2.example", 0, ts), ("r1.example", "r3.example", 0, ts + 1),
                     ("r1.example", "r4.example", 0, ts + 2)])
        put(b, history=history(range(5)))
        p = self.pair(run([a], [b]))
        self.assertEqual(p["blamed_a"], 3)
        self.assertEqual(p["divergent"], 0)

    def test_single_failed_pair_counts_as_down_noise(self):
        a = make_db("a.db"); b = make_db("b.db")
        put(a, history=history(range(5), {2: ("r3.example",)}),
            results=[("r1.example", "r3.example", 0, T0 + 2 * H + 30)])
        put(b, history=history(range(5)))
        p = self.pair(run([a], [b]))
        self.assertEqual(p["relays"]["r3.example"]["noise"], 1)

    def test_cmcall_divergence(self):
        # cmcall_results keeps the latest row per pair, so history comes from several copies (one per cycle here)
        a_files, b_files = [], []
        for h in range(5):
            res = [(RELAYS[i], RELAYS[(i + 1) % 4], 1, T0 + h * H + 30 + i) for i in range(4)]
            a, b = make_db(f"ca{h}.db"), make_db(f"cb{h}.db")
            put(b, call_results=res)
            put(a, call_results=[x for x in res if not (h in (2, 3) and "r2.example" in x[:2])],
                call_events=[("r2.example", "down", T0 + 2 * H + 5, T0 + 3 * H + 3000)] if h == 3 else [])
            a_files.append(a); b_files.append(b)
        p = self.pair(run(a_files, b_files), "cmcall")
        self.assertEqual(p["relays"]["r2.example"]["a_down"], 2)
        self.assertEqual(p["relays"]["r2.example"]["real"], 2)

    def test_degraded_call_events_ignored(self):
        a = make_db("a.db")
        put(a, call_results=[("r1.example", "r2.example", 1, T0 + 30)],
            call_events=[("r1.example", "degraded", T0, T0 + H)])
        d, _ = cn.load_node([a], [])
        states, ev, _, _ = cn.node_buckets(d["cmcall"])
        self.assertEqual(ev, {})

    def test_readonly_open_rejects_writes(self):
        a = make_db("a.db")
        conn = cn.open_readonly(a)
        with self.assertRaises(sqlite3.OperationalError):
            conn.execute("INSERT INTO cmping_history (src, dst, avg, checked_at) VALUES ('x','y',1,1)")
        conn.close()
        c = sqlite3.connect(a)
        self.assertEqual(c.execute("SELECT count(*) FROM cmping_history").fetchone()[0], 0)
        c.close()

    def test_missing_tables_message(self):
        old = os.path.join(TMP, "old.db")
        if os.path.exists(old):
            os.remove(old)
        conn = sqlite3.connect(old)
        conn.execute("CREATE TABLE cmping_history (id INTEGER PRIMARY KEY, src TEXT, dst TEXT, avg REAL, checked_at REAL)")
        conn.execute("INSERT INTO cmping_history (src, dst, avg, checked_at) VALUES ('r1.example','r2.example',1,?)", (T0 + 5,))
        conn.commit(); conn.close()
        b = make_db("b.db")
        put(b, history=history(range(3)))
        report = run([old], [b])
        text = cn.render_text(report, 20)
        self.assertIn("cmping_downtime_events missing", text)
        self.assertIn("cmcall_events missing", text)
        self.assertIn("no cmcall data", text)

    def test_missing_column_message(self):
        odd = os.path.join(TMP, "odd.db")
        if os.path.exists(odd):
            os.remove(odd)
        conn = sqlite3.connect(odd)
        conn.execute("CREATE TABLE cmping_history (src TEXT, dst TEXT)")
        conn.commit(); conn.close()
        notes = []
        cn.load_node([odd], notes)
        self.assertTrue(any("lacks column" in n for n in notes))

    def test_empty_and_unreadable_inputs(self):
        a = make_db("a.db"); b = make_db("b.db")
        report = run([a], [b])
        self.assertIn("nothing to compare", cn.render_text(report, 20))
        bad = os.path.join(TMP, "notadb.db")
        with open(bad, "w") as f:
            f.write("this is not a database")
        notes = []
        d, read = cn.load_node([bad, os.path.join(TMP, "absent.db")], notes)
        self.assertEqual(read, 0)
        self.assertEqual(len(notes), 2)

    def test_one_node_only(self):
        a = make_db("a.db")
        put(a, history=history(range(3)))
        report = cn.build_report({"a": [a]})
        self.assertIn("only one node", cn.render_text(report, 20))

    def test_output_has_no_private_values(self):
        a = make_db("a.db"); b = make_db("b.db")
        put(a, history=history(range(4)), results=[("r1.example", "r2.example", 0, T0 + 100)])
        put(b, history=history(range(4)))
        conn = sqlite3.connect(a)
        conn.execute("INSERT INTO config (key, value) VALUES ('admin_dc_email', 'owner@private.example')")
        conn.commit(); conn.close()
        report = run([a], [b])
        import json
        blob = json.dumps(report) + cn.render_text(report, 20)
        self.assertNotIn("secret error text", blob)
        self.assertNotIn("private.example", blob)

    def test_cli_json_and_text(self):
        a = make_db("a.db"); b = make_db("b.db")
        put(a, history=history(range(4))); put(b, history=history(range(4)))
        script = os.path.join(ROOT, "scripts", "compare_nodes.py")
        spec_a, spec_b = f"a={a}", f"b={b}"
        out = subprocess.run([sys.executable, script, "--node", spec_a, "--node", spec_b],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("divergence rate", out)
        out = subprocess.run([sys.executable, script, "--json", "--node", spec_a, "--node", spec_b],
                             capture_output=True, text=True, check=True).stdout
        import json
        self.assertIn("cmping", json.loads(out)["kinds"])


if __name__ == "__main__":
    unittest.main()
