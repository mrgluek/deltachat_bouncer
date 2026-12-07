#!/usr/bin/env python3
"""Compare what two (or more) Bouncer nodes saw of the same relays, from copies of their databases.

Read-only, standard library only. Prints relay names and counts, nothing else: no chat ids, no user addresses, no
error texts, no tokens (those columns are never read).

Usage:
    compare_nodes.py --node de2=a1.db,a2.db --node home=b1.db,b2.db [--json] [--top 20]

Each node may have several copies; they are merged by timestamp and de-duplicated, because one copy holds only
about 2-3 days of cmping_history (capped at 5000 rows).

Unit: relay x node x 1 h bucket (UTC).
  ok        at least one successful pair in the bucket (cmping_history, or a successful cmping/cmcall result)
  down      a downtime event (cmping_downtime_events / cmcall_events kind=down) overlaps the bucket, or a failed
            pair was recorded and no success (failures blamed on the cycle source are dropped)
  mixed     an event overlaps and there was also a success (recovery inside the hour); not used for divergence
  untested  nothing seen
Excluded from the comparison: relays not watched by both nodes; buckets where either node ran no cycle (no data at
all in that hour); buckets where either node had 50% or more of its relays down (its own network).
Divergence: one node down, the other ok. Real: the same direction for 2 or more consecutive buckets, or the down
node has a downtime event of 1 h or more overlapping it. Everything else is noise.

Limits you should know: cmping_history keeps successes only and cmping_results/cmcall_results keep the latest row
per pair, so failures are seen through events and through the results rows present in each copy. More copies (one
per day) give more coverage.

Taking a daily copy of the HOME node's database by hand (Home Assistant add-on):
  1. Open the "Terminal & SSH" add-on (or SSH to the Home Assistant host). The add-on's data lives in the
     container's /data (bouncer.db); on the host it is /mnt/data/supervisor/addons/data/<id>_deltachat_bouncer/
     (find it with: ls -d /mnt/data/supervisor/addons/data/*bouncer*).
  2. Make a consistent copy with SQLite, never with cp of a live database:
         sqlite3 <data-dir>/bouncer.db ".backup '/share/bouncer-YYYY-MM-DD.db'"
     (the Samba "share" folder is reachable from your computer; if the sqlite3 command is missing, stop the add-on
     for a minute and copy bouncer.db with its -wal and -shm files together).
  3. Name each copy with the date it was taken (bouncer-2026-12-06.db), one per day for 7 days.
  4. Fetch the copies from the share (Samba or scp) into one local folder, and delete them from the share.
  5. Run: compare_nodes.py --node de2='de2-*.db' --node home='home-*.db'   (quoted; the script expands the
     pattern; copies are merged by timestamp and de-duplicated, so order and overlap do not matter).
"""

import argparse
import glob
import json
import sqlite3
import sys
import time

BUCKET = 3600
EVENT_REAL_SECONDS = 3600
SUSPECT_SHARE = 0.5
REAL_MIN_RUN = 2

KINDS = ("cmping", "cmcall")

# table -> required columns, per kind (older bot versions may lack tables or columns)
SCHEMA = {
    "cmping": {
        "cmping_history": ("src", "dst", "checked_at"),
        "cmping_results": ("src", "dst", "success", "checked_at"),
        "cmping_downtime_events": ("server", "went_down_at", "went_up_at"),
    },
    "cmcall": {
        "cmcall_results": ("src", "dst", "success", "checked_at"),
        "cmcall_events": ("server", "kind", "started_at", "ended_at"),
    },
}


# ---------------------------------------------------------------- reading

def open_readonly(path):
    """Open a database file read-only. Falls back to immutable=1 for a WAL copy whose -shm cannot be created."""
    uri = "file:" + path.replace("?", "%3f").replace("#", "%23") + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except sqlite3.OperationalError:
        conn.close()
        conn = sqlite3.connect(uri + "&immutable=1", uri=True)
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
    conn.execute("PRAGMA query_only = ON")
    return conn


def _columns(conn, table):
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


class KindData:
    """Merged observations of one node for one kind (cmping or cmcall)."""

    def __init__(self):
        self.ok = set()       # (relay, ts)
        self.fail = set()     # (src, dst, ts)
        self.events = {}      # (server, kind, start) -> end or None
        self.snapshots = []   # latest timestamp seen in each copy
        self.activity = set() # ts of any cycle activity
        self.relays = set()


def read_copy(path, notes):
    """Return {kind: KindData-like partial dict} for one copy; notes collects warnings."""
    out = {}
    try:
        conn = open_readonly(path)
    except sqlite3.Error as e:
        notes.append(f"{path}: cannot open read-only ({e}); skipped")
        return out
    try:
        for kind in KINDS:
            part = {"ok": set(), "fail": set(), "events": {}, "activity": set(), "relays": set(), "last": 0.0,
                    "tables": 0}
            for table, cols in SCHEMA[kind].items():
                try:
                    have = _columns(conn, table)
                except sqlite3.Error as e:
                    notes.append(f"{path}: cannot read {table} ({e})")
                    continue
                if not have:
                    notes.append(f"{path}: table {table} missing (older bot version?); {kind} data from it skipped")
                    continue
                missing = [c for c in cols if c not in have]
                if missing:
                    notes.append(f"{path}: table {table} lacks column(s) {', '.join(missing)}; skipped")
                    continue
                part["tables"] += 1
                _read_table(conn, kind, table, part)
            out[kind] = part
    finally:
        conn.close()
    return out


def _read_table(conn, kind, table, part):
    if table == "cmping_history":
        for src, dst, ts in conn.execute("SELECT src, dst, checked_at FROM cmping_history"):
            ts = _num(ts)
            if ts is None or not src or not dst:
                continue
            ts = int(ts)
            part["ok"].add((src, ts)); part["ok"].add((dst, ts))
            part["activity"].add(ts); part["relays"].update((src, dst)); part["last"] = max(part["last"], ts)
    elif table in ("cmping_results", "cmcall_results"):
        for src, dst, success, ts in conn.execute(f"SELECT src, dst, success, checked_at FROM {table}"):
            ts = _num(ts)
            if ts is None or not src or not dst:
                continue
            ts = int(ts)
            if success:
                part["ok"].add((src, ts)); part["ok"].add((dst, ts))
            else:
                part["fail"].add((src, dst, ts))
            part["activity"].add(ts); part["relays"].update((src, dst)); part["last"] = max(part["last"], ts)
    elif table == "cmping_downtime_events":
        for server, down, up in conn.execute("SELECT server, went_down_at, went_up_at FROM cmping_downtime_events"):
            down, up = _num(down), _num(up)
            if not server or down is None:
                continue
            _add_event(part, (server, "down", int(down)), None if up is None else int(up))
            part["relays"].add(server); part["last"] = max(part["last"], down, up or 0)
    elif table == "cmcall_events":
        for server, ekind, start, end in conn.execute("SELECT server, kind, started_at, ended_at FROM cmcall_events"):
            start, end = _num(start), _num(end)
            if not server or start is None:
                continue
            _add_event(part, (server, ekind or "down", int(start)), None if end is None else int(end))
            part["relays"].add(server); part["last"] = max(part["last"], start, end or 0)


def _add_event(part, key, end):
    old = part["events"].get(key, "absent")
    if old == "absent" or (old is None and end is not None) or (old is not None and end is not None and end > old):
        part["events"][key] = end


def load_node(paths, notes):
    """Merge all copies of one node. Returns ({kind: KindData}, copies_read)."""
    data = {k: KindData() for k in KINDS}
    read = 0
    for path in paths:
        parts = read_copy(path, notes)
        if not parts:
            continue
        read += 1
        for kind, part in parts.items():
            d = data[kind]
            d.ok |= part["ok"]; d.fail |= part["fail"]; d.activity |= part["activity"]; d.relays |= part["relays"]
            for key, end in part["events"].items():
                old = d.events.get(key, "absent")
                if old == "absent" or (old is None and end is not None) or (
                        old is not None and end is not None and end > old):
                    d.events[key] = end
            if part["tables"]:
                d.snapshots.append(part["last"])
    return data, read


# ---------------------------------------------------------------- analysis

def _bucket(ts):
    return int(ts // BUCKET)


def node_buckets(d):
    """Per-bucket facts of one node and kind.

    Returns (states, down_by_event, ran, suspect, relays) where states[(relay, b)] in ok/down/mixed.
    """
    snapshot = max(d.snapshots) if d.snapshots else 0
    ok = {}
    for relay, ts in d.ok:
        ok[(relay, _bucket(ts))] = True
    ran = {_bucket(ts) for ts in d.activity}

    # failures: drop those blamed on the cycle source (all pairs of that source in the bucket failed)
    by_src = {}
    for src, dst, ts in d.fail:
        by_src.setdefault((src, _bucket(ts)), []).append(dst)
    succeeded_src = {}
    for relay, ts in d.ok:
        succeeded_src[(relay, _bucket(ts))] = True
    fails = set()
    blamed = 0
    for (src, b), dsts in by_src.items():
        if len(dsts) >= 2 and not succeeded_src.get((src, b)):
            blamed += len(dsts)
            continue
        for dst in dsts:
            fails.add((dst, b))

    ev = {}  # (relay, bucket) -> longest overlapping event duration
    for (server, kind, start), end in d.events.items():
        if kind != "down":
            continue
        stop = end if end is not None else max(snapshot, start)
        dur = stop - start
        for b in range(_bucket(start), _bucket(stop) + 1):
            key = (server, b)
            ev[key] = max(ev.get(key, 0), dur)

    states = {}
    for key in set(ok) | set(fails) | set(ev):
        is_ok, is_down = key in ok, (key in ev or key in fails)
        states[key] = "mixed" if (is_ok and key in ev) else ("ok" if is_ok else "down")
    # a down state from a bare failure needs no event; remember event length for the real rule
    return states, ev, ran, blamed


def analyse(a_name, a, b_name, b):
    """Compare two nodes for one kind. a and b are KindData. Returns a dict."""
    sa, eva, rana, bl_a = node_buckets(a)
    sb, evb, ranb, bl_b = node_buckets(b)
    rel_a, rel_b = a.relays, b.relays
    common = rel_a & rel_b

    def down_share(states, relays, b_idx):
        if not relays:
            return 0.0
        n = sum(1 for r in relays if states.get((r, b_idx)) == "down")
        return n / len(relays)

    all_b = sorted(set(rana) | set(ranb))
    result = {"a": a_name, "b": b_name, "only_a": sorted(rel_a - rel_b), "only_b": sorted(rel_b - rel_a),
              "common": len(common), "blamed_a": bl_a, "blamed_b": bl_b,
              "excluded_no_cycle": 0, "excluded_suspect": 0, "tested": 0, "mixed": 0,
              "divergent": 0, "real": 0, "noise": 0, "days": {}, "relays": {}, "episodes": []}
    if not common or not all_b:
        return result

    lo, hi = min(all_b), max(all_b)
    per_relay_div = {}  # relay -> {direction: sorted list of buckets}
    elig_days = set()
    for idx in range(lo, hi + 1):
        if idx not in rana or idx not in ranb:
            result["excluded_no_cycle"] += 1
            continue
        if down_share(sa, rel_a, idx) >= SUSPECT_SHARE or down_share(sb, rel_b, idx) >= SUSPECT_SHARE:
            result["excluded_suspect"] += 1
            continue
        day = _day(idx)
        elig_days.add(day)
        dd = result["days"].setdefault(day, {"tested": 0, "divergent": 0, "real": 0, "noise": 0})
        for r in common:
            x, y = sa.get((r, idx)), sb.get((r, idx))
            if x is None or y is None:
                continue
            if x == "mixed" or y == "mixed":
                result["mixed"] += 1
                continue
            result["tested"] += 1
            dd["tested"] += 1
            if x != y:
                direction = "a_down" if x == "down" else "b_down"
                per_relay_div.setdefault(r, {}).setdefault(direction, []).append(idx)

    # classify runs of consecutive divergent buckets
    for r, dirs in per_relay_div.items():
        rr = result["relays"].setdefault(r, {"a_down": 0, "b_down": 0, "real": 0, "noise": 0, "tested": 0})
        for direction, idxs in dirs.items():
            idxs.sort()
            runs, cur = [], [idxs[0]]
            for i in idxs[1:]:
                if i == cur[-1] + 1:
                    cur.append(i)
                else:
                    runs.append(cur)
                    cur = [i]
            runs.append(cur)
            down_ev = eva if direction == "a_down" else evb
            for run in runs:
                long_event = any(down_ev.get((r, i), 0) >= EVENT_REAL_SECONDS for i in run)
                real = len(run) >= REAL_MIN_RUN or long_event
                for i in run:
                    rr[direction] += 1
                    rr["real" if real else "noise"] += 1
                    dd = result["days"][_day(i)]
                    dd["divergent"] += 1
                    dd["real" if real else "noise"] += 1
                    result["divergent"] += 1
                    result["real" if real else "noise"] += 1
                result["episodes"].append({
                    "relay": r, "direction": direction, "start": run[0] * BUCKET, "buckets": len(run),
                    "real": real, "long_event": long_event})
    for r in common:
        n = sum(1 for idx in range(lo, hi + 1)
                if _day(idx) in elig_days and sa.get((r, idx)) in ("ok", "down") and sb.get((r, idx)) in ("ok", "down")
                and idx in rana and idx in ranb)
        if n and r in result["relays"]:
            result["relays"][r]["tested"] = n
    result["episodes"].sort(key=lambda e: (not e["real"], -e["buckets"], e["relay"]))
    return result


def _day(bucket_idx):
    return time.strftime("%Y-%m-%d", time.gmtime(bucket_idx * BUCKET))


def summarize(res):
    days_covered = len(res["days"])
    rate = (res["divergent"] / res["tested"]) if res["tested"] else None
    real_rate = (res["real"] / res["tested"]) if res["tested"] else None
    return {"days_covered": days_covered, "divergence_rate": rate, "real_rate": real_rate}


# ---------------------------------------------------------------- output

def _pct(x):
    return "n/a" if x is None else f"{x * 100:.2f}%"


def render_text(report, top):
    lines = []
    for note in report["notes"]:
        lines.append(f"NOTE: {note}")
    for name, info in report["nodes"].items():
        lines.append(f"node {name}: {info['copies_read']} of {info['copies_given']} copies read")
    lines.append("")
    for kind in KINDS:
        sec = report["kinds"][kind]
        lines.append(f"=== {kind} ===")
        for name, n in sec["watched"].items():
            lines.append(f"relays seen by {name}: {n}")
        if sec["message"]:
            lines.append(sec["message"])
            lines.append("")
            continue
        for pair in sec["pairs"]:
            a, b = pair["a"], pair["b"]
            lines.append(f"--- {a} vs {b} ---")
            lines.append(f"watched only by {a}: {_list(pair['only_a'])}")
            lines.append(f"watched only by {b}: {_list(pair['only_b'])}")
            s = pair["summary"]
            lines.append(f"common relays: {pair['common']}")
            lines.append(f"hours excluded: {pair['excluded_no_cycle']} (a node ran no cycle), "
                         f"{pair['excluded_suspect']} (a node had >=50% of relays down), "
                         f"failures blamed on the cycle source dropped: {a} {pair['blamed_a']}, {b} {pair['blamed_b']}")
            lines.append(f"relay-hours tested by both: {pair['tested']} (mixed, skipped: {pair['mixed']})")
            lines.append(f"divergent: {pair['divergent']}  real: {pair['real']}  noise: {pair['noise']}")
            lines.append(f"divergence rate: {_pct(s['divergence_rate'])}  real: {_pct(s['real_rate'])}  "
                         f"over {s['days_covered']} day(s) actually covered")
            if pair["days"]:
                lines.append("")
                lines.append(f"{'day':<12}{'tested':>8}{'diverge':>9}{'real':>6}{'noise':>7}{'rate':>9}")
                for day in sorted(pair["days"]):
                    d = pair["days"][day]
                    r = d["divergent"] / d["tested"] if d["tested"] else None
                    lines.append(f"{day:<12}{d['tested']:>8}{d['divergent']:>9}{d['real']:>6}{d['noise']:>7}{_pct(r):>9}")
            rel = sorted(pair["relays"].items(), key=lambda kv: (-kv[1]["real"], -(kv[1]["a_down"] + kv[1]["b_down"]), kv[0]))
            if rel:
                lines.append("")
                lines.append(f"{'relay':<40}{a + '-only down':>16}{b + '-only down':>16}{'real':>6}{'noise':>7}{'tested':>8}")
                for r, v in rel[:top]:
                    lines.append(f"{r:<40}{v['a_down']:>16}{v['b_down']:>16}{v['real']:>6}{v['noise']:>7}{v['tested']:>8}")
                if len(rel) > top:
                    lines.append(f"... {len(rel) - top} more relay(s), use --top or --json")
            real_eps = [e for e in pair["episodes"] if e["real"]][:top]
            if real_eps:
                lines.append("")
                lines.append("real episodes (UTC start, hours):")
                for e in real_eps:
                    who = a if e["direction"] == "a_down" else b
                    lines.append(f"  {e['relay']}  down only on {who}  {_ts(e['start'])}  {e['buckets']} h")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _list(items):
    return ", ".join(items) if items else "none"


def _ts(t):
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(t))


def build_report(nodes):
    notes = []
    loaded = {}
    info = {}
    for name, paths in nodes.items():
        data, read = load_node(paths, notes)
        loaded[name] = data
        info[name] = {"copies_given": len(paths), "copies_read": read}
    report = {"notes": notes, "nodes": info, "kinds": {}}
    names = list(nodes)
    for kind in KINDS:
        sec = {"watched": {n: len(loaded[n][kind].relays) for n in names}, "pairs": [], "message": ""}
        usable = [n for n in names if loaded[n][kind].relays]
        if len(names) < 2:
            sec["message"] = "only one node given: nothing to compare; relays seen are listed above"
        elif len(usable) < 2:
            empty = [n for n in names if n not in usable]
            sec["message"] = f"no {kind} data for node(s): {', '.join(empty)} (empty or older database); nothing to compare"
        else:
            for i, an in enumerate(usable):
                for bn in usable[i + 1:]:
                    res = analyse(an, loaded[an][kind], bn, loaded[bn][kind])
                    res["summary"] = summarize(res)
                    sec["pairs"].append(res)
        report["kinds"][kind] = sec
    return report


def parse_nodes(specs):
    nodes = {}
    for spec in specs:
        if "=" not in spec:
            raise SystemExit(f"--node needs NAME=file1.db,file2.db, got: {spec}")
        name, files = spec.split("=", 1)
        name = name.strip()
        paths = []
        for item in files.split(","):
            item = item.strip()
            if not item:
                continue
            paths.extend(sorted(glob.glob(item)) or [item])
        if not name or not paths:
            raise SystemExit(f"--node needs a name and at least one file: {spec}")
        nodes.setdefault(name, []).extend(paths)
    return nodes


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--node", action="append", default=[], metavar="NAME=a.db,b.db",
                    help="a node and its database copies (repeat for each node)")
    ap.add_argument("--json", action="store_true", help="print machine-readable JSON instead of tables")
    ap.add_argument("--top", type=int, default=20, help="relays/episodes listed per table (text output)")
    args = ap.parse_args(argv)
    if not args.node:
        ap.error("give at least one --node")
    report = build_report(parse_nodes(args.node))
    if args.json:
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(render_text(report, args.top))
    return 0


if __name__ == "__main__":
    sys.exit(main())
