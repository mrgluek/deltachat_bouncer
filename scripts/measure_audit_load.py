#!/usr/bin/env python3
"""Measure what the audit-2026-11 load paths cost at production size: RPC calls and database
connections per message / command / pass, and CPU time. Prints one line per scenario.

    python3 scripts/measure_audit_load.py [scenario ...]      # all scenarios when none is named
    python3 scripts/measure_audit_load.py --list

Production size: 282 chats, 40 relays, groups of 300 members, 1,000 ActivityPub followers. No network,
no real core: tests/loadkit.py is a fake core that counts calls. To measure an older version, check it
out, copy tests/loadkit.py, tests/loadscenarios.py and this script into it, and run it there (the
scenarios call only entry points that exist in both).
"""
import logging
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault("BOUNCER_HEAVY_INLINE", "1")  # run heavy commands in this thread (newer versions)
os.environ.setdefault("DC_DB_DIR", os.path.join(os.environ.get("TMPDIR", "/tmp"), "measure_audit_load"))

from tests import loadscenarios as sc  # noqa: E402

SCENARIOS = {
    "away": sc.away_message,
    "autokick": sc.autokick_overview,
    "monitor": sc.monitor_pass,
    "slap": sc.slap,
    "mention": sc.mention,
    "top": sc.top,
    "search": sc.search_and_relays,
    "relaylists": sc.relay_lists,
    "joinrequests": sc.join_requests,
    "activitypub": sc.activitypub_delivery,
}


def main(argv):
    if "--list" in argv:
        print("\n".join(SCENARIOS))
        return 0
    names = [a for a in argv if not a.startswith("-")] or list(SCENARIOS)
    logging.disable(logging.CRITICAL)
    for name in names:
        result = SCENARIOS[name]()
        print(f"## {name}")
        for label, value in result.items():
            if label.startswith("_"):
                if not isinstance(value, dict):
                    print(f"   {label[1:]}: {value if not isinstance(value, float) else round(value, 2)}")
                continue
            m, per = value
            print(f"   {label}: {m.line()}" + (f"  | per item: rpc={m.rpc_total / per:.1f} db={m.db.total / per:.1f} "
                                                 f"cpu={m.cpu * 1000 / per:.2f} ms" if per > 1 else ""))
            if m.rpc:
                print("      rpc: " + ", ".join(f"{k}={v}" for k, v in m.rpc.most_common(6)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
