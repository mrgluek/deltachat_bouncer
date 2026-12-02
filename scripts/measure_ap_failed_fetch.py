#!/usr/bin/env python3
"""Count the outbound actor GETs caused by a burst of inbox POSTs from failing actors (v2.58.2).

    python3 scripts/measure_ap_failed_fetch.py [actors] [posts_per_actor]

Half of the actors answer 403/404/410 (definitive), half 500/timeout/connection error (transient);
every POST is a Delete from the actor itself through the real inbox handler. The network is a fake
session that counts GETs (tests/apfetchkit.py). To measure an older version, check it out and copy
tests/apfetchkit.py, tests/loadkit.py and this script into it.
"""
import collections
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault("BOUNCER_HEAVY_INLINE", "1")

from tests import apfetchkit as k  # noqa: E402
from tests import loadkit as lk  # noqa: E402


def main(argv):
    actors = int(argv[0]) if argv else 150
    posts = int(argv[1]) if len(argv) > 1 else 3
    cleanup = lk.fresh_database()
    try:
        t = time.process_time()
        per_round, statuses, total, session = k.burst(actors, posts, signed=True)
        cpu = time.process_time() - t
    finally:
        cleanup()
    print(f"{actors} actors x {posts} POSTs ({actors * posts} POSTs): outbound GETs per round {per_round}, "
          f"total {total}, answers {dict(collections.Counter(statuses))}, cpu {cpu:.2f} s")


if __name__ == "__main__":
    main(sys.argv[1:])
