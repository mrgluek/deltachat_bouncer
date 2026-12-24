"""Load kit: a fake Delta Chat core of production size and counters for what the bot asks of it.

Used by the scale tests (tests/test_audit_load.py), which assert bounds on RPC calls and database
connections per message or per pass, and by scripts/measure_audit_load.py, which prints the same
numbers (and CPU time) so a change can be measured before and after. Production size (2026-11):
about 282 chats, about 40 relays, groups of up to about 300 members.

Only entry points that exist on both sides of audit release 2.58.0 are used, so the same scenarios
run against an older checkout too (copy this file and the script into it).
"""
import asyncio
import contextlib
import os
import sqlite3
import tempfile
import time
from collections import Counter
from types import SimpleNamespace
from unittest.mock import patch

SELF_FP = "D58B5E6C55482F94F9F5B84B6FB9FE3AD2658082"
ADMIN_FP = "9E1B0E5B8CB9CAE6A9D4F0D558C6D85CE9BD3041"
INVITE = f"https://i.delta.chat/#{SELF_FP}&v=3&i=abc&s=def&a=bot%40example.org&n=Bot"
ACCID = 1
DAY = 86400


def peer_fp(cid: int) -> str:
    return f"{cid:040X}"


class Obj(dict):
    """A dict with attribute access, like the objects deltachat2 returns."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)


class FakeCore:
    """A Delta Chat core as the bot sees it: every method call is counted by name in `calls`.

    chats: {chat_id: {"type": "Group", "members": [...ids], "name": str}}
    messages: {chat_id: [(msg_id, from_id, timestamp)]} (oldest first)
    contacts: {contact_id: Obj}
    """

    def __init__(self, batch=True):
        self.calls = Counter()
        self.batch = batch  # get_contacts_by_ids / get_messages exist (they do in the real core)
        self.chats = {}
        self.messages = {}
        self.contacts = {}
        self.msg_index = {}
        self.sent = []

    def __getattr__(self, name):
        if name.startswith("__") or name in ("calls", "batch"):
            raise AttributeError(name)

        def unknown(*args):
            self.calls[name] += 1
            return None
        return unknown

    def _count(self, name, n=1):
        self.calls[name] += n

    @property
    def total(self):
        return sum(self.calls.values())

    # -- account --
    account_db = None

    def write_account_db(self, path, added_at=0):
        """The part of the core's account database the bot reads: who is in which chat since when."""
        conn = sqlite3.connect(path)
        with conn:
            conn.execute("CREATE TABLE chats_contacts (chat_id INTEGER, contact_id INTEGER, "
                         "add_timestamp INTEGER NOT NULL DEFAULT 0, remove_timestamp INTEGER NOT NULL DEFAULT 0, "
                         "UNIQUE (chat_id, contact_id))")
            conn.executemany("INSERT INTO chats_contacts (chat_id, contact_id, add_timestamp) VALUES (?, ?, ?)",
                             [(chat_id, cid, added_at) for chat_id, chat in self.chats.items()
                              for cid in chat["members"]])
        conn.close()
        self.account_db = path

    def get_info(self, accid):
        self._count("get_info")
        return {"database_dir": self.account_db}

    # -- chats --
    def get_chatlist_entries(self, accid, *_):
        self._count("get_chatlist_entries")
        return list(self.chats)

    def get_basic_chat_info(self, accid, chat_id):
        self._count("get_basic_chat_info")
        chat = self.chats[chat_id]
        return {"chat_type": chat["type"], "name": chat["name"]}

    def get_chat_contacts(self, accid, chat_id):
        self._count("get_chat_contacts")
        return list(self.chats[chat_id]["members"])

    # -- contacts --
    def get_contact(self, accid, cid):
        self._count("get_contact")
        return self.contacts[cid]

    def get_contacts_by_ids(self, accid, ids):
        if not self.batch:
            raise AttributeError("get_contacts_by_ids")
        self._count("get_contacts_by_ids")
        return {str(i): self.contacts[i] for i in ids if i in self.contacts}

    def get_contact_encryption_info(self, accid, cid):
        self._count("get_contact_encryption_info")
        return (f"Messages are end-to-end encrypted.\nFingerprints:\n\nMe:\n{SELF_FP}\n\n"
                f"Peer {cid}:\n{peer_fp(cid)}\n\nRelays:\n{self.contacts[cid].address}")

    def get_chat_securejoin_qr_code(self, accid, chat_id):
        self._count("get_chat_securejoin_qr_code")
        return INVITE

    # -- messages --
    def get_message_ids(self, accid, chat_id, a, b):
        self._count("get_message_ids")
        return [m[0] for m in self.messages.get(chat_id, [])]

    def _message(self, mid):
        chat_id, from_id, ts = self.msg_index[mid]
        return Obj(id=mid, chat_id=chat_id, from_id=from_id, timestamp=ts, text="hello", is_info=False,
                   quote=None, kind="message")

    def get_message(self, accid, mid):
        self._count("get_message")
        return self._message(mid)

    def get_messages(self, accid, ids):
        if not self.batch:
            raise AttributeError("get_messages")
        self._count("get_messages")
        return {str(i): self._message(i) for i in ids if i in self.msg_index}

    # -- sending --
    def create_chat_by_contact_id(self, accid, cid):
        self._count("create_chat_by_contact_id")
        return 100000 + cid

    def send_msg(self, accid, chat_id, data):
        self._count("send_msg")
        self.sent.append((chat_id, data))
        return len(self.sent)

    def list_transports(self, accid):
        return []


def make_contact(cid, last_seen):
    return Obj(id=cid, name=f"Member {cid}", display_name=f"Member {cid}", address=f"m{cid}@relay{cid % 40}.example",
               last_seen=last_seen, profile_image=None, is_key_contact=True)


def build_world(chats=282, big=10, big_members=300, small_members=20, inactive_share=0.0, batch=True,
                messages_per_big=1500, now=None):
    """282 groups: `big` of them with 300 members, the rest with 20; ids 20.. shared between groups."""
    now = now or time.time()
    core = FakeCore(batch=batch)
    core.contacts[1] = make_contact(1, now)
    n_contacts = big_members + 100
    for cid in range(20, 20 + n_contacts):
        stale = inactive_share and (cid % 100) < inactive_share * 100
        core.contacts[cid] = make_contact(cid, now - (400 * DAY if stale else 2 * DAY))
    for i in range(chats):
        chat_id = 1000 + i
        count = big_members if i < big else small_members
        members = [1] + [20 + (j + i * 7) % n_contacts for j in range(count)]
        members = list(dict.fromkeys(members))
        core.chats[chat_id] = {"type": "Group", "members": members, "name": f"Chat {chat_id}"}
        msgs = []
        if i < big:
            for k in range(messages_per_big):
                mid = 10_000_000 + i * 100_000 + k
                from_id = members[1 + k % (len(members) - 1)]
                ts = now - (messages_per_big - k) * 40  # one message per 40 s, so about 2,000 a day
                msgs.append((mid, from_id, ts))
                core.msg_index[mid] = (chat_id, from_id, ts)
        core.messages[chat_id] = msgs
    return core


class CountingDB:
    """Counts database connections: pooled reader acquisitions and write transactions."""

    def __init__(self):
        self.reads = 0
        self.writes = 0

    def __enter__(self):
        import database
        self._database = database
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
        self._database._connect, self._database._writer_transaction = self._orig

    @property
    def total(self):
        return self.reads + self.writes


class Measure:
    """Context manager: counts DB connections, RPC calls and CPU time of the block."""

    def __init__(self, core):
        self.core = core
        self.db = CountingDB()

    def __enter__(self):
        self.before = Counter(self.core.calls)
        self.cpu0 = time.process_time()
        self.db.__enter__()
        return self

    def __exit__(self, *exc):
        self.db.__exit__(*exc)
        self.cpu = time.process_time() - self.cpu0
        self.rpc = Counter(self.core.calls)
        self.rpc.subtract(self.before)
        self.rpc = +self.rpc
        self.rpc_total = sum(self.rpc.values())
        return False

    def line(self):
        return (f"rpc={self.rpc_total} db={self.db.total} (reads {self.db.reads}, writes {self.db.writes}) "
                f"cpu={self.cpu * 1000:.0f} ms")


def fresh_database():
    """A new database in a temp dir for the current process; returns the cleanup function."""
    import database
    import dc_fingerprint
    import dc_helpers
    tmp = tempfile.TemporaryDirectory(prefix="loadkit_")
    database.close_db()
    database.DB_PATH = os.path.join(tmp.name, "bouncer.db")
    database.init_db()
    dc_fingerprint.forget_self_fingerprint()
    if hasattr(dc_helpers, "clear_read_caches"):
        dc_helpers.clear_read_caches()

    def cleanup():
        database.close_db()
        tmp.cleanup()
    return cleanup


def make_bot(core):
    return SimpleNamespace(rpc=core, logger=None)


def event_for(chat_id, from_id, text="", msg_id=999_999_999, payload=None, quote=None):
    msg = SimpleNamespace(id=msg_id, chat_id=chat_id, from_id=from_id, text=text, quote=quote, is_info=False,
                          timestamp=int(time.time()), view_type="Text", file=None, download_state="Done")
    return SimpleNamespace(msg=msg, payload=payload if payload is not None else text.partition(" ")[2])


@contextlib.contextmanager
def quiet_sends():
    """Replace sending and reactions by no-ops that record the texts; yields the list of (chat_id, text)."""
    import dc_helpers
    sent = []

    def fake_send(bot, accid, chat_id, text, *a, **kw):
        sent.append((chat_id, text))
        return len(sent)

    def fake_queue(bot, accid, chat_id, data, *a, **kw):
        sent.append((chat_id, getattr(data, "text", "")))
        return len(sent)

    with patch.object(dc_helpers, "_send", fake_send), patch.object(dc_helpers, "queue_msg", fake_queue), \
            patch.object(dc_helpers, "_react", lambda *a, **k: None):
        yield sent


def run(coro):
    return asyncio.run(coro)
