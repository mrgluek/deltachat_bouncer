"""Quorum verdicts from a paired Uptime node: "unreachable from this node".

A relay that this bot cannot reach from its own network (an IP block, a broken route on the
host) looks down to cmping and opens an incident, while it works for everybody else. When the
monitor sees a failure of the *client path* (the test profiles could not be set up or did not
come online, for cmcall the setup stage), it asks the bound Uptime node, which watches the
same relays from several regions: one VERDICT_REQ per source and failing cycle, over an
encrypted Delta Chat message. Uptime answers from its monitors; if other regions reach the relay
the relay is shown as "unreachable from this node" and no incident is opened.

Delivery failures ("pings lost" with both profiles online) are never sent: a TCP or IMAPS "up"
from Uptime does not prove that mail flows.

Fail-open everywhere: no source, the flag off, no answer within VERDICT_DEADLINE, an error, a
changed key, an oversized or mismatched response - the relay takes the path it always took (marked
down, incident). With UPTIME_VERDICT off, or with no bound source, nothing here runs in a cycle.

Wire format (fixed, shared with Uptime's sources.py): messages are
``[UPTIME_SRC_<KIND>]\\n<json>\\n[/UPTIME_SRC_<KIND>]`` in a 1:1 encrypted chat, kinds HELLO,
HELLO_ACK, VERDICT_REQ (<= 8 KB), VERDICT_RESP (<= 128 KB), protocol v 1, capability ``verdict1``.
The identity of a source is the OpenPGP fingerprint from the pairing link, never learned from a
later message. Nothing identifying is stored in the repository: sources and verdicts live in the
database.

Load: per failing cycle at most one request per source, one ``get_uptime_sources`` read, no database
read, RPC or send per relay; the answer is applied in one pass (one batched write). The waiter
sleeps on an Event and never polls.
"""
import concurrent.futures
import json
import logging
import re
import secrets
import socket
import ssl
import threading
import time

from deltachat2 import MsgData

import config
import database
import dc_helpers

PROTO_VERSION = 1
CAP = "verdict1"
CAP_CROSSCHECK = "crosscheck"
MARK = "UPTIME_SRC_"

MAX_REQ_BYTES = 8 * 1024
MAX_RESP_BYTES = 128 * 1024
MAX_HOSTS = 50
MAX_SOURCES = 2
MIN_REQUEST_GAP = 600        # at most one request per source per 10 minutes
LATE_MEMORY = 900            # a late answer is accepted for 15 minutes
UNREACHABLE_TTL = 3 * 3600   # a row nobody refreshed for 3 h is gone
CONFIRMATIONS = 2            # up verdicts in a row before a down relay is closed as "unreachable"
SUSPECT_SHARE = 0.5          # this many suspects or more: our own network is the likely cause, ask nothing
HELLO_RETRY_SECONDS = 120
ACK_WAIT_SECONDS = 150
MAX_REGIONS = 9
PROBE_PORT = 993             # the local reachability gate: TCP + TLS handshake to this port
PROBE_TIMEOUT = 8            # seconds per host
PROBE_BATCH_CAP = 20         # seconds for the whole batch
PROBE_WORKERS = 10

CHECK_LABELS = {"smtp25": "smtp:25", "smtps465": "smtps:465", "tcp587": "tcp:587",
                "imaps993": "imaps:993", "tcp443": "tcp:443"}
VERDICTS = ("up", "degraded", "down", "unknown", "refused")
REGION_STATES = ("up", "degraded", "down", "unknown")

_HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_lock = threading.RLock()
_chats: dict[int, str] = {}                 # chat id -> fingerprint of the source that owns it
_pending: dict[str, tuple] = {}             # req_id -> (Ticket, Req)
_recent: dict[str, tuple] = {}              # req_id -> (Ticket, Req, until): late answers
_last_sent: dict[tuple, float] = {}         # (fingerprint, kind) -> time of the last request
_rows: dict[tuple, dict] = {}               # (kind, host) -> verdict row, mirror of cmping_verdicts
_pairing: dict[str, tuple] = {}             # fingerprint -> (Event, reply chat id)
_key_warned: dict[str, float] = {}
_cycle: dict[str, int] = {}                 # kind -> sequence number of the monitor cycle (this process)


def reset_state():
    """Forget everything in memory (tests)."""
    with _lock:
        _chats.clear()
        _pending.clear()
        _recent.clear()
        _last_sent.clear()
        _rows.clear()
        _pairing.clear()
        _key_warned.clear()
        _cycle.clear()


# --------------------------------------------------------------------------
# small pure helpers
# --------------------------------------------------------------------------


def norm_fp(value) -> str:
    return re.sub(r"[^0-9A-F]", "", str(value or "").upper())


def valid_host(host) -> bool:
    """A relay domain the protocol accepts: lowercase LDH labels, at least one dot, at most 253
    characters, no IP literal, no port, no scheme."""
    if not isinstance(host, str) or not 3 <= len(host) <= 253 or host != host.lower():
        return False
    if not _HOST_RE.fullmatch(host):
        return False
    return not host.rsplit(".", 1)[1].isdigit()  # an all-digit last label is an IPv4 literal


def caps_of(row) -> list[str]:
    try:
        caps = json.loads((row or {}).get("caps") or "[]")
    except (TypeError, ValueError):
        return []
    return [c for c in caps if isinstance(c, str)] if isinstance(caps, list) else []


def source_usable(row) -> bool:
    return bool(row) and row.get("state") == "bound" and CAP in caps_of(row)


def frame(kind: str, payload: dict) -> str:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    return f"[{MARK}{kind}]\n{body}\n[/{MARK}{kind}]"


def extract_frame(text, max_bytes: int):
    """(kind, payload text) of the first [UPTIME_SRC_<KIND>] block, or None. The size is checked
    here, before anything is parsed as JSON."""
    if not isinstance(text, str) or len(text) > max_bytes or MARK not in text:
        return None
    if len(text.encode("utf-8", "replace")) > max_bytes:
        return None
    start = text.find("[" + MARK)
    if start < 0:
        return None
    end_name = text.find("]", start)
    if end_name < 0:
        return None
    kind = text[start + 1 + len(MARK):end_name]
    if not re.fullmatch(r"[A-Z_]{1,24}", kind):
        return None
    close = f"[/{MARK}{kind}]"
    end = text.find(close, end_name)
    if end < 0:
        return None
    return kind, text[end_name + 1:end].strip()


def decide_host(answers: list[dict], same_network: bool | None = None):
    """The accepted "reachable elsewhere" answer for one relay out of the answers of all sources, or None
    (= take the path the failure always took).

    - Any source saying ``down`` wins (two sources that disagree are not hidden).
    - ``up`` and ``degraded`` both mean "unreachable from this node".
    - A single voter (a monitor that is healthy for Uptime itself) counts only when Uptime is on another
      host network; with VERDICT_SAME_NETWORK two voters are needed.
    - unknown / refused / missing say nothing."""
    if same_network is None:
        same_network = config.VERDICT_SAME_NETWORK
    usable = [a for a in answers if a and a.get("verdict") in ("up", "degraded", "down")]
    if any(a["verdict"] == "down" for a in usable):
        return None
    ok = [a for a in usable if a.get("voters", 0) >= 2 or (a.get("voters", 0) == 1 and not same_network)]
    return max(ok, key=lambda a: a.get("voters", 0)) if ok else None


def _int(value, lo, hi, default=0) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return max(lo, min(hi, int(value)))


def _str(value, limit) -> str:
    return value[:limit] if isinstance(value, str) else ""


_TEXT_KEEP = re.compile(r"[^A-Za-z0-9 ._:()-]")


def clean_text(value, limit) -> str:
    """Text that came from a source, made safe to store and to show in a public command: only letters, digits,
    space and ._:()- stay (no newline, no Markdown, no /command, no link), at most `limit` characters."""
    if not isinstance(value, str):
        return ""
    return re.sub(r" {2,}", " ", _TEXT_KEEP.sub("", value[:limit * 4])).strip()[:limit]


# worst status first when the regions of several checks are merged by node
_REGION_RANK = {"down": 3, "degraded": 2, "up": 1, "unknown": 0}


def _clean_regions(raw) -> list:
    regions = []
    for reg in (raw if isinstance(raw, list) else [])[:MAX_REGIONS]:
        if isinstance(reg, (list, tuple)) and len(reg) >= 2 and isinstance(reg[0], str):
            name = clean_text(reg[0], 40)
            if not name:
                continue
            latency = reg[2] if len(reg) > 2 and isinstance(reg[2], (int, float)) and not isinstance(reg[2], bool) else None
            err = clean_text(reg[3], 60) if len(reg) > 3 else ""
            regions.append([name, reg[1] if reg[1] in REGION_STATES else "unknown",
                            int(latency) if latency is not None else None, err or None])
    return regions


def merge_regions(check_regions: list[list]) -> list:
    """One list of regions out of those of every check, by node name: the worst status of a node wins (a node
    that is down for one check is shown down), first-seen order, at most MAX_REGIONS."""
    merged: dict[str, list] = {}
    for regions in check_regions:
        for reg in regions:
            cur = merged.get(reg[0])
            if cur is None or _REGION_RANK.get(reg[1], 0) > _REGION_RANK.get(cur[1], 0):
                merged[reg[0]] = reg
    return list(merged.values())[:MAX_REGIONS]


def clean_result(raw) -> dict:
    """One result of a response, cut down to what is shown and stored. The regions are read from the
    ``checks`` only (``results[i].checks[j].regions``), never from the host level, and merged by node."""
    raw = raw if isinstance(raw, dict) else {}
    verdict = raw.get("verdict") if raw.get("verdict") in VERDICTS else "unknown"
    ids, per_check = [], []
    for chk in (raw.get("checks") if isinstance(raw.get("checks"), list) else [])[:3]:
        if isinstance(chk, dict) and isinstance(chk.get("id"), str):
            ids.append(clean_text(chk["id"], 16))
            per_check.append(_clean_regions(chk.get("regions")))
    return {"verdict": verdict, "basis": clean_text(raw.get("basis"), 12), "voters": _int(raw.get("voters"), 0, 999),
            "age": _int(raw.get("age"), 0, 10 ** 9), "regions": merge_regions(per_check), "checks": ids}


def validate_response(obj, hosts: list[str]):
    """(results, None) for an acceptable response to a request for `hosts`, else (None, reason).

    Results are matched by position and the host is compared: a response whose list is not exactly
    the requested hosts in the requested order is dropped whole."""
    if not isinstance(obj, dict) or obj.get("v") != PROTO_VERSION:
        return None, "bad version"
    if obj.get("status") == "error":
        return None, "error: " + clean_text(obj.get("error"), 40)
    if obj.get("status") != "ok":
        return None, "bad status"
    results = obj.get("results")
    if not isinstance(results, list) or len(results) != len(hosts):
        return None, "mismatched response"
    clean = []
    for host, res in zip(hosts, results):
        if not isinstance(res, dict) or str(res.get("host", "")).strip().lower() != host:
            return None, "mismatched response"
        clean.append(clean_result(res))
    return clean, None


# --------------------------------------------------------------------------
# one log line per answer (no relay names, addresses or fingerprints: hosts are indexes)
# --------------------------------------------------------------------------

LOG_MAX_HOSTS = 50
LOG_LINE_CAP = 600
_TOKEN_RE = re.compile(r"[^a-z0-9_-]")


def _tok(value, default="-") -> str:
    return _TOKEN_RE.sub("", str(value or "").lower())[:12] or default


def _source_label(req) -> str:
    return re.sub(r"[^\w .-]", "", req.source_name or req.node_name or "")[:30].strip() or "?"


def _why_not(res, same_network) -> str:
    v = res.get("verdict")
    if v == "down":
        return "down"
    if v in ("unknown", "refused"):
        return v
    if v in ("up", "degraded"):
        if res.get("voters", 0) == 1 and same_network:
            return "one-voter-same-network"
        return "other"
    return "other"


def _join_tokens(tokens: list) -> str:
    """At most LOG_MAX_HOSTS tokens and about LOG_LINE_CAP characters; the rest is counted as `+N more`."""
    out, size = [], 0
    for tok in tokens[:LOG_MAX_HOSTS]:
        if size + len(tok) + 1 > LOG_LINE_CAP:
            break
        out.append(tok)
        size += len(tok) + 1
    more = len(tokens) - len(out)
    return " ".join(out) + (f" +{more} more" if more else "")


def _host_tokens(results, same_network, accepted_word="accepted") -> str:
    """`<index>:<verdict>/<voters>/<basis>/<accepted|why-not>` per host."""
    toks = []
    for i, res in enumerate(results):
        ok = decide_host([res], same_network) is not None
        toks.append(f"{i}:{res.get('verdict', 'unknown')}/{res.get('voters', 0)}/{_tok(res.get('basis'))}/"
                    f"{accepted_word if ok else _why_not(res, same_network)}")
    return _join_tokens(toks)


def _log_answer(ticket, req, status, results, late=False, now=None):
    """ONE INFO line for a response that matched a request. No database, no RPC, nothing when INFO is off."""
    if not config.logger.isEnabledFor(logging.INFO):
        return
    try:
        secs = max(0.0, (now if now is not None else time.time()) - req.sent_at)
        if results is None and status == "mismatched response":
            toks = _join_tokens([f"{i}:-/0/-/mismatch" for i in range(len(ticket.hosts))])
        elif results is None:
            toks = ""
        else:
            # a late answer never opens or closes an incident by itself: what would be accepted is "stale"
            toks = _host_tokens(results, config.VERDICT_SAME_NETWORK, "stale" if late else "accepted")
        status = re.sub(r"[^\w:.-]", "", status.replace("error: ", "error:").replace(" ", "-"))[:40]
        config.logger.info("Verdict answer%s (%s): hosts=%d source=%s status=%s in=%.1fs%s", " LATE" if late else "",
                           ticket.kind, len(ticket.hosts), _source_label(req), status, secs,
                           (" [" + toks + "]") if toks else "")
    except Exception:
        pass


# --------------------------------------------------------------------------
# tickets
# --------------------------------------------------------------------------


class Req:
    __slots__ = ("req_id", "source_fp", "chat_id", "status", "error", "node_name", "sent_at", "source_name")

    def __init__(self, req_id, source_fp, chat_id, sent_at, source_name=""):
        self.req_id, self.source_fp, self.chat_id, self.sent_at = req_id, source_fp, chat_id, sent_at
        self.source_name = source_name   # the name given when pairing, from the rows already read
        self.status = "pending"   # pending / answered / failed / timeout / dropped
        self.error = None
        self.node_name = ""


class Ticket:
    def __init__(self, kind, hosts, local, now, deadline_at):
        self.kind, self.hosts, self.local = kind, hosts, local
        self.created, self.deadline_at = now, deadline_at
        self.cycle = 0               # sequence number of the cycle that asked
        self.probe: dict[str, str] = {}   # relay -> result of this bot's own check of port 993
        self.reqs: list[Req] = []
        self.answers: dict[str, list[dict]] = {h: [] for h in hosts}
        self.event = threading.Event()
        self.done = threading.Event()   # set when resolve() has applied everything
        self.resolved = False
        self.armed = False
        self.backend = None
        self.errors: dict = {}

    def _check_done(self):
        if all(r.status != "pending" for r in self.reqs):
            self.event.set()


def enabled() -> bool:
    return bool(config.VERDICT_ENABLED)


def _request_payload(kind, hosts, caps, now, deadline, req_id=None) -> tuple[str, dict]:
    req_id = req_id or secrets.token_hex(12)
    return req_id, {"v": PROTO_VERSION, "req_id": req_id, "ts": int(now), "answer_by": int(now + deadline),
                    "kind": kind, "hosts": list(hosts), "checks": list(config.VERDICT_CHECKS),
                    "crosscheck": CAP_CROSSCHECK in caps}


def _fits(payload) -> bool:
    return len(frame("VERDICT_REQ", payload).encode("utf-8")) <= MAX_REQ_BYTES


def fit_hosts(kind, hosts, now, deadline) -> list:
    """The longest prefix of `hosts` whose request fits 8 KB (the longest form: "crosscheck":false, no local map).
    The hosts left out take today's path."""
    hosts = list(hosts)
    while hosts and not _fits(_request_payload(kind, hosts, [], now, deadline)[1]):  # crosscheck false is the longer form
        hosts.pop()
    return hosts


def build_request(kind, hosts, local, caps, now, deadline) -> tuple[str, dict]:
    """(req_id, VERDICT_REQ payload); `local` is dropped when the whole request would pass 8 KB (hosts are
    trimmed beforehand, see fit_hosts)."""
    req_id, payload = _request_payload(kind, hosts, caps, now, deadline)
    loc = {h: _str(local.get(h), 80) for h in hosts if local.get(h)}
    if loc:
        payload["local"] = loc
        if not _fits(payload):
            del payload["local"]
    return req_id, payload


def begin_cycle(kind: str) -> int:
    """A monitor cycle of this kind starts: its sequence number. Confirmations of a down relay count only from
    consecutive cycles, however long a cycle takes. Memory only."""
    with _lock:
        _cycle[kind] = _cycle.get(kind, 0) + 1
        return _cycle[kind]


def probe_host(host: str) -> tuple[bool, str]:
    """This bot's own reachability check of one relay: a TCP connection to port 993 and the TLS handshake (no login,
    no data), then close. Returns (blocked, text): blocked is True only for a failure at the connection level
    (timeout, refused, reset, unreachable, DNS failure, handshake timeout or reset). A completed handshake, a
    certificate error or a TLS alert all mean this node reaches the relay: not blocked. Tests replace this function."""
    try:
        with socket.create_connection((host, PROBE_PORT), timeout=PROBE_TIMEOUT) as sock:
            sock.settimeout(PROBE_TIMEOUT)
            with ssl.create_default_context().wrap_socket(sock, server_hostname=host):
                return False, "reached it (TLS handshake completed)"
    except ssl.SSLCertVerificationError:
        return False, "reached it (certificate error)"
    except ssl.SSLEOFError:
        return True, "connection reset during the TLS handshake"
    except ssl.SSLError as e:
        if "timed out" in str(e).lower():
            return True, "TLS handshake timed out"
        return False, "reached it (TLS alert)"
    except socket.gaierror:
        return True, "DNS lookup failed"
    except TimeoutError:
        return True, "connection timed out"
    except ConnectionRefusedError:
        return True, "connection refused"
    except (ConnectionResetError, BrokenPipeError):
        return True, "connection reset"
    except OSError:
        return True, "network unreachable"


def probe_suspects(hosts: list[str]) -> dict:
    """{host: (blocked, text)} for the suspects: one batch, at most PROBE_WORKERS at once, the whole batch capped at
    PROBE_BATCH_CAP seconds. A host whose probe raised or did not finish is (False, ...): it takes today's path.
    No database or RPC call; results in memory."""
    results = {}
    if not hosts:
        return results
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=min(PROBE_WORKERS, len(hosts)),
                                                 thread_name_prefix="verdict-probe")
    try:
        futures = {pool.submit(probe_host, h): h for h in hosts}
        done, pending = concurrent.futures.wait(futures, timeout=PROBE_BATCH_CAP)
        for f in done:
            try:
                results[futures[f]] = f.result()
            except Exception as e:
                config.logger.warning(f"Verdict: probe of {futures[f]} failed ({e}), normal path")
                results[futures[f]] = (False, "check failed")
        for f in pending:
            f.cancel()
            results[futures[f]] = (False, "check did not finish")
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return results


def submit(bot, accid, kind: str, suspects: dict, total: int, now=None, sources=None):
    """Ask the bound sources about the client-path failures of this cycle.

    ``suspects``: {relay: local failure text}; ``total``: relays in the cycle. Returns a Ticket (the
    relays in ``ticket.hosts`` must not be marked down yet; call arm() when the cycle is evaluated) or
    None: nothing is sent and the cycle takes today's path. One ``get_uptime_sources`` read, no read
    or RPC per relay."""
    if not enabled() or not suspects:
        return None
    if len(suspects) >= SUSPECT_SHARE * max(total, 1):
        config.logger.info(f"Verdict: {len(suspects)} of {total} relays fail, asking nothing (own network?)")
        return None
    now = time.time() if now is None else now
    hosts = fit_hosts(kind, [h for h in suspects if valid_host(h)][:MAX_HOSTS], now, config.VERDICT_DEADLINE)
    if not hosts:
        return None
    rows = database.get_uptime_sources() if sources is None else sources
    with _lock:
        eligible = [s for s in rows if source_usable(s)][:MAX_SOURCES]
        eligible = [s for s in eligible if now - _last_sent.get((s["fingerprint"], kind), float("-inf")) >= MIN_REQUEST_GAP]
    if not eligible:
        return None
    # A request would be sent: now the local gate. A relay stays a suspect only when this bot's own TCP + TLS
    # check of port 993 fails at the connection level; if it succeeds this node reaches the relay, the failure is
    # not a network block (login refused, auth backend down, IMAP hanging...) and the relay takes today's path.
    probes = probe_suspects(hosts)
    blocked = [h for h in hosts if probes.get(h, (False, ""))[0]]
    config.logger.info(f"Verdict: own check of port {PROBE_PORT} for {len(hosts)} relay(s): {len(blocked)} not reachable from here")
    hosts = blocked
    if not hosts:
        return None
    with _lock:
        deadline = config.VERDICT_DEADLINE
        local = {h: suspects[h] for h in hosts}
        ticket = Ticket(kind, hosts, local, now, now + deadline)
        ticket.cycle = _cycle.get(kind, 0)
        ticket.probe = {h: clean_text(probes[h][1], 60) for h in hosts}
        sends = []
        for src in eligible:
            req_id, payload = build_request(kind, hosts, local, caps_of(src), now, deadline)
            req = Req(req_id, src["fingerprint"], src["chat_id"], now, src.get("name") or "")
            ticket.reqs.append(req)
            _pending[req_id] = (ticket, req)
            _last_sent[(src["fingerprint"], kind)] = now
            sends.append((req, frame("VERDICT_REQ", payload)))
        _prune(now)
    for req, text in sends:
        _queue_request(bot, accid, ticket, req, text, deadline)
    config.logger.info(f"Verdict: asked {len(sends)} source(s) about {len(hosts)} relay(s) ({kind})")
    return ticket


def _queue_request(bot, accid, ticket, req, text, deadline):
    def job():
        if _send_now_ok(bot, accid, req.chat_id, text):
            return True
        _finish_req(ticket, req, "failed", "send failed")
        return False

    try:
        dc_helpers.outbox.submit(job, priority=dc_helpers.PRIO_REPLY, key=("verdict", req.req_id),
                                 expires_in=deadline, label=f"verdict request {req.req_id[:8]}")
    except Exception as e:
        config.logger.warning(f"Verdict: request not queued: {e}")
        _finish_req(ticket, req, "failed", "not queued")


def _send_now_ok(bot, accid, chat_id, text) -> bool:
    return dc_helpers._send_now(bot, accid, chat_id, MsgData(text=text)) is not None


def _finish_req(ticket, req, status, error=None):
    with _lock:
        if req.status == "pending":
            req.status, req.error = status, error
        ticket._check_done()


def _prune(now):
    """Forget late-answer entries past their time. Call with the lock held."""
    for rid in [r for r, (_t, _q, until) in _recent.items() if until < now]:
        del _recent[rid]
    for fp in [f for f, t in _last_sent.items() if now - t > 24 * 3600]:  # keys are (fingerprint, kind)
        del _last_sent[fp]


def _spawn(target, name):
    threading.Thread(target=target, name=name, daemon=True).start()


SPAWN = _spawn  # tests replace it to run the waiter by hand


def arm(ticket, backend, errors=None):
    """The cycle is evaluated: start the waiter, which resolves the ticket when every source answered or
    the deadline passed. ``errors``: {relay: failure text} for relays whose failure was deferred."""
    if ticket is None or ticket.armed:
        return
    ticket.armed = True
    ticket.backend = backend
    ticket.errors = errors if errors is not None else {}
    SPAWN(lambda: run_waiter(ticket), f"verdict-wait-{ticket.reqs[0].req_id[:8] if ticket.reqs else 'x'}")


def run_waiter(ticket):
    """Thread body: sleep on the Event (no polling), then resolve."""
    ticket.event.wait(max(0.0, ticket.deadline_at - time.time()))
    try:
        resolve(ticket)
    except Exception as e:
        config.logger.error(f"Verdict: resolving failed, relays keep their state: {e}")


def drop_source_requests(fp: str):
    """/rmsource: pending requests to this source are dropped (they resolve as no answer)."""
    with _lock:
        for ticket, req in list(_pending.values()):
            if req.source_fp == fp and req.status == "pending":
                req.status, req.error = "dropped", "source removed"
                ticket._check_done()


# --------------------------------------------------------------------------
# resolving: the state machine (8.2)
# --------------------------------------------------------------------------


def _row_detail(answer, ticket, host, node_name) -> str:
    detail = dict(answer)
    detail["node"] = node_name
    if ticket.local.get(host):
        detail["local"] = ticket.local[host]
    if ticket.probe.get(host):
        detail["probe"] = ticket.probe[host]
    return json.dumps(detail, separators=(",", ":"), ensure_ascii=False)


def _new_row(kind, host, state, since, now, node_name, detail, streak=0, cycle=None):
    return {"host": host, "kind": kind, "state": state, "since": since, "checked_at": int(now),
            "source": node_name, "detail": detail, "streak": streak, "cycle": cycle}


def resolve(ticket, now=None):
    """Apply the answers to the deferred relays in one pass.

    For every relay of the ticket:
    - no accepted answer (no source answered, an error, ``down``, unknown): today's path, the relay is
      marked down and an incident opens (the row, if any, is deleted);
    - reachable elsewhere and the relay is not down: row ``unreachable``, the relay stays healthy;
    - reachable elsewhere and the relay is down: a confirmation; after CONFIRMATIONS in a row the relay
      is restored (incident resolves) and the row is ``unreachable``.
    One batched database write, then the backend's finish() (one incident sync)."""
    now = time.time() if now is None else now
    with _lock:
        if ticket.resolved:
            return
        ticket.resolved = True
    try:
        _resolve(ticket, now)
    finally:
        ticket.done.set()


def _resolve(ticket, now):
    with _lock:
        n_timeout = 0
        for req in ticket.reqs:
            if req.status == "pending":
                req.status, req.error = "timeout", "no answer"
                n_timeout += 1
            _pending.pop(req.req_id, None)
            _recent[req.req_id] = (ticket, req, now + LATE_MEMORY)
    if n_timeout:
        config.logger.info("Verdict (%s): no answer by the deadline from %d of %d source(s), hosts=%d", ticket.kind,
                           n_timeout, len(ticket.reqs), len(ticket.hosts))
    backend = ticket.backend
    kind = ticket.kind
    if backend is None:
        return
    backend.prepare(ticket.hosts)
    node_of = {r.source_fp: r.node_name for r in ticket.reqs}
    writes, deletes = [], []
    for host in ticket.hosts:
        try:
            _resolve_host(ticket, backend, host, node_of, writes, deletes, now)
        except Exception as e:
            # fail open: a relay must never stay deferred because of an error here
            config.logger.error(f"Verdict: {host} could not be resolved ({e}), taking the normal path")
            try:
                backend.mark_down(host, ticket.errors.get(host) or "Connectivity check failed", now)
            except Exception as e2:
                config.logger.error(f"Verdict: {host} could not be marked down: {e2}")
    _commit(writes, deletes)
    _record_sources(ticket.reqs, now)
    try:
        backend.finish()
    except Exception as e:
        config.logger.error(f"Verdict: finishing {kind} ticket failed: {e}")
    n_unreach = sum(1 for w in writes if w["state"] == "unreachable")
    config.logger.info(f"Verdict ({kind}): {len(ticket.hosts)} relay(s) resolved, {n_unreach} unreachable from this node, "
                       f"{len(deletes)} cleared, answers: " + ", ".join(f"{r.status}" for r in ticket.reqs))


def _resolve_host(ticket, backend, host, node_of, writes, deletes, now):
    kind = ticket.kind
    answers = [a for _fp, a in ticket.answers.get(host, [])]
    accepted = decide_host(answers)
    with _lock:
        cur = _rows.get((kind, host))
    if accepted is None:
        if cur:
            deletes.append((host, kind))
        backend.mark_down(host, ticket.errors.get(host) or "Connectivity check failed", now)
        return
    node = next((node_of[fp] for fp, a in ticket.answers[host] if a is accepted), "")
    detail = _row_detail(accepted, ticket, host, node)
    if backend.is_down(host):
        consecutive = _confirming(cur, kind, now, ticket.cycle)
        streak = (cur["streak"] if consecutive else 0) + 1
        if streak >= CONFIRMATIONS:
            backend.mark_restored(host, now)
            writes.append(_new_row(kind, host, "unreachable", int(now), now, node, detail, cycle=ticket.cycle))
        else:
            since = cur["since"] if consecutive else int(now)
            writes.append(_new_row(kind, host, "confirming", since, now, node, detail, streak, ticket.cycle))
    else:
        since = cur["since"] if cur and cur["state"] == "unreachable" else int(now)
        writes.append(_new_row(kind, host, "unreachable", since, now, node, detail, cycle=ticket.cycle))


def _commit(writes, deletes):
    if not writes and not deletes:
        return
    try:
        database.set_cmping_verdicts_many(writes, delete=deletes)
    except Exception as e:
        config.logger.error(f"Verdict: could not store verdicts: {e}")
        return
    with _lock:
        for host, kind in deletes:
            _rows.pop((kind, host), None)
        for w in writes:
            _rows[(w["kind"], w["host"])] = w


def _record_sources(reqs, now):
    results = [(r.source_fp, r.status == "answered", r.error) for r in reqs]
    try:
        streaks = database.record_uptime_source_results(results, now)
    except Exception as e:
        config.logger.warning(f"Verdict: could not record source results: {e}")
        return
    for fp, n in streaks.items():
        if n == 3:
            config.logger.warning(f"Verdict: source ...{fp[-8:]} did not answer 3 requests in a row")


def apply_late(ticket, req, results, now=None):
    """An answer after the deadline: it never opens or closes an incident by itself. A relay that is
    unreachable only has its row refreshed; a relay that is down counts it as the first confirmation (the
    second one has to come from a cycle)."""
    now = time.time() if now is None else now
    backend, kind = ticket.backend, ticket.kind
    if backend is None or not ticket.resolved:
        return
    backend.prepare(ticket.hosts)
    writes = []
    for host, res in zip(ticket.hosts, results):
        accepted = decide_host([res])
        if accepted is None:
            continue
        with _lock:
            cur = _rows.get((kind, host))
        detail = _row_detail(accepted, ticket, host, req.node_name)
        if cur and cur["state"] == "unreachable":
            writes.append(_new_row(kind, host, "unreachable", cur["since"], now, req.node_name, detail,
                                   cycle=cur.get("cycle")))
        elif backend.is_down(host) and not (cur and cur["state"] == "confirming"
                                            and (cur.get("cycle") or 0) >= ticket.cycle):
            # the first confirmation, of the cycle that asked; a later cycle's own row is not overwritten
            writes.append(_new_row(kind, host, "confirming", cur["since"] if cur else int(now), now,
                                   req.node_name, detail, 1, ticket.cycle))
    _commit(writes, [])


def note_healthy(kind: str, hosts):
    """Relays that passed locally: a row of theirs (unreachable, or confirming) is deleted. One write,
    and only when a row exists (memory lookup, no query otherwise)."""
    if not enabled() or not _rows:
        return
    with _lock:
        gone = [(h, kind) for h in hosts if (kind, h) in _rows]
    _commit([], gone)


def note_down(kind: str, hosts):
    """Relays marked down on today's path (no verdict ticket for them): a verdict row of theirs is stale and
    goes, so no list shows a down relay as "unreachable" and a "confirming" streak cannot span cycles that
    failed in other ways. A memory check; one write only when a row exists."""
    if not enabled() or not _rows:
        return
    with _lock:
        gone = [(h, kind) for h in hosts if (kind, h) in _rows]
    _commit([], gone)


def _confirm_window(kind: str) -> float:
    """Only a guard against a stopped loop: a 'confirming' row older than 3 cycle intervals does not count."""
    interval = config.CMPING_MONITOR_INTERVAL if kind == "cmping" else config.CMCALL_MONITOR_INTERVAL
    return 3 * (interval if interval > 0 else 3600)


def _confirming(cur, kind, now, cycle) -> bool:
    """A 'confirming' row that counts for the cycle `cycle`: the confirmation came from the cycle right before it
    (consecutive by sequence number, however long a cycle takes), and not longer ago than the stopped-loop guard."""
    return (bool(cur) and cur["state"] == "confirming" and cur.get("cycle") is not None
            and cur["cycle"] == cycle - 1 and now - (cur["checked_at"] or 0) <= _confirm_window(kind))


def is_source_chat(chat_id) -> bool:
    """A dict lookup, no lock, no query: for every incoming message."""
    return chat_id in _chats


def unreachable_hosts(kind: str = "cmping") -> frozenset:
    """Relays currently shown as unreachable from this node (memory, no query). Empty with the flag off."""
    if not enabled() or not _rows:
        return frozenset()
    now = time.time()
    with _lock:
        return frozenset(h for (k, h), r in _rows.items()
                         if k == kind and r["state"] == "unreachable" and now - (r["checked_at"] or 0) < UNREACHABLE_TTL)


# --------------------------------------------------------------------------
# startup, messages
# --------------------------------------------------------------------------


def startup():
    """Remember the chats of the bound sources and the verdict rows. A 'pending' source left by a restart during
    pairing is removed (its 150 s window is gone). With the flag off the rows are cleared, but only when there are
    any: no write on every start."""
    sources = database.get_uptime_sources()
    for s_ in [r for r in sources if r.get("state") == "pending"]:
        database.remove_uptime_source(s_["fingerprint"])
    sources = [r for r in sources if r.get("state") != "pending"]
    with _lock:
        _chats.clear()
        for s_ in sources:
            if s_.get("chat_id"):
                _chats[s_["chat_id"]] = s_["fingerprint"]
        _rows.clear()
    rows = database.get_cmping_verdicts()
    if not enabled():
        if rows:
            database.clear_cmping_verdicts()
        return
    now = time.time()
    with _lock:
        for r in rows:
            if now - (r["checked_at"] or 0) < UNREACHABLE_TTL:
                _rows[(r["kind"], r["host"])] = r
    stale = [(r["host"], r["kind"]) for r in rows if (r["kind"], r["host"]) not in _rows]
    if stale:
        database.set_cmping_verdicts_many([], delete=stale)


def on_message(bot, accid, msg) -> bool:
    """Early branch of the catch-all handler: True when the message came from a source chat (it is then
    swallowed, whatever it is: an Uptime that does not know the protocol answers with a help text)."""
    with _lock:
        fp = _chats.get(msg.chat_id)
    if fp is None:
        return False
    try:
        _handle_source_message(bot, accid, msg, fp)
    except Exception as e:
        config.logger.warning(f"Verdict: message from source chat {msg.chat_id} failed: {e}")
    return True


def _handle_source_message(bot, accid, msg, fp):
    if getattr(msg, "is_info", False):
        return
    parsed = extract_frame(msg.text or "", MAX_RESP_BYTES)
    if not parsed:
        return
    kind, body = parsed
    if kind not in ("HELLO_ACK", "VERDICT_RESP"):
        return
    if not getattr(msg, "show_padlock", True):  # key gone in core 2.71: absent = encrypted
        config.logger.debug(f"Verdict: unencrypted {kind} from source chat dropped")
        return
    sender_fp = norm_fp(dc_helpers._get_contact_fingerprint(bot, accid, msg.from_id))
    if not sender_fp:
        config.logger.debug("Verdict: sender key not readable, message from the source chat dropped")
        return  # a failed lookup is not a key change
    if sender_fp != fp:
        _key_changed(bot, accid, fp)
        return
    try:
        obj = json.loads(body)
    except ValueError:
        return
    if not isinstance(obj, dict):
        return
    if kind == "HELLO_ACK":
        _on_ack(bot, accid, fp, obj)
    else:
        _on_response(fp, obj, msg.chat_id)


def _key_changed(bot, accid, fp):
    config.logger.warning(f"Verdict: a message in the chat of source ...{fp[-8:]} came with another key, dropped")
    try:
        database.set_uptime_source_error(fp, "key changed")
    except Exception:
        pass
    now = time.time()
    if now - _key_warned.get(fp, 0) >= 86400:
        _key_warned[fp] = now
        _notify_admin(bot, accid, fp,
                      f"⚠️ Uptime source …{fp[-8:]} now sends with a different key. Its messages are ignored; "
                      f"remove it with /rmsource {fp[-8:]} and pair again.")


def _on_response(fp, obj, chat_id):
    rid = obj.get("req_id")
    if not isinstance(rid, str) or len(rid) > 64:
        return
    now = time.time()
    with _lock:
        entry = _pending.get(rid)
        late = False
        if entry is None:
            hit = _recent.get(rid)
            if hit and hit[2] >= now:
                entry, late = (hit[0], hit[1]), True
        if entry is None:
            config.logger.debug("Verdict: response to an unknown request dropped")
            return
        ticket, req = entry
        if req.source_fp != fp or req.chat_id != chat_id:
            config.logger.debug("Verdict: response from the wrong source or chat dropped")
            return
        if req.status == "answered":
            config.logger.info("Verdict answer (%s): duplicate from source %s ignored", ticket.kind, _source_label(req))
            return  # duplicate
        if late and req.status not in ("timeout", "failed"):
            return
    results, reason = validate_response(obj, ticket.hosts)
    skew = obj.get("ts")
    if isinstance(skew, (int, float)) and abs(skew - now) > 120:
        config.logger.info(f"Verdict: clock of source ...{fp[-8:]} differs by {int(skew - now)} s")
    with _lock:
        node = clean_text(obj.get("node_name"), 40)
        if results is None:
            if req.status == "pending":
                req.status, req.error = "failed", reason
            ticket._check_done()
            config.logger.info(f"Verdict: response from ...{fp[-8:]} not used ({reason})")
            _log_answer(ticket, req, reason, None, late, now)
            return
        req.node_name = node
        req.status = "answered"
        req.error = None
        _log_answer(ticket, req, "ok", results, late, now)
        if not late:
            for host, res in zip(ticket.hosts, results):
                ticket.answers[host].append((fp, res))
            ticket._check_done()
            return
    try:
        database.record_uptime_source_results([(fp, True, None)], now)
    except Exception:
        pass
    apply_late(ticket, req, results, now)


def _on_ack(bot, accid, fp, obj):
    node = clean_text(obj.get("node_name"), 40) or "Uptime"
    version = clean_text(obj.get("version"), 32)
    caps = [c for c in (clean_text(c, 32) for c in (obj.get("caps") if isinstance(obj.get("caps"), list) else [])[:16]) if c]
    if not database.bind_uptime_source(fp, json.dumps(caps), version, node):
        return  # not pending (an old ACK)
    entry = _pairing.get(fp)
    if entry:
        entry[0].set()
    warn = "" if CAP in caps else f"\n⚠️ It does not announce `{CAP}`, so no requests will be sent to it."
    _notify_admin(bot, accid, fp, f"🔗 Uptime source linked: {node} (version {version or '?'}, key …{fp[-8:]}). "
                                  f"Turn it on with UPTIME_VERDICT=1.{warn}")


def _notify_admin(bot, accid, fp, text):
    entry = _pairing.get(fp)
    chat_id = entry[1] if entry else None
    if not chat_id:
        import catalog_review
        chat_id = catalog_review._admin_chat_id(bot, accid)
    if chat_id:
        dc_helpers._send(bot, accid, chat_id, text, priority=dc_helpers.PRIO_LOW)


# --------------------------------------------------------------------------
# pairing and the /addsource, /sources, /rmsource logic
# --------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")


def parse_addsource(payload: str):
    """(link, token, name) of ``<link> token=<t> [name]``, or None."""
    parts = (payload or "").split()
    if not parts:
        return None
    link, token, name = parts[0], None, []
    for p in parts[1:]:
        if token is None and p.lower().startswith("token="):
            token = p[6:]
        else:
            name.append(p)
    if not token or not _TOKEN_RE.match(token):
        return None
    return link, token, " ".join(name)[:40]


def start_pairing(bot, accid, reply_chat_id, link: str, token: str, name: str) -> str:
    """Check the link and start the handshake in the background. Returns the text for the admin."""
    rows = database.get_uptime_sources()
    if len(rows) >= MAX_SOURCES:
        return f"❌ At most {MAX_SOURCES} Uptime sources. Remove one with /rmsource."
    try:
        qr = bot.rpc.check_qr(accid, link)
    except Exception as e:
        return f"❌ Cannot read that link: {e}"
    qr = qr if isinstance(qr, dict) else {}
    fp = norm_fp(qr.get("fingerprint"))
    if "contact" not in str(qr.get("kind", "")).lower() or not fp:
        return "❌ That is not a Delta Chat contact invite link with a key."
    if any(r["fingerprint"] == fp for r in rows):
        return "ℹ️ That node is already added."
    label = name or "Uptime"
    database.add_uptime_source(fp, _str(qr.get("addr"), 100), label, 0)
    ev = threading.Event()
    with _lock:
        _pairing[fp] = (ev, reply_chat_id)
    SPAWN(lambda: _pairing_worker(bot, accid, fp, link, token, ev, reply_chat_id), f"verdict-pair-{fp[-8:]}")
    return f"⏳ Pairing with …{fp[-8:]}. I will report back (up to {ACK_WAIT_SECONDS} s)."


def _chat_ready(bot, accid, chat_id, fp) -> bool:
    """SecureJoin is complete when the contact of the chat has the key from the link."""
    for cid in bot.rpc.get_chat_contacts(accid, chat_id) or []:
        if cid != config.DC_CONTACT_ID_SELF and norm_fp(dc_helpers._get_contact_fingerprint(bot, accid, cid)) == fp:
            return True
    return False


def _pairing_worker(bot, accid, fp, link, token, ev, reply_chat_id):
    started = time.time()
    chat_id = None
    try:
        chat_id = bot.rpc.secure_join(accid, link)
        if not isinstance(chat_id, int) or chat_id <= 0:
            raise RuntimeError("the link did not lead to a chat")
        row = next((r for r in database.get_uptime_sources() if r["fingerprint"] == fp), None)
        if row is None:
            return  # removed meanwhile
        database.add_uptime_source(fp, row["addr"], row["name"], chat_id)
        with _lock:
            _chats[chat_id] = fp
        hello = frame("HELLO", {"v": PROTO_VERSION, "token": token, "name": "Bouncer", "version": config.VERSION,
                                "caps": [CAP], "ts": int(time.time())})
        sent = False
        while not ev.is_set() and time.time() - started < HELLO_RETRY_SECONDS:
            if _chat_ready(bot, accid, chat_id, fp) and dc_helpers._send(
                    bot, accid, chat_id, hello, priority=dc_helpers.PRIO_REPLY, wait=True):
                sent = True
                break
            ev.wait(min(5.0, max(0.05, HELLO_RETRY_SECONDS - (time.time() - started))))
        if sent:
            ev.wait(max(0.0, ACK_WAIT_SECONDS - (time.time() - started)))
        if not ev.is_set():
            _unpair(fp, chat_id)
            dc_helpers._send(bot, accid, reply_chat_id,
                             "❌ That node did not answer: is it Uptime 3.3.0 or newer, and is the token still valid? "
                             "(an older Uptime ignores the handshake)")
    except Exception as e:
        config.logger.warning(f"Verdict: pairing with ...{fp[-8:]} failed: {e}")
        _unpair(fp, chat_id)
        dc_helpers._send(bot, accid, reply_chat_id, f"❌ Pairing failed: {e}")
    finally:
        with _lock:
            _pairing.pop(fp, None)


def _unpair(fp, chat_id=None):
    database.remove_uptime_source(fp)
    with _lock:
        for cid in [c for c, f in _chats.items() if f == fp]:
            del _chats[cid]
    drop_source_requests(fp)


def find_source(rows, query: str):
    """The one source matching a name or the last 8+ hex digits of its fingerprint, else None."""
    q = (query or "").strip()
    if not q:
        return None
    hexq = norm_fp(q)
    hits = [r for r in rows if (len(hexq) >= 8 and len(hexq) == len(q.replace(" ", "")) and r["fingerprint"].endswith(hexq))
            or (r.get("name") or "").lower() == q.lower()]
    return hits[0] if len(hits) == 1 else None


def remove_source(row) -> None:
    fp = row["fingerprint"]
    _unpair(fp)
    with _lock:
        ev = _pairing.get(fp)
    if ev:
        ev[0].set()
    if not [r for r in database.get_uptime_sources() if r["fingerprint"] != fp and source_usable(r)]:
        database.clear_cmping_verdicts()
        with _lock:
            _rows.clear()


def format_sources(rows, now=None) -> str:
    now = time.time() if now is None else now
    if not rows:
        return "No Uptime sources. Add one with /addsource <link> token=<token> [name]."
    lines = [f"🛰️ **Uptime sources ({len(rows)}):**"]
    for r in rows:
        age = f"last answer {_ago(now - r['last_ok_at'])}" if r.get("last_ok_at") else "no answer yet"
        extra = []
        if r.get("fail_streak"):
            extra.append(f"{r['fail_streak']} missed in a row")
        if r.get("last_error"):
            extra.append(r["last_error"])
        lines.append(f"• **{r.get('name') or r.get('node_name') or 'Uptime'}** …{r['fingerprint'][-8:]} — {r['state']}, "
                     f"version {r.get('version') or '?'}, {age}" + (f" ({'; '.join(extra)})" if extra else ""))
    if not enabled():
        lines.append("\nRequests are off (UPTIME_VERDICT=0).")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# displays: one read, no query per relay
# --------------------------------------------------------------------------


def read_rows(now=None) -> dict:
    """{kind: {host: row}} of the fresh 'unreachable' rows, in one query. {} without a query when the flag is off."""
    if not enabled():
        return {}
    now = time.time() if now is None else now
    out = {"cmping": {}, "cmcall": {}}
    for r in database.get_cmping_verdicts():
        if r["state"] == "unreachable" and now - (r["checked_at"] or 0) < UNREACHABLE_TTL:
            out.setdefault(r["kind"], {})[r["host"]] = r
    return out


def _ago(seconds) -> str:
    s = max(0, int(seconds))
    if s < 90:
        return "just now"
    if s < 5400:
        return f"{s // 60} min ago"
    return f"{s // 3600} h ago"


def _detail(row) -> dict:
    try:
        d = json.loads(row.get("detail") or "{}")
    except (TypeError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def regions_up(row) -> tuple[int, int]:
    regs = _detail(row).get("regions") or []
    return sum(1 for r in regs if r and r[1] == "up"), len(regs)


def _quorum_word(row) -> str:
    return "degraded by quorum" if _detail(row).get("verdict") == "degraded" else "UP by quorum"


def format_list_suffix(row, now=None) -> str:
    """Suffix of a /cmpinglist line."""
    now = time.time() if now is None else now
    up, total = regions_up(row)
    regs = f"{up}/{total} regions, " if total else ""
    return f" · 🟠 unreachable from this node, {_quorum_word(row)} ({regs}{_ago(now - (row['checked_at'] or now))})"


LIST_LEGEND = "🟠 unreachable from this bot's network, but other regions reach it (Uptime) — /cmpingstatus <relay>"

_REGION_ICON = {"up": "🟢", "degraded": "🟠", "down": "🔴", "unknown": "⚪"}


def format_status_block(host, row, now=None) -> str:
    """Block of /cmpingstatus for one unreachable relay, in Uptime's Multi-Region Check format."""
    from datetime import datetime, timezone
    now = time.time() if now is None else now
    d = _detail(row)
    since = datetime.fromtimestamp(row["since"] or now, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    node = d.get("node") or row.get("source") or "Uptime"
    checks = ", ".join(CHECK_LABELS.get(c, c) for c in d.get("checks") or [])
    lines = [f"🟠 **{host}** — unreachable from this node, {_quorum_word(row)}",
             f"since {since} · answer from {node} {_ago(now - (row['checked_at'] or now))}"
             + (f" · checks: {checks}" if checks else ""),
             "🛰️ **Multi-Region Check:**",
             f"• 📍 **this bot** (Local): 🔴 {d.get('local') or 'check failed'}"
             + (f" — own check of port {PROBE_PORT} from here: {clean_text(d['probe'], 60)}" if d.get("probe") else "")]
    for name, status, latency, err in d.get("regions") or []:
        tail = f"{latency}ms" if status == "up" and latency is not None else (err or status)
        is_local = " (Uptime local)" if name == node else ""
        lines.append(f"• {'📍' if is_local else '🛰️'} **{name}**{is_local}: {_REGION_ICON.get(status, '⚪')} {tail}")
    return "\n".join(lines)
