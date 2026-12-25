import contextlib
import logging
import os
import queue
import secrets
import sqlite3
import string
import threading
import time

DB_PATH = os.getenv("DB_PATH", "bouncer.db")
_write_lock = threading.RLock()
_lock = _write_lock  # Backwards compatibility

_writer_conn = None
_writer_conn_db_path = None


class _PooledConnection:
    """Wrapper around a pooled sqlite3.Connection that returns itself to the pool on close()."""
    def __init__(self, raw_conn: sqlite3.Connection, pool: "_ReaderConnectionPool | None", db_path: str):
        self._raw_conn = raw_conn
        self._pool = pool
        self._db_path = db_path
        self._closed = False

    def close(self):
        if not self._closed:
            self._closed = True
            if self._pool is not None:
                self._pool.release(self)
            else:
                try:
                    self._raw_conn.close()
                except Exception:
                    pass

    def cursor(self, *args, **kwargs):
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot operate on a closed connection.")
        return self._raw_conn.cursor(*args, **kwargs)

    def execute(self, *args, **kwargs):
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot operate on a closed connection.")
        return self._raw_conn.execute(*args, **kwargs)

    def executemany(self, *args, **kwargs):
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot operate on a closed connection.")
        return self._raw_conn.executemany(*args, **kwargs)

    def commit(self):
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot operate on a closed connection.")
        return self._raw_conn.commit()

    def rollback(self):
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot operate on a closed connection.")
        return self._raw_conn.rollback()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def __getattr__(self, name):
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot operate on a closed connection.")
        return getattr(self._raw_conn, name)

    def __setattr__(self, name, value):
        if name in ("_raw_conn", "_pool", "_db_path", "_closed"):
            super().__setattr__(name, value)
        else:
            setattr(self._raw_conn, name, value)


class _ReaderConnectionPool:
    """Thread-safe connection pool for SQLite reader operations in WAL mode."""
    def __init__(self, max_size: int = 16):
        self._max_size = max_size
        self._pool = queue.LifoQueue(maxsize=max_size)
        self._all_conns: list[sqlite3.Connection] = []
        self._lock = threading.Lock()
        self._current_db_path = None

    def _create_raw_connection(self, timeout: float = 10.0) -> sqlite3.Connection:
        conn = sqlite3.connect(DB_PATH, timeout=timeout, check_same_thread=False)
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    def acquire(self, timeout: float = 10.0) -> _PooledConnection:
        with self._lock:
            # If DB_PATH has changed (e.g. in tests), reset the pool
            if self._current_db_path != DB_PATH:
                self._close_all_locked()
                self._current_db_path = DB_PATH

        while True:
            try:
                raw_conn = self._pool.get_nowait()
                return _PooledConnection(raw_conn, self, self._current_db_path)
            except queue.Empty:
                break

        with self._lock:
            if len(self._all_conns) < self._max_size:
                raw_conn = self._create_raw_connection(timeout=timeout)
                self._all_conns.append(raw_conn)
                return _PooledConnection(raw_conn, self, self._current_db_path)

        try:
            raw_conn = self._pool.get(timeout=timeout)
            return _PooledConnection(raw_conn, self, self._current_db_path)
        except queue.Empty:
            raw_conn = self._create_raw_connection(timeout=timeout)
            return _PooledConnection(raw_conn, None, self._current_db_path)

    def release(self, pooled_conn: _PooledConnection):
        raw_conn = pooled_conn._raw_conn
        if pooled_conn._db_path != DB_PATH or raw_conn is None:
            if raw_conn is not None:
                try:
                    raw_conn.close()
                except Exception:
                    pass
            with self._lock:
                if raw_conn in self._all_conns:
                    self._all_conns.remove(raw_conn)
            return

        try:
            raw_conn.row_factory = None
            self._pool.put_nowait(raw_conn)
        except queue.Full:
            try:
                raw_conn.close()
            except Exception:
                pass
            with self._lock:
                if raw_conn in self._all_conns:
                    self._all_conns.remove(raw_conn)

    def close_all(self):
        with self._lock:
            self._close_all_locked()

    def _close_all_locked(self):
        while not self._pool.empty():
            try:
                self._pool.get_nowait()
            except queue.Empty:
                break
        for conn in self._all_conns:
            try:
                conn.close()
            except Exception:
                pass
        self._all_conns.clear()
        self._current_db_path = DB_PATH


_reader_pool = _ReaderConnectionPool(max_size=16)


def close_db():
    """Closes the shared writer connection and all pooled reader connections."""
    global _writer_conn, _writer_conn_db_path
    _invalidate_away_cache()
    _invalidate_admin_fp_cache()
    with _write_lock:
        if _writer_conn is not None:
            try:
                _writer_conn.close()
            except Exception:
                pass
            _writer_conn = None
            _writer_conn_db_path = None
    _reader_pool.close_all()


def _secure_db_file_permissions():
    """Ensure database file and WAL sidecars have restricted 0o600 permissions."""
    if not DB_PATH or DB_PATH == ":memory:":
        return
    for suffix in ("", "-wal", "-shm"):
        path = DB_PATH + suffix
        if os.path.exists(path):
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass


def _get_writer_conn() -> sqlite3.Connection:
    """Returns a shared, persistent connection for write operations guarded by _write_lock."""
    global _writer_conn, _writer_conn_db_path
    if _writer_conn is not None and _writer_conn_db_path != DB_PATH:
        try:
            _writer_conn.close()
        except Exception:
            pass
        _writer_conn = None

    if _writer_conn is None:
        _writer_conn = sqlite3.connect(DB_PATH, timeout=15.0, check_same_thread=False)
        _writer_conn.execute("PRAGMA busy_timeout = 5000;")
        _writer_conn.execute("PRAGMA synchronous = NORMAL;")
        _writer_conn.execute("PRAGMA journal_mode = WAL;")
        _writer_conn.execute("PRAGMA wal_autocheckpoint = 1000;")
        _writer_conn_db_path = DB_PATH
        _secure_db_file_permissions()
    return _writer_conn


@contextlib.contextmanager
def _writer_transaction():
    """Context manager for write transactions reusing _writer_conn under _write_lock."""
    with _write_lock:
        conn = _get_writer_conn()
        try:
            yield conn
            conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise


def _connect(timeout: float = 10.0) -> _PooledConnection:
    """Returns a pooled reader connection. Calling .close() releases it back to the pool."""
    return _reader_pool.acquire(timeout=timeout)


@contextlib.contextmanager
def _reader_connection(timeout: float = 10.0):
    """Context manager acquiring a reader connection from the pool and returning it on exit."""
    conn = _connect(timeout=timeout)
    try:
        yield conn
    finally:
        conn.close()


def generate_channel_token() -> str:
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(12))


def init_db():
    _invalidate_away_cache()
    _invalidate_admin_fp_cache()
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        
        # Performance & Concurrency PRAGMAs
        cursor.execute("PRAGMA journal_mode = WAL")
        cursor.execute("PRAGMA synchronous = NORMAL")
        cursor.execute("PRAGMA busy_timeout = 5000")
        cursor.execute("PRAGMA cache_size = -4000")
        
        # Config table for admin_dc_email, admin_dc_fingerprint, last_run, etc.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS config (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        ''')

        # Chats table to track when the bot started monitoring a group
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS chats (
                chat_id INTEGER PRIMARY KEY,
                monitored_since REAL,
                autokick_days INTEGER DEFAULT 0
            )
        ''')

        cursor.execute("PRAGMA table_info(chats)")
        columns = [info[1] for info in cursor.fetchall()]
        if "autokick_days" not in columns:
            cursor.execute("ALTER TABLE chats ADD COLUMN autokick_days INTEGER DEFAULT 0")
        if "last_autokick_warn_at" not in columns:
            cursor.execute("ALTER TABLE chats ADD COLUMN last_autokick_warn_at REAL DEFAULT 0")

        # Autokick warnings tracking (per chat and contact)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS autokick_warnings (
                chat_id INTEGER,
                contact_id INTEGER,
                warned_at REAL,
                PRIMARY KEY (chat_id, contact_id)
            )
        ''')

        # Autokick ignored cryptographic fingerprints
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS autokick_ignored_fingerprints (
                fingerprint TEXT PRIMARY KEY,
                note TEXT,
                added_at REAL
            )
        ''')

        # Banned people (/ban): by key fingerprint, as an address can change
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS banned_fingerprints (
                fingerprint TEXT PRIMARY KEY,
                contact_id INTEGER,
                name TEXT,
                addr TEXT,
                banned_at REAL
            )
        ''')

        # Transport statistics
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS transport_stats (
                addr TEXT PRIMARY KEY,
                msgs_sent INTEGER DEFAULT 0,
                msgs_received INTEGER DEFAULT 0,
                last_sent_at INTEGER,
                last_received_at INTEGER
            )
        ''')

        # Catalog chats table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS catalog_chats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_id INTEGER UNIQUE,
                name TEXT,
                description TEXT,
                is_private INTEGER DEFAULT 0,
                member_count INTEGER DEFAULT 0,
                invite_link TEXT,
                invite_msg_id INTEGER,
                welcome_enabled INTEGER DEFAULT 0,
                welcome_text TEXT
            )
        ''')

        # Upgrade existing table schema if necessary
        cursor.execute("PRAGMA table_info(catalog_chats)")
        columns = [info[1] for info in cursor.fetchall()]
        if "member_count" not in columns:
            cursor.execute("ALTER TABLE catalog_chats ADD COLUMN member_count INTEGER DEFAULT 0")
        if "invite_link" not in columns:
            cursor.execute("ALTER TABLE catalog_chats ADD COLUMN invite_link TEXT")
        if "invite_msg_id" not in columns:
            cursor.execute("ALTER TABLE catalog_chats ADD COLUMN invite_msg_id INTEGER")
        if "welcome_enabled" not in columns:
            cursor.execute("ALTER TABLE catalog_chats ADD COLUMN welcome_enabled INTEGER DEFAULT 0")
        if "welcome_text" not in columns:
            cursor.execute("ALTER TABLE catalog_chats ADD COLUMN welcome_text TEXT")
        # User submissions: 'pending' rows are hidden from /chats until reviewed.
        # Existing rows (all added by the admin) default to 'approved'.
        if "status" not in columns:
            cursor.execute("ALTER TABLE catalog_chats ADD COLUMN status TEXT DEFAULT 'approved'")
        if "submitted_by" not in columns:
            cursor.execute("ALTER TABLE catalog_chats ADD COLUMN submitted_by INTEGER")
        if "submitted_at" not in columns:
            cursor.execute("ALTER TABLE catalog_chats ADD COLUMN submitted_at REAL")

        # Catalog channels table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS catalog_channels (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_id INTEGER UNIQUE,
                name TEXT,
                description TEXT,
                member_count INTEGER DEFAULT 0,
                invite_link TEXT,
                token TEXT UNIQUE,
                is_deleted INTEGER DEFAULT 0,
                deleted_at REAL,
                is_public INTEGER DEFAULT 1
            )
        ''')

        cursor.execute("PRAGMA table_info(catalog_channels)")
        channel_cols = [row[1] for row in cursor.fetchall()]
        if "token" not in channel_cols:
            cursor.execute("ALTER TABLE catalog_channels ADD COLUMN token TEXT")
        if "is_deleted" not in channel_cols:
            cursor.execute("ALTER TABLE catalog_channels ADD COLUMN is_deleted INTEGER DEFAULT 0")
        if "deleted_at" not in channel_cols:
            cursor.execute("ALTER TABLE catalog_channels ADD COLUMN deleted_at REAL")
        if "is_public" not in channel_cols:
            cursor.execute("ALTER TABLE catalog_channels ADD COLUMN is_public INTEGER DEFAULT 1")
        if "status" not in channel_cols:
            cursor.execute("ALTER TABLE catalog_channels ADD COLUMN status TEXT DEFAULT 'approved'")
        if "submitted_by" not in channel_cols:
            cursor.execute("ALTER TABLE catalog_channels ADD COLUMN submitted_by INTEGER")
        if "submitted_at" not in channel_cols:
            cursor.execute("ALTER TABLE catalog_channels ADD COLUMN submitted_at REAL")
        # 0 = listed in /dchannels only, without web preview, RSS and ActivityPub.
        # Used for channels submitted by someone who is not their owner: the invite
        # link is public anyway, mirroring the posts to the web is not.
        if "web_enabled" not in channel_cols:
            cursor.execute("ALTER TABLE catalog_channels ADD COLUMN web_enabled INTEGER DEFAULT 1")
        # 1 = a group (members write), 0 = a broadcast channel or not known yet (rows from before 2.58.0;
        # channels.mark_existing_mirrored_groups sets it once at startup). A group is mirrored to the web
        # only when the bot admin turns it on; the review preview does not show it either (audit #11).
        if "is_group" not in channel_cols:
            cursor.execute("ALTER TABLE catalog_channels ADD COLUMN is_group INTEGER DEFAULT 0")

        # Backfill tokens for any channels without one
        cursor.execute("SELECT id FROM catalog_channels WHERE token IS NULL")
        for row in cursor.fetchall():
            tok = generate_channel_token()
            cursor.execute("UPDATE catalog_channels SET token = ? WHERE id = ?", (tok, row[0]))

        cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_catalog_channels_token ON catalog_channels(token)")

        # Catalog channel posts table (cached feed for web preview and RSS)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS catalog_channel_posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_id INTEGER,
                msg_id INTEGER UNIQUE,
                from_name TEXT,
                text TEXT,
                media_type TEXT,
                media_filename TEXT,
                media_path TEXT,
                timestamp REAL,
                created_at REAL
            )
        ''')
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_channel_posts_chat_time ON catalog_channel_posts(chat_id, timestamp DESC)")

        # ActivityPub: RSA keypairs for channel actors
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ap_actor_keys (
                token TEXT PRIMARY KEY,
                private_key_pem TEXT NOT NULL,
                public_key_pem TEXT NOT NULL,
                created_at REAL NOT NULL
            )
        ''')

        # ActivityPub: remote Fediverse followers
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ap_followers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_token TEXT NOT NULL,
                follower_actor_id TEXT NOT NULL,
                follower_inbox TEXT NOT NULL,
                follower_shared_inbox TEXT,
                follower_public_key TEXT,
                created_at REAL NOT NULL,
                UNIQUE(actor_token, follower_actor_id)
            )
        ''')
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_ap_followers_token ON ap_followers(actor_token)")
        try:
            cursor.execute("ALTER TABLE ap_followers ADD COLUMN follower_public_key TEXT")
        except sqlite3.OperationalError:
            pass
        try:  # deliveries to this follower's inbox that failed in a row (audit #5)
            cursor.execute("ALTER TABLE ap_followers ADD COLUMN failed_deliveries INTEGER DEFAULT 0")
        except sqlite3.OperationalError:
            pass
        try:  # when the current run of failed deliveries began (NULL: no run)
            cursor.execute("ALTER TABLE ap_followers ADD COLUMN first_failed_at REAL")
        except sqlite3.OperationalError:
            pass

        # Pending join requests table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS pending_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                catalog_id INTEGER,
                chat_id INTEGER,
                requester_contact_id INTEGER,
                requester_name TEXT,
                message TEXT,
                created_at REAL,
                approved INTEGER DEFAULT 0
            )
        ''')

        # Contact first-seen tracking
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS contact_first_seen (
                contact_id INTEGER PRIMARY KEY,
                first_seen_at REAL
            )
        ''')

        # When a contact was added to a group, as told by the "member added" message
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS chat_member_added (
                chat_id INTEGER,
                contact_id INTEGER,
                added_at REAL,
                PRIMARY KEY (chat_id, contact_id)
            )
        ''')

        # CMPing monitoring: tracked server domains
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cmping_monitors (
                domain TEXT PRIMARY KEY,
                added_at REAL
            )
        ''')

        # CMPing monitoring: chats subscribed to alerts
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cmping_report_chats (
                chat_id INTEGER PRIMARY KEY,
                enabled_at REAL
            )
        ''')

        # CMPing monitoring: results persistence
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cmping_results (
                src TEXT,
                dst TEXT,
                success INTEGER,
                error TEXT,
                avg REAL,
                checked_at REAL,
                PRIMARY KEY (src, dst)
            )
        ''')

        # CMPing monitoring: history of pings
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cmping_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src TEXT,
                dst TEXT,
                avg REAL,
                checked_at REAL
            )
        ''')

        # CMPing monitoring: incidents
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cmping_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                status TEXT NOT NULL DEFAULT 'ongoing',
                started_at INTEGER NOT NULL,
                resolved_at INTEGER,
                summary TEXT
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_cmping_incidents_status ON cmping_incidents(status)')

        # CMPing monitoring: incident message IDs per chat
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cmping_incident_messages (
                incident_id INTEGER NOT NULL,
                chat_id INTEGER NOT NULL,
                msg_id INTEGER,
                PRIMARY KEY (incident_id, chat_id)
            )
        ''')

        # CMPing monitoring: downtime events history
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cmping_downtime_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                server TEXT NOT NULL,
                went_down_at INTEGER NOT NULL,
                went_up_at INTEGER,
                error_msg TEXT,
                incident_id INTEGER
            )
        ''')
        # Ensure columns exist in cmping_downtime_events
        cursor.execute("PRAGMA table_info(cmping_downtime_events)")
        cols_cmp = [row[1] for row in cursor.fetchall()]
        if "incident_id" not in cols_cmp:
            cursor.execute("ALTER TABLE cmping_downtime_events ADD COLUMN incident_id INTEGER")
        if "error_msg" not in cols_cmp:
            cursor.execute("ALTER TABLE cmping_downtime_events ADD COLUMN error_msg TEXT")

        cursor.execute('CREATE INDEX IF NOT EXISTS idx_cmping_downtime_server ON cmping_downtime_events(server)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_cmping_downtime_incident ON cmping_downtime_events(incident_id)')

        # Relay domains of a contact (from get_contact_encryption_info), refreshed at most once a day.
        # Domains only, comma separated, lower case: no full addresses are stored.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS contact_relays (
                contact_id INTEGER PRIMARY KEY,
                domains TEXT,
                updated_at REAL
            )
        ''')

        # Relay notes ("your relay is down") sent, at most one per contact and domain every few hours
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS relay_note_sent (
                contact_id INTEGER NOT NULL,
                domain TEXT NOT NULL,
                sent_at REAL NOT NULL,
                PRIMARY KEY (contact_id, domain)
            )
        ''')

        # Away status tracking table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS away_status (
                contact_id INTEGER PRIMARY KEY,
                away_text TEXT,
                updated_at REAL
            )
        ''')

        # Away notifications tracking table (debounce)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS away_notifications (
                away_user_id INTEGER,
                recipient_id INTEGER,
                away_updated_at REAL,
                PRIMARY KEY (away_user_id, recipient_id, away_updated_at)
            )
        ''')

        # CMCall monitor: latest result per directed pair
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cmcall_results (
                src TEXT,
                dst TEXT,
                success INTEGER,
                stage TEXT,
                error TEXT,
                rtt_ms REAL,
                loss_pct REAL,
                jitter_ms REAL,
                signaling_ms REAL,
                checked_at REAL,
                PRIMARY KEY (src, dst)
            )
        ''')
        # CMCall monitor: per-relay call health (ok / degraded / down / n/a)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cmcall_servers (
                server TEXT PRIMARY KEY,
                status TEXT,
                error TEXT,
                since REAL,
                turn TEXT,
                degraded_streak INTEGER DEFAULT 0,
                updated_at REAL
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cmcall_skip (
                server TEXT PRIMARY KEY,
                added_at REAL
            )
        ''')
        # Uptime quorum verdicts (verdict.py): bound Uptime nodes, and per relay the third state
        # "unreachable from this node, reachable from other regions" (kind: cmping / cmcall)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS uptime_sources (
                fingerprint TEXT PRIMARY KEY,
                addr TEXT,
                name TEXT,
                chat_id INTEGER,
                state TEXT,
                bound_at INTEGER,
                last_ok_at INTEGER,
                fail_streak INTEGER DEFAULT 0,
                last_error TEXT,
                version TEXT,
                caps TEXT,
                node_name TEXT
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cmping_verdicts (
                host TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'cmping',
                state TEXT,
                since INTEGER,
                checked_at INTEGER,
                source TEXT,
                detail TEXT,
                streak INTEGER DEFAULT 0,
                cycle INTEGER,
                PRIMARY KEY (host, kind)
            )
        ''')
        try:  # rows of a development database made before the column existed
            cursor.execute("ALTER TABLE cmping_verdicts ADD COLUMN cycle INTEGER")
        except sqlite3.OperationalError:
            pass
        # CMCall monitor: down/degraded episodes and their alert messages
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cmcall_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                server TEXT,
                kind TEXT,
                error TEXT,
                started_at REAL,
                ended_at REAL
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cmcall_event_messages (
                event_id INTEGER,
                chat_id INTEGER,
                msg_id INTEGER,
                PRIMARY KEY (event_id, chat_id)
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_cmcall_events_server ON cmcall_events(server, started_at)')

        # Meeting radio: stations the admin added with /radioadd
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS meet_radio_streams (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT UNIQUE,
                name TEXT,
                added_at REAL
            )
        ''')

        # Groups made by /newgroup for users, until they are in use (audit #8): counted for the daily
        # caps, and deleted when the bot is still alone in them after NEWGROUP_UNUSED_HOURS
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS created_groups (
                chat_id INTEGER PRIMARY KEY,
                creator_contact_id INTEGER,
                created_at REAL
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_created_groups_created ON created_groups(created_at)')

        # Echo call service log (one row per answered call)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS call_echo_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                contact_id INTEGER,
                chat_id INTEGER,
                started_at REAL,
                duration_s REAL,
                connected INTEGER,
                path TEXT,
                loss_pct REAL,
                rtt_ms REAL,
                jitter_ms REAL,
                voice_s REAL,
                end_reason TEXT,
                error TEXT,
                caller_turn TEXT,
                caller_domain TEXT
            )
        ''')
        cursor.execute("PRAGMA table_info(call_echo_log)")
        columns = [info[1] for info in cursor.fetchall()]
        # caller_turn: TURN servers the caller's app got a relay address from
        # (comma separated host names, "" = none); caller_domain: the domain of
        # the caller's address. NULL for calls logged before 2.25.0.
        for col in ("caller_turn", "caller_domain"):
            if col not in columns:
                cursor.execute(f"ALTER TABLE call_echo_log ADD COLUMN {col} TEXT")
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_call_echo_started ON call_echo_log(started_at)')

        # Group FAQ: one answer per (chat, topic). `tag` is the normalized lookup
        # key (casefolded, single spaces), `display_tag` keeps the spelling it was
        # saved with. The answer is a full copy (text + a file under data/faq/),
        # never a reference to the original message: messages on the device are
        # deleted after 36 hours (delete_device_after).
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS faq_entries (
                chat_id INTEGER,
                tag TEXT,
                display_tag TEXT,
                text TEXT,
                file_path TEXT,
                viewtype TEXT,
                author_id INTEGER,
                created_at REAL,
                updated_at REAL,
                PRIMARY KEY (chat_id, tag)
            )
        ''')

        # Catalog submissions log: rate limits and history (rows stay after a
        # rejection, the catalog entry itself is removed)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS catalog_submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT,
                catalog_id INTEGER,
                chat_id INTEGER,
                submitter_id INTEGER,
                submitter_addr TEXT,
                name TEXT,
                status TEXT DEFAULT 'pending',
                reason TEXT,
                created_at REAL,
                decided_at REAL
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_catalog_submissions_submitter ON catalog_submissions(submitter_id, created_at)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_catalog_submissions_item ON catalog_submissions(kind, catalog_id)')

        # Reports against listed catalog entries, one per reporter and entry
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS catalog_reports (
                kind TEXT,
                catalog_id INTEGER,
                reporter_id INTEGER,
                reason TEXT,
                created_at REAL,
                PRIMARY KEY (kind, catalog_id, reporter_id)
            )
        ''')

        report_cols = {r[1] for r in cursor.execute("PRAGMA table_info(catalog_reports)")}
        if "reporter_fp" not in report_cols:
            cursor.execute("ALTER TABLE catalog_reports ADD COLUMN reporter_fp TEXT")
        # Reports the admin answered by keeping the entry: they count no more, and their reporters cannot report
        # it again. A table of their own, so that a version before 2.61.0 does not count them after a rollback.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS catalog_reports_dismissed (
                kind TEXT,
                catalog_id INTEGER,
                reporter_id INTEGER,
                reporter_fp TEXT,
                PRIMARY KEY (kind, catalog_id, reporter_id)
            )
        ''')
        # NULL = no hold. Else the channel was removed and submitted again and waits for approval: the value is
        # its web mirroring switch from before
        if "held_web_enabled" not in {r[1] for r in cursor.execute("PRAGMA table_info(catalog_channels)")}:
            cursor.execute("ALTER TABLE catalog_channels ADD COLUMN held_web_enabled INTEGER")
        # 1 = hidden after reports. Unlike a new submission waiting for review, a channel without web
        # mirroring stays off the web while it is hidden.
        if "reported_hidden" not in {r[1] for r in cursor.execute("PRAGMA table_info(catalog_channels)")}:
            cursor.execute("ALTER TABLE catalog_channels ADD COLUMN reported_hidden INTEGER DEFAULT 0")
            cursor.execute("UPDATE catalog_channels SET reported_hidden = 1 WHERE status = 'pending' AND id IN "
                           "(SELECT catalog_id FROM catalog_reports WHERE kind = 'channel')")

        if not cursor.execute("SELECT 1 FROM config WHERE key = 'ap_foreign_inboxes_dropped'").fetchone():
            _drop_foreign_ap_inboxes(conn)
            cursor.execute("INSERT INTO config (key, value) VALUES ('ap_foreign_inboxes_dropped', '1')")

        # Contacts banned from submitting (by address: contact ids are per account)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS catalog_banned_submitters (
                addr TEXT PRIMARY KEY,
                contact_id INTEGER,
                reason TEXT,
                created_at REAL
            )
        ''')

        # Additional query performance indexes
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_autokick_warnings_chat ON autokick_warnings(chat_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_pending_requests_chat ON pending_requests(chat_id, approved)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_pending_requests_requester ON pending_requests(requester_contact_id, chat_id, approved)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_away_notif_updated ON away_notifications(away_updated_at)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_cmping_history_checked ON cmping_history(checked_at)')
    _secure_db_file_permissions()


def set_config(key: str, value: str):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)", (key, str(value)))
    _invalidate_admin_fp_cache()


def get_config(key: str) -> str:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM config WHERE key = ?", (key,))
        row = cursor.fetchone()
        return row[0] if row else None

def get_chat_monitored_since(chat_id: int) -> float:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT monitored_since FROM chats WHERE chat_id = ?", (chat_id,))
        row = cursor.fetchone()
        return row[0] if row else None

def get_all_chats_info() -> dict:
    """{chat_id: (monitored_since, autokick_days)} for every row of `chats`, in one query."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT chat_id, monitored_since, autokick_days FROM chats")
        return {r[0]: (r[1], r[2] or 0) for r in cursor.fetchall()}


def set_chats_monitored_since_many(chat_ids, timestamp: float):
    """Start monitoring several chats in one transaction (existing rows are only filled in when empty)."""
    rows = [(cid, timestamp) for cid in chat_ids]
    if not rows:
        return
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.executemany("INSERT OR IGNORE INTO chats (chat_id, monitored_since, autokick_days) VALUES (?, ?, 0)", rows)
        cursor.executemany("UPDATE chats SET monitored_since = ? WHERE chat_id = ? AND monitored_since IS NULL",
                           [(timestamp, cid) for cid in chat_ids])


def set_chat_monitored_since(chat_id: int, timestamp: float):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM chats WHERE chat_id = ?", (chat_id,))
        if cursor.fetchone():
            cursor.execute("UPDATE chats SET monitored_since = ? WHERE chat_id = ?", (timestamp, chat_id))
        else:
            cursor.execute("INSERT INTO chats (chat_id, monitored_since, autokick_days) VALUES (?, ?, 0)", (chat_id, timestamp))


def set_chat_autokick(chat_id: int, days: int):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM chats WHERE chat_id = ?", (chat_id,))
        if cursor.fetchone():
            cursor.execute("UPDATE chats SET autokick_days = ? WHERE chat_id = ?", (days, chat_id))
        else:
            cursor.execute("INSERT INTO chats (chat_id, monitored_since, autokick_days) VALUES (?, ?, ?)", (chat_id, time.time(), days))


def get_chat_autokick(chat_id: int) -> int:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT autokick_days FROM chats WHERE chat_id = ?", (chat_id,))
        row = cursor.fetchone()
        return row[0] if (row and row[0] is not None) else 0

def get_all_autokick_chats() -> list[tuple[int, int]]:
    """Return list of (chat_id, autokick_days) where autokick_days > 0."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT chat_id, autokick_days FROM chats WHERE autokick_days > 0")
        rows = cursor.fetchall()
        return [(r[0], r[1]) for r in rows]

def get_chat_last_autokick_warn_at(chat_id: int) -> float:
    """Get the timestamp of the last 24h daily autokick warning broadcast in this chat."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT last_autokick_warn_at FROM chats WHERE chat_id = ?", (chat_id,))
        row = cursor.fetchone()
        return row[0] if (row and row[0] is not None) else 0.0

def set_chat_last_autokick_warn_at(chat_id: int, timestamp: float):
    """Set the timestamp of the last 24h daily autokick warning broadcast in this chat."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM chats WHERE chat_id = ?", (chat_id,))
        if cursor.fetchone():
            cursor.execute("UPDATE chats SET last_autokick_warn_at = ? WHERE chat_id = ?", (timestamp, chat_id))
        else:
            cursor.execute("INSERT INTO chats (chat_id, monitored_since, autokick_days, last_autokick_warn_at) VALUES (?, ?, 0, ?)", (chat_id, time.time(), timestamp))


def record_autokick_warning(chat_id: int, contact_id: int, timestamp: float):
    """Record that an autokick warning was issued for a contact in a chat."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO autokick_warnings (chat_id, contact_id, warned_at) VALUES (?, ?, ?)",
            (chat_id, contact_id, timestamp)
        )


def get_autokick_warning(chat_id: int, contact_id: int) -> float | None:
    """Get the timestamp when an autokick warning was issued for a contact in a chat."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT warned_at FROM autokick_warnings WHERE chat_id = ? AND contact_id = ?", (chat_id, contact_id))
        row = cursor.fetchone()
        return row[0] if row else None

def get_autokick_warnings_for_chat(chat_id: int) -> dict:
    """{contact_id: warned_at} for one chat, in one query."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT contact_id, warned_at FROM autokick_warnings WHERE chat_id = ?", (chat_id,))
        return {r[0]: r[1] for r in cursor.fetchall()}


def clear_autokick_warning(chat_id: int, contact_id: int):
    """Clear the autokick warning for a contact in a chat (e.g. if they spoke or were kicked)."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM autokick_warnings WHERE chat_id = ? AND contact_id = ?", (chat_id, contact_id))


def clear_autokick_warnings_many(chat_id: int, contact_ids):
    """Clear the warnings of several contacts in one chat, in one transaction."""
    rows = [(chat_id, cid) for cid in contact_ids]
    if not rows:
        return
    with _writer_transaction() as conn:
        conn.executemany("DELETE FROM autokick_warnings WHERE chat_id = ? AND contact_id = ?", rows)


def restart_chat_monitoring(chat_id: int, timestamp: float):
    """Monitoring of the chat starts anew at `timestamp`: its warnings are dropped."""
    with _writer_transaction() as conn:
        conn.execute("UPDATE chats SET monitored_since = ? WHERE chat_id = ?", (timestamp, chat_id))
        conn.execute("DELETE FROM autokick_warnings WHERE chat_id = ?", (chat_id,))


def clear_chat_autokick_warnings(chat_id: int):
    """Clear all autokick warnings for a chat."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM autokick_warnings WHERE chat_id = ?", (chat_id,))


def add_autokick_ignored_fingerprint(fingerprint: str, note: str = "") -> bool:
    """Add a cryptographic fingerprint to the autokick ignore list."""
    clean_fp = fingerprint.strip().replace(" ", "").replace(":", "").upper()
    if not clean_fp:
        return False
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO autokick_ignored_fingerprints (fingerprint, note, added_at) VALUES (?, ?, ?)",
            (clean_fp, note.strip(), time.time())
        )
    return True


def remove_autokick_ignored_fingerprint(fingerprint: str) -> bool:
    """Remove a cryptographic fingerprint from the autokick ignore list. Returns True if removed."""
    clean_fp = fingerprint.strip().replace(" ", "").replace(":", "").upper()
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM autokick_ignored_fingerprints WHERE fingerprint = ?", (clean_fp,))
        affected = cursor.rowcount > 0
    return affected


def is_fingerprint_autokick_ignored(fingerprint: str) -> bool:
    """Check if a cryptographic fingerprint is in the autokick ignore list."""
    if not fingerprint:
        return False
    clean_fp = fingerprint.strip().replace(" ", "").replace(":", "").upper()
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM autokick_ignored_fingerprints WHERE fingerprint = ?", (clean_fp,))
        row = cursor.fetchone()
        return bool(row)

def get_all_autokick_ignored_fingerprints(limit: int = 1000) -> list[tuple[str, str, float]]:
    """Return all ignored fingerprints as [(fingerprint, note, added_at), ...]."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT fingerprint, note, added_at FROM autokick_ignored_fingerprints ORDER BY added_at ASC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        return [(r[0], r[1] or "", float(r[2])) for r in rows]

def _clean_fp(fingerprint: str) -> str:
    return (fingerprint or "").strip().replace(" ", "").replace(":", "").upper()


def add_banned_fingerprint(fingerprint: str, contact_id: int | None = None, name: str = "", addr: str = "") -> bool:
    """Ban a key fingerprint (keeps the first ban's date). False if it was banned already or empty."""
    fp = _clean_fp(fingerprint)
    if not fp:
        return False
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM banned_fingerprints WHERE fingerprint = ?", (fp,))
        if cursor.fetchone():
            cursor.execute("UPDATE banned_fingerprints SET contact_id = COALESCE(?, contact_id) WHERE fingerprint = ?",
                           (contact_id, fp))
            return False
        cursor.execute(
            "INSERT INTO banned_fingerprints (fingerprint, contact_id, name, addr, banned_at) VALUES (?, ?, ?, ?, ?)",
            (fp, contact_id, name.strip(), addr.strip(), time.time()))
    return True


def remove_banned_fingerprint(fingerprint: str) -> bool:
    fp = _clean_fp(fingerprint)
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM banned_fingerprints WHERE fingerprint = ?", (fp,))
        return cursor.rowcount > 0


def is_fingerprint_banned(fingerprint: str) -> bool:
    fp = _clean_fp(fingerprint)
    if not fp:
        return False
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM banned_fingerprints WHERE fingerprint = ?", (fp,))
        return cursor.fetchone() is not None


def get_all_banned(limit: int | None = None) -> list[dict]:
    """[{fingerprint, contact_id, name, addr, banned_at}, ...], oldest first."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT fingerprint, contact_id, name, addr, banned_at FROM banned_fingerprints "
                       "ORDER BY banned_at ASC LIMIT ?", (-1 if limit is None else limit,))
        return [{"fingerprint": r[0], "contact_id": r[1], "name": r[2] or "", "addr": r[3] or "",
                 "banned_at": float(r[4] or 0)} for r in cursor.fetchall()]


def count_banned() -> int:
    """The number of bans, without loading policy rows."""
    with _reader_connection() as conn:
        return conn.execute("SELECT COUNT(*) FROM banned_fingerprints").fetchone()[0]


def claim_admin(email: str, fingerprint: str) -> bool:
    """Atomically bind both admin fields only while neither is configured."""
    if not email or not fingerprint:
        raise ValueError("Admin email and fingerprint are required")
    with _writer_transaction() as conn:
        # Acquire SQLite's write lock before checking, including across processes.
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT 1 FROM config WHERE key IN ('admin_dc_email', 'admin_dc_fingerprint') "
                        "AND COALESCE(value, '') != '' LIMIT 1").fetchone():
            return False
        conn.executemany("INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)",
                         (("admin_dc_email", email), ("admin_dc_fingerprint", fingerprint)))
    _invalidate_admin_fp_cache()
    return True


# The admin check runs for many contacts in a pass; the fingerprint is read from the config table at
# most every 30 s (set_config and claim_admin drop the copy; set_admin.py in another process is
# picked up within the 30 s).
_ADMIN_FP_TTL = 30.0
_admin_fp_cache: tuple | None = None  # (read_at, db_path, value)


def _invalidate_admin_fp_cache():
    global _admin_fp_cache
    _admin_fp_cache = None


def get_admin_fingerprint():
    """Get the saved admin DC fingerprint."""
    global _admin_fp_cache
    cached = _admin_fp_cache
    if cached and cached[1] == DB_PATH and time.time() - cached[0] < _ADMIN_FP_TTL:
        return cached[2]
    value = get_config("admin_dc_fingerprint")
    _admin_fp_cache = (time.time(), DB_PATH, value)
    return value


def set_admin_fingerprint(fp):
    """Set the admin DC fingerprint."""
    set_config("admin_dc_fingerprint", fp)


def get_contact_first_seen(contact_id: int) -> float:
    """Get the timestamp when the bot first saw this contact. Returns None if unknown."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT first_seen_at FROM contact_first_seen WHERE contact_id = ?", (contact_id,))
        row = cursor.fetchone()
        return row[0] if row else None

def get_contacts_first_seen(contact_ids) -> dict:
    """{contact_id: first_seen_at} for the known ones among contact_ids (chunked IN queries)."""
    ids = list(dict.fromkeys(contact_ids))
    out = {}
    with _reader_connection() as conn:
        cursor = conn.cursor()
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            cursor.execute(
                f"SELECT contact_id, first_seen_at FROM contact_first_seen WHERE contact_id IN ({','.join('?' * len(chunk))})",
                chunk)
            out.update({r[0]: r[1] for r in cursor.fetchall()})
    return out


def ensure_contact_first_seen(contact_id: int, timestamp: float):
    """Record first-seen time for a contact if not already known (INSERT OR IGNORE)."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR IGNORE INTO contact_first_seen (contact_id, first_seen_at) VALUES (?, ?)",
            (contact_id, timestamp)
        )
_transport_stats_buffer: dict[str, dict[str, int]] = {}
_transport_stats_lock = threading.Lock()
_last_transport_flush = time.time()
TRANSPORT_FLUSH_INTERVAL = 30.0  # seconds


def ensure_contacts_first_seen_batch(contact_ids: list[int], timestamp: float):
    """Record first-seen time for multiple contacts in a single transaction (INSERT OR IGNORE)."""
    if not contact_ids:
        return
    rows = [(cid, timestamp) for cid in contact_ids]
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.executemany(
            "INSERT OR IGNORE INTO contact_first_seen (contact_id, first_seen_at) VALUES (?, ?)",
            rows
        )


def record_member_added(chat_id: int, contact_id: int, timestamp: float):
    """A contact was added to a group: remember when (the latest addition wins) and, if the contact
    is new to the bot, its first-seen time."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("INSERT OR IGNORE INTO contact_first_seen (contact_id, first_seen_at) VALUES (?, ?)",
                       (contact_id, timestamp))
        cursor.execute("INSERT OR REPLACE INTO chat_member_added (chat_id, contact_id, added_at) VALUES (?, ?, ?)",
                       (chat_id, contact_id, timestamp))


def get_member_since(chat_id: int, contact_ids, now: float, own_id: int) -> dict:
    """{contact_id: the latest of first-seen, the recorded addition to this group and the recorded
    addition of own_id (the bot) to it} for every id.
    Contacts without a first-seen time get `now`, stored before the result is returned. One read
    connection and at most one write transaction, however many ids."""
    ids = list(dict.fromkeys(contact_ids))
    first_seen, added = {}, {}
    with _reader_connection() as conn:
        cursor = conn.cursor()
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            cursor.execute(
                f"SELECT contact_id, first_seen_at FROM contact_first_seen WHERE contact_id IN ({','.join('?' * len(chunk))})",
                chunk)
            first_seen.update(cursor.fetchall())
        cursor.execute("SELECT contact_id, added_at FROM chat_member_added WHERE chat_id = ?", (chat_id,))
        added.update(cursor.fetchall())
    ensure_contacts_first_seen_batch([cid for cid in ids if first_seen.get(cid) is None], now)
    own_added = added.get(own_id) or 0
    return {cid: max(first_seen.get(cid) or now, added.get(cid) or 0, own_added) for cid in ids}


def increment_transport_sent(addr: str):
    """Increment the sent counter for a transport address (buffered in memory)."""
    if not addr or not isinstance(addr, str):
        return
    now = int(time.time())
    should_flush = False
    with _transport_stats_lock:
        if addr not in _transport_stats_buffer:
            _transport_stats_buffer[addr] = {"sent": 0, "recv": 0, "last_sent": 0, "last_recv": 0}
        _transport_stats_buffer[addr]["sent"] += 1
        _transport_stats_buffer[addr]["last_sent"] = now
        global _last_transport_flush
        if now - _last_transport_flush >= TRANSPORT_FLUSH_INTERVAL:
            should_flush = True
    if should_flush:
        flush_transport_stats()


def increment_transport_received(addr: str):
    """Increment the received counter for a transport address (buffered in memory)."""
    if not addr or not isinstance(addr, str):
        return
    now = int(time.time())
    should_flush = False
    with _transport_stats_lock:
        if addr not in _transport_stats_buffer:
            _transport_stats_buffer[addr] = {"sent": 0, "recv": 0, "last_sent": 0, "last_recv": 0}
        _transport_stats_buffer[addr]["recv"] += 1
        _transport_stats_buffer[addr]["last_recv"] = now
        global _last_transport_flush
        if now - _last_transport_flush >= TRANSPORT_FLUSH_INTERVAL:
            should_flush = True
    if should_flush:
        flush_transport_stats()


def flush_transport_stats():
    """Flush buffered transport stats to the database in a single transaction."""
    global _last_transport_flush
    with _transport_stats_lock:
        if not _transport_stats_buffer:
            _last_transport_flush = time.time()
            return
        pending = dict(_transport_stats_buffer)
        _transport_stats_buffer.clear()
        _last_transport_flush = time.time()

    with _writer_transaction() as conn:
        cursor = conn.cursor()
        for addr, counts in pending.items():
            sent = counts["sent"]
            recv = counts["recv"]
            last_s = counts["last_sent"] or None
            last_r = counts["last_recv"] or None
            cursor.execute('''
                INSERT INTO transport_stats (addr, msgs_sent, msgs_received, last_sent_at, last_received_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(addr) DO UPDATE SET
                    msgs_sent = msgs_sent + excluded.msgs_sent,
                    msgs_received = msgs_received + excluded.msgs_received,
                    last_sent_at = COALESCE(excluded.last_sent_at, transport_stats.last_sent_at),
                    last_received_at = COALESCE(excluded.last_received_at, transport_stats.last_received_at)
            ''', (addr, sent, recv, last_s, last_r))


def get_all_transport_stats(limit: int = 100) -> list[dict]:
    """Get statistics for all tracked transports (flushes buffer first)."""
    flush_transport_stats()
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM transport_stats ORDER BY msgs_sent + msgs_received DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]

def cleanup_old_records(retention_days: int = 30) -> dict[str, int]:
    """Prune historical tables to keep database compact and performant.
    Returns count of removed rows per table.
    """
    now = time.time()
    cutoff_ts = now - (retention_days * 86400)
    cleaned = {}
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        
        # 1. Old away notifications (debounce tracking)
        cursor.execute("DELETE FROM away_notifications WHERE away_updated_at < ?", (cutoff_ts,))
        cleaned["away_notifications"] = cursor.rowcount
        
        # 2. Old cmping history
        cursor.execute("DELETE FROM cmping_history WHERE checked_at < ?", (cutoff_ts,))
        cleaned["cmping_history"] = cursor.rowcount

        # 3. Clean autokick warnings for chats where autokick is disabled
        cursor.execute("""
            DELETE FROM autokick_warnings 
            WHERE chat_id NOT IN (SELECT chat_id FROM chats WHERE autokick_days > 0)
        """)
        cleaned["autokick_warnings"] = cursor.rowcount

        # 4. Join requests: decided ones and forgotten open ones after 30 days
        cursor.execute("DELETE FROM pending_requests WHERE created_at < ?", (cutoff_ts,))
        cleaned["pending_requests"] = cursor.rowcount

    return cleaned


def add_catalog_chat(chat_id: int, name: str, description: str, member_count: int):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT OR REPLACE INTO catalog_chats (chat_id, name, description, member_count)
            VALUES (?, ?, ?, ?)
        ''', (chat_id, name, description, member_count))


def remove_catalog_chat(chat_id: int):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM catalog_chats WHERE chat_id = ?", (chat_id,))


def get_all_catalog_chats(limit: int = 500, approved_only: bool = False) -> list[dict]:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        if approved_only:
            cursor.execute("SELECT * FROM catalog_chats WHERE COALESCE(status, 'approved') = 'approved' ORDER BY id ASC LIMIT ?", (limit,))
        else:
            cursor.execute("SELECT * FROM catalog_chats ORDER BY id ASC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]

def get_catalog_chat_by_chat_id(chat_id: int) -> dict:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM catalog_chats WHERE chat_id = ?", (chat_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

def get_catalog_chat_by_id(catalog_id: int) -> dict:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM catalog_chats WHERE id = ?", (catalog_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

def update_catalog_chat_privacy(chat_id: int, is_private: int):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE catalog_chats SET is_private = ? WHERE chat_id = ?", (is_private, chat_id))


def update_catalog_chat_member_count(chat_id: int, member_count: int):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE catalog_chats SET member_count = ? WHERE chat_id = ?", (member_count, chat_id))


def update_catalog_chat_invite_link(chat_id: int, invite_link: str, invite_msg_id: int = None):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE catalog_chats SET invite_link = ?, invite_msg_id = ? WHERE chat_id = ?", (invite_link, invite_msg_id, chat_id))


def get_all_monitored_chats() -> list[int]:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT chat_id FROM chats")
        rows = cursor.fetchall()
        return [r[0] for r in rows]

def add_pending_request(catalog_id: int, chat_id: int, requester_contact_id: int, requester_name: str, message: str) -> int:
    import time
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO pending_requests (catalog_id, chat_id, requester_contact_id, requester_name, message, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (catalog_id, chat_id, requester_contact_id, requester_name, message, time.time()))
        request_id = cursor.lastrowid
        return request_id


def add_pending_request_once(catalog_id: int, chat_id: int, requester_contact_id: int, requester_name: str,
                             message: str, max_age_seconds: float) -> tuple[int, bool]:
    """(request_id, created): the requester's open request for this chat when there is a recent one
    (created=False), else a new one. The check and the insert are one transaction. An open request
    older than max_age_seconds counts as forgotten and does not block a new one."""
    now = time.time()
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id FROM pending_requests WHERE requester_contact_id = ? AND chat_id = ? AND approved = 0 "
            "AND created_at >= ? ORDER BY id DESC LIMIT 1",
            (requester_contact_id, chat_id, now - max_age_seconds))
        row = cursor.fetchone()
        if row:
            return row[0], False
        cursor.execute(
            "INSERT INTO pending_requests (catalog_id, chat_id, requester_contact_id, requester_name, message, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (catalog_id, chat_id, requester_contact_id, requester_name, message, now))
        return cursor.lastrowid, True


def record_created_group(chat_id: int, creator_contact_id: int):
    with _writer_transaction() as conn:
        conn.execute("INSERT OR REPLACE INTO created_groups (chat_id, creator_contact_id, created_at) VALUES (?, ?, ?)",
                     (chat_id, creator_contact_id, time.time()))


def count_created_groups(since: float, creator_contact_id: int | None = None) -> int:
    with _reader_connection() as conn:
        if creator_contact_id is None:
            row = conn.execute("SELECT COUNT(*) FROM created_groups WHERE created_at >= ?", (since,)).fetchone()
        else:
            row = conn.execute("SELECT COUNT(*) FROM created_groups WHERE created_at >= ? AND creator_contact_id = ?",
                               (since, creator_contact_id)).fetchone()
        return row[0]


def get_created_groups_before(timestamp: float, limit: int = 200) -> list[int]:
    """Chat ids of /newgroup groups created before `timestamp` and not yet checked."""
    with _reader_connection() as conn:
        rows = conn.execute("SELECT chat_id FROM created_groups WHERE created_at < ? ORDER BY created_at LIMIT ?",
                            (timestamp, limit)).fetchall()
        return [r[0] for r in rows]


def remove_created_group(chat_id: int):
    with _writer_transaction() as conn:
        conn.execute("DELETE FROM created_groups WHERE chat_id = ?", (chat_id,))


def get_pending_request(request_id: int) -> dict:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM pending_requests WHERE id = ?", (request_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

def approve_pending_request(request_id: int):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE pending_requests SET approved = 1 WHERE id = ?", (request_id,))


def decline_pending_request(request_id: int):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE pending_requests SET approved = 2 WHERE id = ?", (request_id,))


def update_catalog_chat_welcome(chat_id: int, welcome_enabled: int, welcome_text: str):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE catalog_chats SET welcome_enabled = ?, welcome_text = ? WHERE chat_id = ?", 
                       (welcome_enabled, welcome_text, chat_id))


def get_or_create_channel_token(chat_id: int) -> str:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT token FROM catalog_channels WHERE chat_id = ?", (chat_id,))
        row = cursor.fetchone()
        if row and row[0]:
            return row[0]
        while True:
            token = generate_channel_token()
            try:
                cursor.execute("UPDATE catalog_channels SET token = ? WHERE chat_id = ?", (token, chat_id))
                return token
            except sqlite3.IntegrityError:
                continue


def add_catalog_channel(chat_id: int, name: str, description: str, member_count: int, invite_link: str, token: str = None, is_public: int = 1,
                        hold_address: bool = False) -> str:
    """hold_address: a user submits a removed channel again. It keeps its web address, keys and followers,
    and the address serves nothing until the bot admin approves (held_web_enabled keeps the old switch)."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT token FROM catalog_channels WHERE chat_id = ?", (chat_id,))
        existing = cursor.fetchone()
        if existing and existing[0]:
            token = existing[0]
        elif not token:
            while True:
                candidate = generate_channel_token()
                cursor.execute("SELECT 1 FROM catalog_channels WHERE token = ?", (candidate,))
                if not cursor.fetchone():
                    token = candidate
                    break

        cursor.execute('''
            INSERT INTO catalog_channels (chat_id, name, description, member_count, invite_link, token, is_deleted, deleted_at, is_public)
            VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?)
            ON CONFLICT(chat_id) DO UPDATE SET
                name=excluded.name,
                description=excluded.description,
                member_count=excluded.member_count,
                invite_link=excluded.invite_link,
                token=COALESCE(catalog_channels.token, excluded.token),
                -- A re-added (previously removed) channel takes the new visibility,
                -- a live one keeps whatever the admin set. Right-hand side sees the old row.
                is_public=CASE WHEN catalog_channels.is_deleted = 1 THEN excluded.is_public
                               ELSE COALESCE(catalog_channels.is_public, excluded.is_public) END,
                -- A re-added channel starts over as an admin entry; the user
                -- submission path marks it pending again right after this insert.
                status=CASE WHEN catalog_channels.is_deleted = 1 THEN 'approved' ELSE catalog_channels.status END,
                web_enabled=CASE WHEN catalog_channels.is_deleted = 1 THEN 1 ELSE catalog_channels.web_enabled END,
                submitted_by=CASE WHEN catalog_channels.is_deleted = 1 THEN NULL ELSE catalog_channels.submitted_by END,
                is_group=CASE WHEN catalog_channels.is_deleted = 1 THEN 0 ELSE catalog_channels.is_group END,
                reported_hidden=CASE WHEN catalog_channels.is_deleted = 1 THEN 0 ELSE catalog_channels.reported_hidden END,
                held_web_enabled=CASE WHEN catalog_channels.is_deleted = 0 THEN catalog_channels.held_web_enabled
                                      WHEN ? THEN COALESCE(catalog_channels.web_enabled, 1) END,
                is_deleted=0,
                deleted_at=NULL
        ''', (chat_id, name, description, member_count, invite_link, token, 1 if is_public else 0,
              1 if hold_address else 0))
        return token


def set_catalog_channel_public(catalog_id: int, is_public: int) -> bool:
    """Set whether a catalog channel is publicly visible in catalog and landing page."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE catalog_channels SET is_public = ? WHERE id = ? AND is_deleted = 0", (1 if is_public else 0, catalog_id))
        return cursor.rowcount > 0


def set_catalog_channel_public_by_chat_id(chat_id: int, is_public: int) -> bool:
    """Set whether a catalog channel is publicly visible in catalog and landing page by chat_id."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE catalog_channels SET is_public = ? WHERE chat_id = ? AND is_deleted = 0", (1 if is_public else 0, chat_id))
        return cursor.rowcount > 0


def update_catalog_channel_name(chat_id: int, name: str) -> bool:
    """Update the display name of a catalog channel (follows renames in Delta Chat)."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE catalog_channels SET name = ? WHERE chat_id = ?", (name, chat_id))
        return cursor.rowcount > 0


def update_catalog_channel_description(catalog_id: int, description: str) -> bool:
    """Update the description of a catalog channel by catalog id (used by /dchanneldesc)."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE catalog_channels SET description = ? WHERE id = ?", (description, catalog_id))
        return cursor.rowcount > 0


def update_catalog_channel_member_count(chat_id: int, member_count: int) -> bool:
    """Update member count for a catalog channel."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE catalog_channels SET member_count = ? WHERE chat_id = ?", (member_count, chat_id))
        return cursor.rowcount > 0


def _remove_channel_media(conn, chat_id):
    paths = [row[0] for row in conn.execute(
        "SELECT media_path FROM catalog_channel_posts WHERE chat_id = ? AND media_path IS NOT NULL", (chat_id,))]
    conn.execute(
        "UPDATE catalog_channel_posts SET media_path = NULL, media_filename = NULL, media_type = 'skipped' "
        "WHERE chat_id = ? AND media_path IS NOT NULL", (chat_id,))
    import channel_media
    for path in paths:
        if not conn.execute("SELECT 1 FROM catalog_channel_posts WHERE media_path = ? LIMIT 1", (path,)).fetchone():
            channel_media.delete_file(path)
    row = conn.execute("SELECT token FROM catalog_channels WHERE chat_id = ?", (chat_id,)).fetchone()
    if row and row[0]:
        retained = conn.execute("SELECT media_path FROM catalog_channel_posts WHERE media_path IS NOT NULL")
        channel_media.remove_channel_files(row[0], [item[0] for item in retained])


def remove_catalog_channel(chat_id: int) -> bool:
    """Soft-delete channel so web preview shows a graceful removal notice."""
    with _writer_transaction() as conn:
        cursor = conn.execute(
            "UPDATE catalog_channels SET is_deleted = 1, deleted_at = ?, "
            "web_enabled = COALESCE(held_web_enabled, web_enabled), held_web_enabled = NULL WHERE chat_id = ?",
            (time.time(), chat_id)
        )
        removed = cursor.rowcount > 0
        _remove_channel_media(conn, chat_id)
        return removed


def restore_removed_channel(chat_id: int):
    """A rejected resubmission: the entry is the removed one again, with its web address as it was."""
    with _writer_transaction() as conn:
        conn.execute(
            "UPDATE catalog_channels SET is_deleted = 1, deleted_at = ?, status = 'approved', is_public = 0, "
            "submitted_by = NULL, web_enabled = COALESCE(held_web_enabled, web_enabled), held_web_enabled = NULL "
            "WHERE chat_id = ?", (time.time(), chat_id))
        _remove_channel_media(conn, chat_id)


def hard_remove_catalog_channel(chat_id: int) -> bool:
    """Permanently delete channel and its cached posts."""
    with _writer_transaction() as conn:
        _prune_channel_posts(conn, chat_id, 0)
        _remove_channel_media(conn, chat_id)
        cursor = conn.execute("DELETE FROM catalog_channels WHERE chat_id = ?", (chat_id,))
        return cursor.rowcount > 0


def get_all_catalog_channels(include_deleted: bool = False, public_only: bool = False, limit: int = 500,
                             web_only: bool = False) -> list[dict]:
    """public_only: listed in /dchannels (is_public = 1, which a pending submission never is).
    web_only: also mirrored to the web (landing page), see channel_web_visible()."""
    where = []
    if not include_deleted:
        where.append("is_deleted = 0")
    if public_only:
        where.append("is_public = 1")
    if web_only:
        where.append("COALESCE(web_enabled, 1) = 1 AND held_web_enabled IS NULL")
    sql = "SELECT * FROM catalog_channels"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id ASC LIMIT ?"
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(sql, (limit,))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]


def get_catalog_channel_by_chat_id(chat_id: int, include_deleted: bool = False) -> dict | None:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        if include_deleted:
            cursor.execute("SELECT * FROM catalog_channels WHERE chat_id = ?", (chat_id,))
        else:
            cursor.execute("SELECT * FROM catalog_channels WHERE chat_id = ? AND is_deleted = 0", (chat_id,))
        row = cursor.fetchone()
        return dict(row) if row else None


def get_catalog_channel_by_id(catalog_id: int, include_deleted: bool = False) -> dict | None:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        if include_deleted:
            cursor.execute("SELECT * FROM catalog_channels WHERE id = ?", (catalog_id,))
        else:
            cursor.execute("SELECT * FROM catalog_channels WHERE id = ? AND is_deleted = 0", (catalog_id,))
        row = cursor.fetchone()
        return dict(row) if row else None


def get_catalog_channel_by_token(token: str) -> dict | None:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM catalog_channels WHERE token = ?", (token,))
        row = cursor.fetchone()
        return dict(row) if row else None


def channel_web_visible(channel: dict | None) -> bool:
    """Whether the web preview, RSS and ActivityPub may show this channel.

    A channel listed without web mirroring (web_enabled = 0) is hidden, except while
    a new submission waits for review: the admin checks it through the secret preview link.
    A channel hidden after reports (reported_hidden) gets no such preview. A group
    (is_group = 1) has no such exception: its members never agreed to a preview.
    """
    if not channel:
        return False
    if channel.get("held_web_enabled") is not None:  # submitted again after its removal, not approved yet
        return False
    if channel.get("web_enabled", 1) in (None, 1):
        return True
    return channel.get("status") == "pending" and not channel.get("is_group") and not channel.get("reported_hidden")


def get_web_channel_by_token(token: str) -> dict | None:
    """get_catalog_channel_by_token() for the web and ActivityPub layer: None for
    channels that must not be mirrored (they look like unknown tokens)."""
    channel = get_catalog_channel_by_token(token)
    return channel if channel_web_visible(channel) else None


# ── Catalog submissions by users ──

def add_catalog_chat_submission(chat_id: int, name: str, description: str, member_count: int,
                                submitter_id: int) -> int:
    """Insert a user-submitted group as pending. Join requests need the members'
    approval (is_private = 1) until the group switches that off with /private off."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO catalog_chats (chat_id, name, description, member_count, is_private,
                                       status, submitted_by, submitted_at)
            VALUES (?, ?, ?, ?, 1, 'pending', ?, ?)
        ''', (chat_id, name, description, member_count, submitter_id, time.time()))
        return cursor.lastrowid


def set_catalog_chat_status(catalog_id: int, status: str) -> bool:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE catalog_chats SET status = ? WHERE id = ?", (status, catalog_id))
        return cursor.rowcount > 0


def set_catalog_channel_is_group(chat_id: int, is_group: bool):
    with _writer_transaction() as conn:
        conn.execute("UPDATE catalog_channels SET is_group = ? WHERE chat_id = ?", (1 if is_group else 0, chat_id))


def set_catalog_channel_submission(chat_id: int, submitter_id: int, web_enabled: bool):
    """Mark a freshly added channel as a pending user submission."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE catalog_channels SET status = 'pending', is_public = 0, submitted_by = ?, "
            "submitted_at = ?, web_enabled = ? WHERE chat_id = ?",
            (submitter_id, time.time(), 1 if web_enabled else 0, chat_id),
        )


def set_catalog_channel_status(catalog_id: int, status: str, reported: bool = False) -> bool:
    """approved -> listed (is_public = 1); pending -> hidden until review. reported: hidden after reports."""
    approved = 1 if status == "approved" else 0
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE catalog_channels SET status = ?, is_public = ?, reported_hidden = ?, "
            "held_web_enabled = CASE WHEN ? THEN NULL ELSE held_web_enabled END WHERE id = ?",
            (status, approved, 1 if reported else 0, approved, catalog_id),
        )
        return cursor.rowcount > 0


def set_catalog_channel_web(catalog_id: int, web_enabled: bool) -> bool:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE catalog_channels SET web_enabled = ? WHERE id = ?", (1 if web_enabled else 0, catalog_id))
        return cursor.rowcount > 0


def get_pending_catalog_items() -> list[dict]:
    """Everything waiting for review, chats and channels, oldest first."""
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT 'chat' AS kind, id, name, submitted_by, submitted_at FROM catalog_chats WHERE status = 'pending' "
            "UNION ALL "
            "SELECT 'channel' AS kind, id, name, submitted_by, submitted_at FROM catalog_channels "
            "WHERE status = 'pending' AND is_deleted = 0 "
            "ORDER BY submitted_at ASC"
        )
        return [dict(r) for r in cursor.fetchall()]


def log_catalog_submission(kind: str, catalog_id: int, chat_id: int, submitter_id: int,
                           submitter_addr: str, name: str, status: str = "pending") -> int:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO catalog_submissions (kind, catalog_id, chat_id, submitter_id, submitter_addr, name, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (kind, catalog_id, chat_id, submitter_id, (submitter_addr or "").lower(), name, status, time.time()))
        return cursor.lastrowid


def get_latest_catalog_submission(kind: str, catalog_id: int) -> dict | None:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM catalog_submissions WHERE kind = ? AND catalog_id = ? ORDER BY id DESC LIMIT 1",
            (kind, catalog_id),
        )
        row = cursor.fetchone()
        return dict(row) if row else None


def decide_catalog_submission(kind: str, catalog_id: int, status: str, reason: str = None):
    """Close the open submission of an entry (approved / auto / rejected)."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE catalog_submissions SET status = ?, reason = ?, decided_at = ? "
            "WHERE kind = ? AND catalog_id = ? AND status = 'pending'",
            (status, reason, time.time(), kind, catalog_id),
        )


def count_catalog_submissions(submitter_id: int = None, since: float = None, pending_only: bool = False) -> int:
    where, args = [], []
    if submitter_id is not None:
        where.append("submitter_id = ?")
        args.append(submitter_id)
    if since is not None:
        where.append("created_at >= ?")
        args.append(since)
    if pending_only:
        where.append("status = 'pending'")
    sql = "SELECT COUNT(*) FROM catalog_submissions"
    if where:
        sql += " WHERE " + " AND ".join(where)
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(sql, args)
        return cursor.fetchone()[0]


def add_catalog_report(kind: str, catalog_id: int, reporter_id: int, reason: str, reporter_fp: str = None) -> bool:
    """False if this reporter (contact, or key fingerprint) already reported the entry."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        for table in ("catalog_reports", "catalog_reports_dismissed"):
            cursor.execute(
                f"SELECT 1 FROM {table} WHERE kind = ? AND catalog_id = ? AND (reporter_id = ? OR reporter_fp = ?)",
                (kind, catalog_id, reporter_id, reporter_fp))
            if cursor.fetchone():
                return False
        cursor.execute(
            "INSERT INTO catalog_reports (kind, catalog_id, reporter_id, reason, created_at, reporter_fp) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (kind, catalog_id, reporter_id, reason, time.time(), reporter_fp),
        )
        return True


def get_catalog_reports(kind: str, catalog_id: int) -> list[dict]:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM catalog_reports WHERE kind = ? AND catalog_id = ? ORDER BY created_at ASC",
            (kind, catalog_id),
        )
        return [dict(r) for r in cursor.fetchall()]


def dismiss_catalog_reports(kind: str, catalog_id: int):
    """The admin keeps the entry: its reports are moved aside."""
    with _writer_transaction() as conn:
        conn.execute("INSERT OR IGNORE INTO catalog_reports_dismissed (kind, catalog_id, reporter_id, reporter_fp) "
                     "SELECT kind, catalog_id, reporter_id, reporter_fp FROM catalog_reports "
                     "WHERE kind = ? AND catalog_id = ?", (kind, catalog_id))
        conn.execute("DELETE FROM catalog_reports WHERE kind = ? AND catalog_id = ?", (kind, catalog_id))


def clear_catalog_reports(kind: str, catalog_id: int):
    """The entry is rejected: nothing about its reports is kept (its number may be used again)."""
    with _writer_transaction() as conn:
        for table in ("catalog_reports", "catalog_reports_dismissed"):
            conn.execute(f"DELETE FROM {table} WHERE kind = ? AND catalog_id = ?", (kind, catalog_id))


def ban_catalog_submitter(addr: str, contact_id: int = None, reason: str = None):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO catalog_banned_submitters (addr, contact_id, reason, created_at) VALUES (?, ?, ?, ?)",
            ((addr or "").lower().strip(), contact_id, reason, time.time()),
        )


def unban_catalog_submitter(addr: str) -> bool:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM catalog_banned_submitters WHERE addr = ?", ((addr or "").lower().strip(),))
        return cursor.rowcount > 0


def is_catalog_submitter_banned(addr: str = None, contact_id: int = None) -> bool:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT 1 FROM catalog_banned_submitters WHERE addr = ? OR (contact_id IS NOT NULL AND contact_id = ?)",
            ((addr or "").lower().strip(), contact_id if contact_id is not None else -1),
        )
        return cursor.fetchone() is not None


def save_channel_post(chat_id: int, msg_id: int, from_name: str = "", text: str = "",
                      media_type: str = None, media_filename: str = None,
                      media_path: str = None, timestamp: float = None) -> bool:
    if timestamp is None:
        timestamp = time.time()
    created_at = time.time()
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO catalog_channel_posts 
            (chat_id, msg_id, from_name, text, media_type, media_filename, media_path, timestamp, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(msg_id) DO UPDATE SET
                from_name=excluded.from_name,
                text=excluded.text,
                media_type=COALESCE(excluded.media_type, catalog_channel_posts.media_type),
                media_filename=COALESCE(excluded.media_filename, catalog_channel_posts.media_filename),
                media_path=COALESCE(excluded.media_path, catalog_channel_posts.media_path),
                timestamp=excluded.timestamp
        ''', (chat_id, msg_id, from_name, text, media_type, media_filename, media_path, timestamp, created_at))
        return True


def get_channel_posts(chat_id: int, limit: int = 50, offset: int = 0) -> list[dict]:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('''
            SELECT * FROM catalog_channel_posts 
            WHERE chat_id = ? 
            ORDER BY timestamp DESC, id DESC 
            LIMIT ? OFFSET ?
        ''', (chat_id, limit, offset))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]


def prune_channel_posts(chat_id: int, keep_count: int = 100):
    with _writer_transaction() as conn:
        return _prune_channel_posts(conn, chat_id, keep_count)


def _prune_channel_posts(conn, chat_id, keep_count):
    cursor = conn.cursor()
    predicate = """chat_id = ? AND id NOT IN (
        SELECT id FROM catalog_channel_posts WHERE chat_id = ?
        ORDER BY timestamp DESC, id DESC LIMIT ?
    )"""
    params = (chat_id, chat_id, keep_count)
    cursor.execute("SELECT media_path FROM catalog_channel_posts WHERE " + predicate, params)
    paths = [row[0] for row in cursor.fetchall() if row[0]]
    cursor.execute("DELETE FROM catalog_channel_posts WHERE " + predicate, params)
    removed = cursor.rowcount
    import channel_media
    for path in paths:
        cursor.execute("SELECT 1 FROM catalog_channel_posts WHERE media_path = ? LIMIT 1", (path,))
        if not cursor.fetchone():
            channel_media.delete_file(path)
    return removed


_NOT_MIRRORED_GROUP_CHATS = ("SELECT chat_id FROM catalog_channels "
                             "WHERE is_group = 1 AND COALESCE(web_enabled, 1) = 0")


def purge_unmirrored_group_posts(batch_size: int = 500, pause: float = 0.05) -> dict[str, int]:
    """Delete the stored posts of every group catalog channel whose web mirroring is off, with their media
    files. RSS items and ActivityPub outbox items are rendered from these rows, so they go with them.
    Same removal as _prune_channel_posts: rows first, then a file only when no surviving post still
    references it. Batches of `batch_size` posts, one transaction each, on the one writer connection;
    each batch is 1 select, 1 delete and 1 check of the batch's file paths. Safe to repeat and to
    interrupt: whatever is left is found again. Returns {"channels", "posts", "files"} removed/touched."""
    import channel_media
    done = {"channels": 0, "posts": 0, "files": 0}
    with _writer_transaction() as conn:
        done["channels"] = conn.execute(
            "SELECT COUNT(DISTINCT chat_id) FROM catalog_channel_posts WHERE chat_id IN ("
            + _NOT_MIRRORED_GROUP_CHATS + ")").fetchone()[0]
    while done["channels"]:
        with _writer_transaction() as conn:
            rows = conn.execute(
                "SELECT id, media_path FROM catalog_channel_posts WHERE chat_id IN ("
                + _NOT_MIRRORED_GROUP_CHATS + ") LIMIT ?", (batch_size,)).fetchall()
            if not rows:
                break
            conn.execute("DELETE FROM catalog_channel_posts WHERE id IN (%s)" % ",".join("?" * len(rows)),
                         [r[0] for r in rows])
            paths = sorted({r[1] for r in rows if r[1]})
            kept = set()
            if paths:
                kept = {r[0] for r in conn.execute(
                    "SELECT DISTINCT media_path FROM catalog_channel_posts WHERE media_path IN (%s)"
                    % ",".join("?" * len(paths)), paths)}
            for path in paths:
                if path not in kept:
                    channel_media.delete_file(path)
                    done["files"] += 1
            done["posts"] += len(rows)
        if pause:
            time.sleep(pause)
    return done


def update_catalog_chat_description(catalog_id: int, description: str):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE catalog_chats SET description = ? WHERE id = ?", (description, catalog_id))


def get_total_channel_posts_count() -> int:
    """Get total count of all posts stored in the catalog_channel_posts table."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM catalog_channel_posts")
        row = cursor.fetchone()
        return row[0] if row else 0
# --- CMPing monitoring functions ---



def add_cmping_monitor(domain: str):
    """Add a server domain to cmping monitoring."""
    import time
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR IGNORE INTO cmping_monitors (domain, added_at) VALUES (?, ?)",
            (domain.strip().lower(), time.time())
        )


def remove_cmping_monitor(domain: str) -> bool:
    """Remove a server domain from cmping monitoring. Returns True if removed."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM cmping_monitors WHERE domain = ?", (domain.strip().lower(),))
        removed = cursor.rowcount > 0
        return removed


def get_all_cmping_monitors() -> list[str]:
    """Get all monitored server domains."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT domain FROM cmping_monitors ORDER BY added_at ASC")
        rows = cursor.fetchall()
        return [r[0] for r in rows]

def is_cmping_monitor(domain: str) -> bool:
    """Check if a domain is in cmping monitoring."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM cmping_monitors WHERE domain = ?", (domain.strip().lower(),))
        row = cursor.fetchone()
        return row is not None

def add_cmping_report_chat(chat_id: int):
    """Subscribe a chat to cmping monitoring alerts."""
    import time
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO cmping_report_chats (chat_id, enabled_at) VALUES (?, ?)",
            (chat_id, time.time())
        )


def remove_cmping_report_chat(chat_id: int) -> bool:
    """Unsubscribe a chat from cmping monitoring alerts. Returns True if removed."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM cmping_report_chats WHERE chat_id = ?", (chat_id,))
        removed = cursor.rowcount > 0
        return removed


def get_all_cmping_report_chats() -> list[int]:
    """Get all chat IDs subscribed to cmping monitoring alerts."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT chat_id FROM cmping_report_chats")
        rows = cursor.fetchall()
        return [r[0] for r in rows]

def is_cmping_report_chat(chat_id: int) -> bool:
    """Check if a chat is subscribed to cmping monitoring alerts."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM cmping_report_chats WHERE chat_id = ?", (chat_id,))
        row = cursor.fetchone()
        return row is not None

def get_cmping_report_chat_enabled_at(chat_id: int) -> float:
    """Get the timestamp when a chat was subscribed to cmping monitoring."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT enabled_at FROM cmping_report_chats WHERE chat_id = ?", (chat_id,))
        row = cursor.fetchone()
        return row[0] if row else None

# --- CMPing results persistence ---

def save_cmping_result(src: str, dst: str, success: bool, error: str, avg: float, checked_at: float):
    """Save or update a cmping test result in the database."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO cmping_results (src, dst, success, error, avg, checked_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (src.strip().lower(), dst.strip().lower(), 1 if success else 0, error, avg, checked_at)
        )


def get_all_cmping_results(limit: int = 500) -> dict:
    """Load latest cmping results from the database."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT src, dst, success, error, avg, checked_at FROM cmping_results ORDER BY checked_at DESC LIMIT ?",
            (limit,)
        )
        rows = cursor.fetchall()

        results = {}
        for r in rows:
            src, dst, success, error, avg, checked_at = r
            results[(src, dst)] = {
                "success": bool(success),
                "error": error,
                "avg": avg,
                "checked_at": checked_at
            }
        return results

def delete_cmping_results_for_domain(domain: str):
    """Delete all results involving a specific domain."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "DELETE FROM cmping_results WHERE src = ? OR dst = ?",
            (domain.strip().lower(), domain.strip().lower())
        )
# --- CMPing history persistence ---


def add_cmping_history(src: str, dst: str, avg: float, checked_at: float):
    """Add a successful cmping measurement to history and keep the database small."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO cmping_history (src, dst, avg, checked_at) VALUES (?, ?, ?, ?)",
            (src.strip().lower(), dst.strip().lower(), avg, checked_at)
        )
        # Keep table limited to the last 5000 records
        cursor.execute(
            """
            DELETE FROM cmping_history WHERE id NOT IN (
                SELECT id FROM cmping_history ORDER BY checked_at DESC LIMIT 5000
            )
            """
        )


def get_average_ping_for_server(domain: str, limit: int = 100) -> tuple:
    """Calculate the average ping in ms for a server based on its last N measurements.
    Returns a tuple (avg_ping_ms, count). If no measurements, returns (None, 0).
    """
    with _reader_connection() as conn:
        cursor = conn.cursor()
        # Find latest N measurements where server was src or dst
        cursor.execute(
            """
            SELECT avg FROM cmping_history
            WHERE src = ? OR dst = ?
            ORDER BY checked_at DESC
            LIMIT ?
            """,
            (domain.strip().lower(), domain.strip().lower(), limit)
        )
        rows = cursor.fetchall()
        
        if not rows:
            return None, 0
            
        pings = [r[0] for r in rows]
        return sum(pings) / len(pings), len(pings)

def get_average_pings_for_servers(domains, limit: int = 100) -> dict:
    """get_average_ping_for_server for many servers in one query.

    Returns {domain: (avg_ping_ms, count)} for the domains that have measurements; the average
    covers each server's last `limit` measurements as source or destination."""
    wanted = sorted({d.strip().lower() for d in domains if d and d.strip()})
    if not wanted:
        return {}
    marks = ",".join("?" * len(wanted))
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            f"""
            SELECT server, AVG(avg), COUNT(*) FROM (
                SELECT server, avg,
                       ROW_NUMBER() OVER (PARTITION BY server ORDER BY checked_at DESC) AS rn
                FROM (
                    SELECT src AS server, avg, checked_at FROM cmping_history WHERE src IN ({marks})
                    UNION ALL
                    SELECT dst AS server, avg, checked_at FROM cmping_history
                    WHERE dst IN ({marks}) AND dst IS NOT src
                )
            ) WHERE rn <= ? GROUP BY server
            """,
            (*wanted, *wanted, limit)
        )
        return {row[0]: (row[1], row[2]) for row in cursor.fetchall()}

def delete_cmping_history_for_domain(domain: str):
    """Delete all history records involving a specific domain."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "DELETE FROM cmping_history WHERE src = ? OR dst = ?",
            (domain.strip().lower(), domain.strip().lower())
        )
# --- CMPing Incidents & Downtime History ---


def create_cmping_incident(started_at: int = None) -> int:
    if started_at is None:
        started_at = int(time.time())
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO cmping_incidents (status, started_at) VALUES ('ongoing', ?)",
            (started_at,)
        )
        incident_id = cursor.lastrowid
        return incident_id


def get_active_cmping_incident() -> dict | None:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM cmping_incidents WHERE status = 'ongoing' ORDER BY id DESC LIMIT 1"
        )
        row = cursor.fetchone()
        return dict(row) if row else None

def get_all_active_cmping_incidents(limit: int = 100) -> list[dict]:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM cmping_incidents WHERE status = 'ongoing' ORDER BY id ASC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]

def get_active_cmping_incident_for_outage(outage_time: int, max_gap_seconds: int = 3600, allow_reopen: bool = True) -> dict | None:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        if allow_reopen:
            cursor.execute('''
                SELECT i.*, 
                       MAX(COALESCE(de.went_down_at, i.started_at)) as last_down_at,
                       COALESCE(i.resolved_at, MAX(COALESCE(de.went_up_at, de.went_down_at, i.started_at))) as last_event_at
                FROM cmping_incidents i
                LEFT JOIN cmping_downtime_events de ON de.incident_id = i.id
                GROUP BY i.id
                HAVING (? - last_event_at) <= ? AND (? >= last_event_at)
                ORDER BY (CASE WHEN i.status = 'ongoing' THEN 0 ELSE 1 END), i.id DESC LIMIT 1
            ''', (outage_time, max_gap_seconds, outage_time))
        else:
            cursor.execute('''
                SELECT i.*, 
                       MAX(COALESCE(de.went_down_at, i.started_at)) as last_down_at
                FROM cmping_incidents i
                LEFT JOIN cmping_downtime_events de ON de.incident_id = i.id
                WHERE i.status = 'ongoing'
                GROUP BY i.id
                HAVING (? - last_down_at) <= ? AND (? >= last_down_at)
                ORDER BY i.id DESC LIMIT 1
            ''', (outage_time, max_gap_seconds, outage_time))
        row = cursor.fetchone()
        return dict(row) if row else None

def reopen_cmping_incident(incident_id: int):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE cmping_incidents SET status = 'ongoing', resolved_at = NULL, summary = NULL WHERE id = ?",
            (incident_id,)
        )


def get_cmping_incident_downtime_events(incident_id: int, limit: int = 500) -> list[dict]:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM cmping_downtime_events WHERE incident_id = ? ORDER BY went_down_at ASC LIMIT ?",
            (incident_id, limit)
        )
        rows = cursor.fetchall()
        return [dict(r) for r in rows]

def get_cmping_incident_affected_servers(incident_id: int, fallback_started_at: int = None) -> list[str]:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT DISTINCT server FROM cmping_downtime_events WHERE incident_id = ?", (incident_id,))
        rows = cursor.fetchall()
        servers = [r[0] for r in rows if r[0]]
        if not servers and fallback_started_at is not None:
            cursor.execute('''
                SELECT DISTINCT server FROM cmping_downtime_events
                WHERE went_down_at >= ? OR went_up_at IS NULL OR went_up_at >= ?
            ''', (fallback_started_at - 60, fallback_started_at))
            rows = cursor.fetchall()
            servers = [r[0] for r in rows if r[0]]
        return servers

def get_cmping_incident_by_id(incident_id: int) -> dict | None:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM cmping_incidents WHERE id = ?",
            (incident_id,)
        )
        row = cursor.fetchone()
        return dict(row) if row else None

def get_recent_cmping_incidents(limit: int = 10) -> list[dict]:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM cmping_incidents ORDER BY id DESC LIMIT ?",
            (limit,)
        )
        rows = cursor.fetchall()
        return [dict(r) for r in rows]

def resolve_cmping_incident(incident_id: int, resolved_at: int = None, summary: str = ""):
    if resolved_at is None:
        resolved_at = int(time.time())
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE cmping_incidents SET status = 'resolved', resolved_at = ?, summary = ? WHERE id = ?",
            (resolved_at, summary, incident_id)
        )


def set_cmping_incident_msg_id(incident_id: int, chat_id: int, msg_id: int):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO cmping_incident_messages (incident_id, chat_id, msg_id) VALUES (?, ?, ?)",
            (incident_id, chat_id, msg_id)
        )


def get_cmping_incident_msg_ids(incident_id: int) -> dict[int, int]:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT chat_id, msg_id FROM cmping_incident_messages WHERE incident_id = ?",
            (incident_id,)
        )
        rows = cursor.fetchall()
        return {r[0]: r[1] for r in rows}

def record_cmping_server_down(server: str, went_down_at: int = None, error_msg: str = ""):
    if went_down_at is None:
        went_down_at = int(time.time())
    server_norm = server.strip().lower()
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id FROM cmping_downtime_events WHERE server = ? AND went_up_at IS NULL",
            (server_norm,)
        )
        row = cursor.fetchone()
        if not row:
            # Check active or recently resolved incident within 1 hour or create new
            cursor.execute('''
                SELECT i.id, i.status,
                       MAX(COALESCE(de.went_down_at, i.started_at)) as last_down_at,
                       COALESCE(i.resolved_at, MAX(COALESCE(de.went_up_at, de.went_down_at, i.started_at))) as last_event_at
                FROM cmping_incidents i
                LEFT JOIN cmping_downtime_events de ON de.incident_id = i.id
                GROUP BY i.id
                HAVING (? - last_event_at) <= 3600 AND (? >= last_event_at)
                ORDER BY (CASE WHEN i.status = 'ongoing' THEN 0 ELSE 1 END), i.id DESC LIMIT 1
            ''', (went_down_at, went_down_at))
            inc_row = cursor.fetchone()
            if inc_row:
                inc_id = inc_row[0]
                inc_status = inc_row[1]
                if inc_status == 'resolved':
                    cursor.execute("UPDATE cmping_incidents SET status = 'ongoing', resolved_at = NULL, summary = NULL WHERE id = ?", (inc_id,))
            else:
                cursor.execute("INSERT INTO cmping_incidents (status, started_at) VALUES ('ongoing', ?)", (went_down_at,))
                inc_id = cursor.lastrowid

            cursor.execute(
                "INSERT INTO cmping_downtime_events (server, went_down_at, went_up_at, error_msg, incident_id) VALUES (?, ?, NULL, ?, ?)",
                (server_norm, went_down_at, error_msg, inc_id)
            )
        else:
            cursor.execute(
                "UPDATE cmping_downtime_events SET error_msg = ? WHERE id = ?",
                (error_msg, row[0])
            )


def record_cmping_server_up(server: str, went_up_at: int = None):
    if went_up_at is None:
        went_up_at = int(time.time())
    server_norm = server.strip().lower()
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE cmping_downtime_events SET went_up_at = ? WHERE server = ? AND went_up_at IS NULL",
            (went_up_at, server_norm)
        )


def get_open_cmping_downtimes(servers) -> dict:
    """Ongoing downtime of the given servers in one query: {server: {"went_down_at", "error_msg"}}.

    A server with no open downtime event is absent. With several open events (should not happen),
    the earliest start is used."""
    wanted = sorted({s.strip().lower() for s in servers if s and s.strip()})
    if not wanted:
        return {}
    marks = ",".join("?" * len(wanted))
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            f"SELECT server, went_down_at, error_msg FROM cmping_downtime_events "
            f"WHERE went_up_at IS NULL AND server IN ({marks}) ORDER BY went_down_at DESC",
            wanted
        )
        result = {}
        for server, went_down_at, error_msg in cursor.fetchall():
            # Rows come newest first, so the earliest open start ends up in the dict
            result[server] = {"went_down_at": went_down_at, "error_msg": error_msg or ""}
        return result


def _join_domains(domains) -> str:
    return ",".join(sorted({d.strip().lower() for d in domains if d and d.strip()}))


def _split_domains(text) -> list[str]:
    return [d for d in (text or "").split(",") if d]


def get_contact_relays(contact_id: int):
    """(domains, updated_at) cached for a contact, or None if never stored."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT domains, updated_at FROM contact_relays WHERE contact_id = ?", (int(contact_id),))
        row = cursor.fetchone()
        if not row:
            return None
        return _split_domains(row[0]), row[1] or 0.0


def get_contact_relays_many(contact_ids) -> dict:
    """{contact_id: (domains, updated_at)} for the given contacts, in one query."""
    ids = sorted({int(c) for c in contact_ids})
    if not ids:
        return {}
    result = {}
    with _reader_connection() as conn:
        cursor = conn.cursor()
        # SQLite allows at least 999 parameters; groups stay far below, but chunk to be safe
        for i in range(0, len(ids), 900):
            chunk = ids[i:i + 900]
            cursor.execute(
                f"SELECT contact_id, domains, updated_at FROM contact_relays WHERE contact_id IN ({','.join('?' * len(chunk))})",
                chunk
            )
            for cid, domains, updated_at in cursor.fetchall():
                result[cid] = (_split_domains(domains), updated_at or 0.0)
    return result


def set_contact_relays(contact_id: int, domains, updated_at: float = None):
    set_contact_relays_many([(contact_id, domains, updated_at)])


def set_contact_relays_many(rows):
    """Stores [(contact_id, domains, updated_at)] in one transaction."""
    now = time.time()
    values = [(int(cid), _join_domains(domains), updated_at if updated_at is not None else now)
              for cid, domains, updated_at in rows]
    if not values:
        return
    with _writer_transaction() as conn:
        conn.executemany(
            "INSERT OR REPLACE INTO contact_relays (contact_id, domains, updated_at) VALUES (?, ?, ?)",
            values
        )


def get_relay_notes_sent(contact_id: int, domains) -> dict:
    """{domain: sent_at} of the relay notes already sent to a contact for these domains."""
    wanted = sorted({d.strip().lower() for d in domains if d and d.strip()})
    if not wanted:
        return {}
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            f"SELECT domain, sent_at FROM relay_note_sent WHERE contact_id = ? AND domain IN ({','.join('?' * len(wanted))})",
            (int(contact_id), *wanted)
        )
        return {row[0]: row[1] for row in cursor.fetchall()}


def mark_relay_notes_sent(contact_id: int, domains, sent_at: float = None):
    sent_at = time.time() if sent_at is None else sent_at
    values = [(int(contact_id), d, sent_at) for d in sorted({d.strip().lower() for d in domains if d and d.strip()})]
    if not values:
        return
    with _writer_transaction() as conn:
        # Rare (a note at most every few hours per contact): drop marks older than a week here
        conn.execute("DELETE FROM relay_note_sent WHERE sent_at < ?", (sent_at - 7 * 24 * 3600,))
        conn.executemany(
            "INSERT OR REPLACE INTO relay_note_sent (contact_id, domain, sent_at) VALUES (?, ?, ?)",
            values
        )


def get_server_cmping_downtime_events(server: str, limit: int = 10) -> list[dict]:
    server_norm = server.strip().lower()
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM cmping_downtime_events WHERE server = ? ORDER BY went_down_at DESC LIMIT ?",
            (server_norm, limit)
        )
        rows = cursor.fetchall()
        return [dict(r) for r in rows]

def get_all_cmping_downtime_events(limit: int = 10) -> list[dict]:
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM cmping_downtime_events ORDER BY went_down_at DESC LIMIT ?",
            (limit,)
        )
        rows = cursor.fetchall()
        return [dict(r) for r in rows]

# The whole away_status table (a few rows) is read once and kept: the away check runs on every
# group message and used to query per member. Rewritten only by set/remove below (one process
# owns the database), so those two drop the copy. Keyed by DB_PATH for the tests.
_away_cache: dict | None = None
_away_cache_path = None
_away_cache_lock = threading.Lock()


def _invalidate_away_cache():
    global _away_cache
    with _away_cache_lock:
        _away_cache = None


def get_all_away_status() -> dict:
    """{contact_id: (away_text, updated_at)} for everyone who is away. One query, then cached."""
    global _away_cache, _away_cache_path
    with _away_cache_lock:
        if _away_cache is not None and _away_cache_path == DB_PATH:
            return _away_cache
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT contact_id, away_text, updated_at FROM away_status")
        data = {r[0]: (r[1], r[2]) for r in cursor.fetchall()}
    with _away_cache_lock:
        _away_cache = data
        _away_cache_path = DB_PATH
    return data


def set_away_status(contact_id: int, away_text: str):
    """Set the away status text for a contact."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO away_status (contact_id, away_text, updated_at) VALUES (?, ?, ?)",
            (contact_id, away_text, time.time())
        )
        # Clear debounce notifications for this user when status updates/resets
        cursor.execute("DELETE FROM away_notifications WHERE away_user_id = ?", (contact_id,))
    _invalidate_away_cache()


def remove_away_status(contact_id: int):
    """Remove the away status for a contact."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "DELETE FROM away_status WHERE contact_id = ?",
            (contact_id,)
        )
        # Clear notifications for this user
        cursor.execute("DELETE FROM away_notifications WHERE away_user_id = ?", (contact_id,))
    _invalidate_away_cache()


def get_away_status(contact_id: int) -> str | None:
    """Get the away status text for a contact, or None if not away."""
    row = get_all_away_status().get(contact_id)
    return row[0] if row else None


def get_away_status_details(contact_id: int) -> tuple[str, float] | None:
    """Get the away status text and updated_at timestamp for a contact, or None if not away."""
    return get_all_away_status().get(contact_id)


def has_notified_away(away_user_id: int, recipient_id: int, away_updated_at: float) -> bool:
    """Check if a recipient has already been notified about this specific away status."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT 1 FROM away_notifications WHERE away_user_id = ? AND recipient_id = ? AND away_updated_at = ?",
            (away_user_id, recipient_id, away_updated_at)
        )
        row = cursor.fetchone()
        return row is not None

def mark_notified_away(away_user_id: int, recipient_id: int, away_updated_at: float):
    """Mark that a recipient has been notified about this specific away status."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO away_notifications (away_user_id, recipient_id, away_updated_at) VALUES (?, ?, ?)",
            (away_user_id, recipient_id, away_updated_at)
        )


def get_away_notified(recipient_id: int) -> set[tuple[int, float]]:
    """{(away user id, away status time)} this recipient was told about already."""
    with _reader_connection() as conn:
        rows = conn.execute("SELECT away_user_id, away_updated_at FROM away_notifications WHERE recipient_id = ?",
                            (recipient_id,)).fetchall()
    return {(r[0], r[1]) for r in rows}


def get_notified_recipients(away_user_id: int) -> list[int]:
    """Get all recipient IDs who were notified about this user's away status."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT recipient_id FROM away_notifications WHERE away_user_id = ?",
            (away_user_id,)
        )
        rows = cursor.fetchall()
        return [r[0] for r in rows]

def delete_cmping_result(src: str, dst: str):
    """Delete a specific cmping result from the database."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "DELETE FROM cmping_results WHERE src = ? AND dst = ?",
            (src.strip().lower(), dst.strip().lower())
        )

# ── ActivityPub Key Management ──

def get_ap_actor_keys(token: str) -> dict | None:
    """Get RSA keypair for an ActivityPub actor by channel token."""
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM ap_actor_keys WHERE token = ?", (token,))
        row = cursor.fetchone()
        return dict(row) if row else None


def save_ap_actor_keys(token: str, private_key_pem: str, public_key_pem: str):
    """Save RSA keypair for an ActivityPub actor."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO ap_actor_keys (token, private_key_pem, public_key_pem, created_at) VALUES (?, ?, ?, ?)",
            (token, private_key_pem, public_key_pem, time.time())
        )


# ── ActivityPub Followers ──

def add_ap_follower(actor_token: str, follower_actor_id: str,
                    follower_inbox: str, follower_shared_inbox: str = None,
                    follower_public_key: str = None):
    """Add a remote Fediverse follower for a channel."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO ap_followers (actor_token, follower_actor_id, follower_inbox, follower_shared_inbox, follower_public_key, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(actor_token, follower_actor_id) DO UPDATE SET
                follower_inbox=excluded.follower_inbox,
                follower_shared_inbox=excluded.follower_shared_inbox,
                failed_deliveries=0,
                follower_public_key=COALESCE(excluded.follower_public_key, ap_followers.follower_public_key)
        ''', (actor_token, follower_actor_id, follower_inbox, follower_shared_inbox, follower_public_key, time.time()))


def count_ap_followers_of_host(actor_token: str, host: str) -> int:
    """Followers of a channel whose actor lives on `host` or below it, on any port (the cap against one
    owner of a domain filling a channel)."""
    host = (host or "").lower()
    esc = host.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    with _reader_connection() as conn:
        row = conn.execute(
            "WITH f AS (SELECT substr(lower(follower_actor_id), instr(follower_actor_id, '://') + 3) AS rest "
            "           FROM ap_followers WHERE actor_token = ?), "
            "     h AS (SELECT substr(rest, 1, instr(rest || '/', '/') - 1) AS netloc FROM f) "
            "SELECT COUNT(*) FROM h WHERE netloc = ? OR netloc LIKE ? ESCAPE '\\' OR netloc LIKE ? ESCAPE '\\' "
            "OR netloc LIKE ? ESCAPE '\\'",
            (actor_token, host, f"%.{esc}", f"{esc}:%", f"%.{esc}:%")).fetchone()
        return row[0]


def _drop_foreign_ap_inboxes(conn):
    """Followers stored before 2.61.0 with an inbox on another host than their actor: they were never sent
    an Accept, and posts must not go there. Runs once."""
    from urllib.parse import urlparse

    def netloc(url):
        try:
            return urlparse(url or "").netloc.lower()
        except ValueError:
            return ""

    drop, unshare = [], []
    for rowid, actor, inbox, shared in conn.execute(
            "SELECT rowid, follower_actor_id, follower_inbox, follower_shared_inbox FROM ap_followers").fetchall():
        own = netloc(actor)
        if netloc(inbox) != own:
            drop.append((rowid,))
        elif shared and netloc(shared) != own:
            unshare.append((rowid,))
    conn.executemany("DELETE FROM ap_followers WHERE rowid = ?", drop)
    conn.executemany("UPDATE ap_followers SET follower_shared_inbox = NULL WHERE rowid = ?", unshare)
    if drop or unshare:
        logging.getLogger("bouncer_bot").info(
            f"ActivityPub: removed {len(drop)} follower(s) and {len(unshare)} shared inbox(es) on foreign hosts")


def has_ap_follower(actor_token: str, follower_actor_id: str) -> bool:
    with _reader_connection() as conn:
        return conn.execute("SELECT 1 FROM ap_followers WHERE actor_token = ? AND follower_actor_id = ?",
                            (actor_token, follower_actor_id)).fetchone() is not None


def record_ap_delivery_results(ok_inboxes, failed_inboxes, max_failures: int,
                               min_failing_seconds: float = 0, now: float | None = None) -> int:
    """After a post was delivered: a success clears the failure count and the time of the first failure
    of the inboxes that took it; a failure adds one and, for the first failure of a run, stores its time.
    The followers of an inbox are deleted only when it failed `max_failures` times in a row AND the run
    has lasted more than `min_failing_seconds` (a week by default in the bot), so a short outage of the
    other side never costs followers. The counter is per inbox, not per channel: channels whose
    followers share an inbox share it, which is right, as the inbox is what is down; the time window
    keeps one busy afternoon from adding up across channels. One transaction, no per-follower query.
    Returns the number of followers deleted."""
    if not ok_inboxes and not failed_inboxes:
        return 0
    now = time.time() if now is None else now
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        for i in range(0, len(ok_inboxes), 400):
            chunk = ok_inboxes[i:i + 400]
            marks = ",".join("?" * len(chunk))
            cursor.execute(f"UPDATE ap_followers SET failed_deliveries = 0, first_failed_at = NULL WHERE "
                           f"(failed_deliveries > 0 OR first_failed_at IS NOT NULL) AND "
                           f"COALESCE(follower_shared_inbox, follower_inbox) IN ({marks})", chunk)
        dropped = 0
        for i in range(0, len(failed_inboxes), 400):
            chunk = failed_inboxes[i:i + 400]
            marks = ",".join("?" * len(chunk))
            cursor.execute(f"UPDATE ap_followers SET failed_deliveries = COALESCE(failed_deliveries, 0) + 1, "
                           f"first_failed_at = COALESCE(first_failed_at, ?) WHERE "
                           f"COALESCE(follower_shared_inbox, follower_inbox) IN ({marks})", (now, *chunk))
            if max_failures > 0:
                cursor.execute(f"DELETE FROM ap_followers WHERE COALESCE(failed_deliveries, 0) >= ? AND "
                               f"first_failed_at IS NOT NULL AND first_failed_at <= ? AND "
                               f"COALESCE(follower_shared_inbox, follower_inbox) IN ({marks})",
                               (max_failures, now - min_failing_seconds, *chunk))
                dropped += cursor.rowcount
        return dropped


def get_follower_public_key(follower_actor_id: str) -> str | None:
    """Get stored public key PEM for a follower actor ID."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT follower_public_key FROM ap_followers WHERE follower_actor_id = ? AND follower_public_key IS NOT NULL LIMIT 1",
            (follower_actor_id,)
        )
        row = cursor.fetchone()
        return row[0] if row and row[0] else None


def remove_ap_follower(actor_token: str, follower_actor_id: str) -> bool:
    """Remove a specific follower from a channel."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "DELETE FROM ap_followers WHERE actor_token = ? AND follower_actor_id = ?",
            (actor_token, follower_actor_id)
        )
        return cursor.rowcount > 0


def remove_ap_followers_by_actor(follower_actor_id: str) -> int:
    """Remove a follower from ALL channels (for Delete(Actor) handling)."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "DELETE FROM ap_followers WHERE follower_actor_id = ?",
            (follower_actor_id,)
        )
        return cursor.rowcount


def get_ap_followers(actor_token: str, limit: int = 5000) -> list[dict]:
    """Get all followers for a channel."""
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM ap_followers WHERE actor_token = ? ORDER BY created_at ASC LIMIT ?",
            (actor_token, limit)
        )
        return [dict(r) for r in cursor.fetchall()]


def get_ap_follower_inboxes(actor_token: str, limit: int = 5000) -> list[dict]:
    """Get deduplicated inbox URLs for delivery. Returns list of {follower_inbox, follower_shared_inbox}."""
    with _reader_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT DISTINCT follower_inbox, follower_shared_inbox FROM ap_followers WHERE actor_token = ? LIMIT ?",
            (actor_token, limit)
        )
        return [dict(r) for r in cursor.fetchall()]


def get_ap_followers_count(actor_token: str) -> int:
    """Get the number of ActivityPub followers for a channel."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT COUNT(*) FROM ap_followers WHERE actor_token = ?",
            (actor_token,)
        )
        return cursor.fetchone()[0]


def delete_ap_actor_keys(token: str) -> bool:
    """Delete RSA keypair for a channel (e.g. on channel removal)."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM ap_actor_keys WHERE token = ?", (token,))
        return cursor.rowcount > 0


def delete_ap_followers_for_channel(actor_token: str) -> int:
    """Delete all followers for a channel (e.g. on channel removal)."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM ap_followers WHERE actor_token = ?", (actor_token,))
        return cursor.rowcount

init_db()


# --- Echo call log ---

_CALL_ECHO_COLUMNS = (
    "contact_id", "chat_id", "started_at", "duration_s", "connected", "path",
    "loss_pct", "rtt_ms", "jitter_ms", "voice_s", "end_reason", "error",
    "caller_turn", "caller_domain",
)
CALL_ECHO_LOG_KEEP = 1000


def add_call_echo_log(contact_id, chat_id, started_at, duration_s, connected, path,
                      loss_pct, rtt_ms, jitter_ms, voice_s, end_reason, error,
                      caller_turn=None, caller_domain=None):
    """Record one answered echo call and keep only the newest CALL_ECHO_LOG_KEEP rows."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            f"INSERT INTO call_echo_log ({', '.join(_CALL_ECHO_COLUMNS)}) "
            f"VALUES ({', '.join('?' * len(_CALL_ECHO_COLUMNS))})",
            (contact_id, chat_id, started_at, duration_s, 1 if connected else 0, path,
             loss_pct, rtt_ms, jitter_ms, voice_s, end_reason, error, caller_turn, caller_domain),
        )
        cursor.execute(
            "DELETE FROM call_echo_log WHERE id NOT IN "
            "(SELECT id FROM call_echo_log ORDER BY id DESC LIMIT ?)",
            (CALL_ECHO_LOG_KEEP,),
        )


def prune_call_echo_log(older_than: float) -> int:
    """Delete echo call log rows that started before `older_than`; return how many."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM call_echo_log WHERE started_at < ?", (older_than,))
        return cursor.rowcount


def get_recent_call_echo_logs(limit: int = 10, contact_id: int | None = None) -> list[dict]:
    """Newest echo calls first, optionally only those of one contact."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        query = f"SELECT {', '.join(_CALL_ECHO_COLUMNS)} FROM call_echo_log"
        params: tuple = ()
        if contact_id is not None:
            query += " WHERE contact_id = ?"
            params = (contact_id,)
        query += " ORDER BY started_at DESC, id DESC LIMIT ?"
        cursor.execute(query, params + (limit,))
        rows = [dict(zip(_CALL_ECHO_COLUMNS, r)) for r in cursor.fetchall()]
    for r in rows:
        r["connected"] = bool(r["connected"])
    return rows


def get_call_echo_aggregate(since: float) -> dict:
    """Totals for echo calls started after `since`: counts, averages, path mix."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT COUNT(*), SUM(connected), AVG(CASE WHEN connected THEN loss_pct END), "
            "AVG(CASE WHEN connected THEN rtt_ms END) FROM call_echo_log WHERE started_at >= ?",
            (since,),
        )
        calls, connected, avg_loss, avg_rtt = cursor.fetchone()
        cursor.execute(
            "SELECT path, COUNT(*) FROM call_echo_log WHERE started_at >= ? AND connected = 1 "
            "GROUP BY path ORDER BY COUNT(*) DESC",
            (since,),
        )
        paths = {p or "?": n for p, n in cursor.fetchall()}
    return {
        "calls": calls or 0,
        "connected": connected or 0,
        "avg_loss_pct": avg_loss,
        "avg_rtt_ms": avg_rtt,
        "paths": paths,
    }


def get_call_echo_turn_aggregate(since: float) -> dict:
    """Callers' TURN servers for echo calls started after `since`.

    {"calls": calls with TURN info, "turn": {host: calls with a relay address
    from it}, "none": calls without any relay address, "none_domains":
    {caller domain: calls}}"""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT caller_turn, caller_domain FROM call_echo_log "
            "WHERE started_at >= ? AND caller_turn IS NOT NULL",
            (since,),
        )
        rows = cursor.fetchall()
    turn: dict = {}
    none_domains: dict = {}
    none = 0
    for caller_turn, domain in rows:
        names = [n for n in (caller_turn or "").split(",") if n]
        if not names:
            none += 1
            key = domain or "?"
            none_domains[key] = none_domains.get(key, 0) + 1
        for n in names:
            turn[n] = turn.get(n, 0) + 1
    order = lambda d: dict(sorted(d.items(), key=lambda kv: (-kv[1], kv[0])))  # noqa: E731
    return {"calls": len(rows), "turn": order(turn), "none": none, "none_domains": order(none_domains)}


# --- CMCall monitor ---

_CMCALL_RESULT_COLS = ("src", "dst", "success", "stage", "error", "rtt_ms", "loss_pct",
                       "jitter_ms", "signaling_ms", "checked_at")


def save_cmcall_result(src: str, dst: str, result: dict):
    """Store the latest `cmcall --json` result for the directed pair src -> dst."""
    stats = result.get("caller_stats") or {}
    echo = stats.get("echo") or {}
    rtps = [(result.get(k) or {}).get("rtp") or {} for k in ("caller_stats", "callee_stats")]
    losses = [r["loss_pct"] for r in rtps if r.get("loss_pct") is not None]
    jitters = [r["jitter_ms"] for r in rtps if r.get("jitter_ms") is not None]
    sig = (result.get("signaling") or {}).get("total_ms")
    with _writer_transaction() as conn:
        conn.cursor().execute(
            f"INSERT OR REPLACE INTO cmcall_results ({', '.join(_CMCALL_RESULT_COLS)}) "
            f"VALUES ({', '.join('?' * len(_CMCALL_RESULT_COLS))})",
            (src.strip().lower(), dst.strip().lower(), 1 if result.get("ok") else 0,
             result.get("stage"), result.get("error"), echo.get("rtt_avg_ms"),
             max(losses) if losses else None, max(jitters) if jitters else None,
             sig, result.get("checked_at") or time.time()),
        )


def get_cmcall_results(limit: int = 30) -> list[dict]:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            f"SELECT {', '.join(_CMCALL_RESULT_COLS)} FROM cmcall_results ORDER BY checked_at DESC LIMIT ?",
            (limit,),
        )
        rows = [dict(zip(_CMCALL_RESULT_COLS, r)) for r in cursor.fetchall()]
    for r in rows:
        r["success"] = bool(r["success"])
    return rows


def get_all_cmcall_servers() -> dict:
    """{server: info dict as get_cmcall_server returns it} for every server with a call status, in one query."""
    cols = ("status", "error", "since", "turn", "degraded_streak", "updated_at")
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(f"SELECT server, {', '.join(cols)} FROM cmcall_servers")
        return {r[0]: dict(zip(cols, r[1:])) for r in cursor.fetchall()}


def get_cmcall_server(server: str) -> dict:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT status, error, since, turn, degraded_streak, updated_at FROM cmcall_servers WHERE server = ?",
            (server.strip().lower(),),
        )
        row = cursor.fetchone()
    if not row:
        return {}
    return dict(zip(("status", "error", "since", "turn", "degraded_streak", "updated_at"), row))


def set_cmcall_server_status(server: str, status: str, error, degraded_streak: int | None = None):
    """Set a relay's call health; `since` moves only when the status changes."""
    server = server.strip().lower()
    now = time.time()
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT status, since, degraded_streak FROM cmcall_servers WHERE server = ?", (server,))
        row = cursor.fetchone()
        if row is None:
            cursor.execute(
                "INSERT INTO cmcall_servers (server, status, error, since, degraded_streak, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (server, status, error, now, degraded_streak or 0, now),
            )
            return
        old_status, since, streak = row
        cursor.execute(
            "UPDATE cmcall_servers SET status = ?, error = ?, since = ?, degraded_streak = ?, updated_at = ? "
            "WHERE server = ?",
            (status, error, since if old_status == status else now,
             streak if degraded_streak is None else degraded_streak, now, server),
        )


def set_cmcall_server_turn(server: str, turn: str):
    server = server.strip().lower()
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("INSERT OR IGNORE INTO cmcall_servers (server, degraded_streak) VALUES (?, 0)", (server,))
        cursor.execute("UPDATE cmcall_servers SET turn = ? WHERE server = ?", (turn, server))


def add_cmcall_skip(server: str):
    with _writer_transaction() as conn:
        conn.cursor().execute(
            "INSERT OR IGNORE INTO cmcall_skip (server, added_at) VALUES (?, ?)",
            (server.strip().lower(), time.time()),
        )


def remove_cmcall_skip(server: str) -> bool:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM cmcall_skip WHERE server = ?", (server.strip().lower(),))
        return cursor.rowcount > 0


def get_cmcall_skipped() -> list[str]:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT server FROM cmcall_skip ORDER BY added_at ASC")
        return [r[0] for r in cursor.fetchall()]


_CMCALL_EVENT_COLS = ("id", "server", "kind", "error", "started_at", "ended_at")


def open_cmcall_event(server: str, kind: str, error, started_at: float) -> int:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO cmcall_events (server, kind, error, started_at) VALUES (?, ?, ?, ?)",
            (server, kind, error, started_at),
        )
        return cursor.lastrowid


def close_cmcall_event(event_id: int, ended_at: float):
    with _writer_transaction() as conn:
        conn.cursor().execute("UPDATE cmcall_events SET ended_at = ? WHERE id = ?", (ended_at, event_id))


def update_cmcall_event_error(event_id: int, error):
    with _writer_transaction() as conn:
        conn.cursor().execute("UPDATE cmcall_events SET error = ? WHERE id = ?", (error, event_id))


def get_cmcall_event(event_id: int) -> dict:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(f"SELECT {', '.join(_CMCALL_EVENT_COLS)} FROM cmcall_events WHERE id = ?", (event_id,))
        row = cursor.fetchone()
    return dict(zip(_CMCALL_EVENT_COLS, row)) if row else {}


def get_open_cmcall_events() -> list[dict]:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(f"SELECT {', '.join(_CMCALL_EVENT_COLS)} FROM cmcall_events WHERE ended_at IS NULL")
        return [dict(zip(_CMCALL_EVENT_COLS, r)) for r in cursor.fetchall()]


def get_cmcall_events(limit: int = 20, server_filter: str | None = None) -> list[dict]:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        query = f"SELECT {', '.join(_CMCALL_EVENT_COLS)} FROM cmcall_events"
        params: tuple = ()
        if server_filter:
            query += " WHERE server LIKE ?"
            params = (f"%{server_filter}%",)
        query += " ORDER BY started_at DESC, id DESC LIMIT ?"
        cursor.execute(query, params + (limit,))
        return [dict(zip(_CMCALL_EVENT_COLS, r)) for r in cursor.fetchall()]


def set_cmcall_event_msg_id(event_id: int, chat_id: int, msg_id: int):
    with _writer_transaction() as conn:
        conn.cursor().execute(
            "INSERT OR REPLACE INTO cmcall_event_messages (event_id, chat_id, msg_id) VALUES (?, ?, ?)",
            (event_id, chat_id, msg_id),
        )


def get_cmcall_event_msg_ids(event_id: int) -> dict[int, int]:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT chat_id, msg_id FROM cmcall_event_messages WHERE event_id = ?", (event_id,))
        return {c: m for c, m in cursor.fetchall()}


# --- Meeting radio stations ---

def add_radio_stream(url: str, name: str) -> int:
    """Add a station; returns its id (the existing one if the URL is already listed)."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM meet_radio_streams WHERE url = ?", (url,))
        row = cursor.fetchone()
        if row:
            return row[0]
        cursor.execute(
            "INSERT INTO meet_radio_streams (url, name, added_at) VALUES (?, ?, ?)",
            (url, name, time.time()),
        )
        return cursor.lastrowid


def get_radio_streams() -> list[dict]:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, url, name FROM meet_radio_streams ORDER BY id")
        return [{"id": r[0], "url": r[1], "name": r[2]} for r in cursor.fetchall()]


def get_radio_stream(stream_id: int) -> dict | None:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, url, name FROM meet_radio_streams WHERE id = ?", (stream_id,))
        r = cursor.fetchone()
    return {"id": r[0], "url": r[1], "name": r[2]} if r else None


def get_radio_stream_by_url(url: str) -> dict | None:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, url, name FROM meet_radio_streams WHERE url = ?", (url,))
        r = cursor.fetchone()
    return {"id": r[0], "url": r[1], "name": r[2]} if r else None


def delete_radio_stream(stream_id: int) -> bool:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM meet_radio_streams WHERE id = ?", (stream_id,))
        return cursor.rowcount > 0


# ── Group FAQ ──

_FAQ_COLUMNS = ("chat_id", "tag", "display_tag", "text", "file_path", "viewtype",
                "author_id", "created_at", "updated_at")


def save_faq_entry(chat_id: int, tag: str, display_tag: str, text: str,
                   file_path: str | None, viewtype: str | None, author_id: int,
                   *, max_topics: int | None = None, max_bytes: int | None = None) -> dict | None:
    """Insert or replace the answer for a topic. Returns the entry it replaced
    (so the caller can delete its old file), or None if the topic is new.
    created_at survives an overwrite; author_id becomes the last saver."""
    now = time.time()
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(f"SELECT {', '.join(_FAQ_COLUMNS)} FROM faq_entries WHERE chat_id = ? AND tag = ?",
                       (chat_id, tag))
        row = cursor.fetchone()
        old = dict(zip(_FAQ_COLUMNS, row)) if row else None
        if max_topics is not None or max_bytes is not None:
            cursor.execute("SELECT tag, display_tag, text, file_path FROM faq_entries WHERE chat_id = ?", (chat_id,))
            entries = cursor.fetchall()
            if old is None and max_topics is not None and len(entries) >= max_topics:
                raise ValueError("This chat has reached its FAQ topic limit. Remove a topic first.")

            def entry_bytes(key, shown, body, path):
                size = sum(len((value or "").encode("utf-8")) for value in (key, shown, body))
                return size + (os.path.getsize(path) if path and os.path.exists(path) else 0)

            total = entry_bytes(tag, display_tag, text, file_path)
            total += sum(entry_bytes(*entry) for entry in entries if entry[0] != tag)
            if max_bytes is not None and total > max_bytes:
                raise ValueError("This chat has reached its FAQ storage limit. Remove a topic first.")
        cursor.execute(
            "INSERT OR REPLACE INTO faq_entries "
            "(chat_id, tag, display_tag, text, file_path, viewtype, author_id, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (chat_id, tag, display_tag, text, file_path, viewtype, author_id,
             old["created_at"] if old else now, now),
        )
    return old


def get_faq_entry(chat_id: int, tag: str) -> dict | None:
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(f"SELECT {', '.join(_FAQ_COLUMNS)} FROM faq_entries WHERE chat_id = ? AND tag = ?",
                       (chat_id, tag))
        row = cursor.fetchone()
    return dict(zip(_FAQ_COLUMNS, row)) if row else None


def get_faq_topics(chat_id: int) -> list[str]:
    """Display names of all topics in a chat, alphabetically."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT display_tag FROM faq_entries WHERE chat_id = ? ORDER BY tag", (chat_id,))
        return [r[0] for r in cursor.fetchall()]


def delete_faq_entry(chat_id: int, tag: str) -> dict | None:
    """Delete a topic. Returns the deleted entry (for file cleanup) or None."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(f"SELECT {', '.join(_FAQ_COLUMNS)} FROM faq_entries WHERE chat_id = ? AND tag = ?",
                       (chat_id, tag))
        row = cursor.fetchone()
        if not row:
            return None
        cursor.execute("DELETE FROM faq_entries WHERE chat_id = ? AND tag = ?", (chat_id, tag))
    return dict(zip(_FAQ_COLUMNS, row))


# ── Uptime quorum verdicts (verdict.py) ──────────────────────────────────────

_UPTIME_SOURCE_COLS = ("fingerprint", "addr", "name", "chat_id", "state", "bound_at", "last_ok_at",
                       "fail_streak", "last_error", "version", "caps", "node_name")
_VERDICT_COLS = ("host", "kind", "state", "since", "checked_at", "source", "detail", "streak", "cycle")


def add_uptime_source(fingerprint: str, addr: str, name: str, chat_id: int, now: int = None):
    """A source waiting for its handshake ('pending'); replaces an older row of the same key."""
    with _writer_transaction() as conn:
        conn.cursor().execute(
            "INSERT OR REPLACE INTO uptime_sources (fingerprint, addr, name, chat_id, state, bound_at, fail_streak) "
            "VALUES (?, ?, ?, ?, 'pending', ?, 0)",
            (fingerprint, addr, name, chat_id, int(now if now is not None else time.time())))


def get_uptime_sources() -> list[dict]:
    """All sources (pending and bound), oldest first, in one query."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(f"SELECT {', '.join(_UPTIME_SOURCE_COLS)} FROM uptime_sources ORDER BY bound_at ASC, fingerprint ASC")
        return [dict(zip(_UPTIME_SOURCE_COLS, r)) for r in cursor.fetchall()]


def bind_uptime_source(fingerprint: str, caps: str, version: str, node_name: str, now: int = None) -> bool:
    now = int(now if now is not None else time.time())
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE uptime_sources SET state = 'bound', caps = ?, version = ?, node_name = ?, bound_at = ?, "
            "last_ok_at = ?, fail_streak = 0, last_error = NULL WHERE fingerprint = ? AND state = 'pending'",
            (caps, version, node_name, now, now, fingerprint))
        return cursor.rowcount > 0


def remove_uptime_source(fingerprint: str) -> bool:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM uptime_sources WHERE fingerprint = ?", (fingerprint,))
        return cursor.rowcount > 0


def set_uptime_source_error(fingerprint: str, error: str):
    with _writer_transaction() as conn:
        conn.cursor().execute("UPDATE uptime_sources SET last_error = ? WHERE fingerprint = ?", (error, fingerprint))


def record_uptime_source_results(results: list[tuple[str, bool, str | None]], now: int = None) -> dict[str, int]:
    """One write for the sources of a request: (fingerprint, answered, error). An answer resets the
    failure streak, anything else adds one. Returns {fingerprint: new fail_streak}."""
    now = int(now if now is not None else time.time())
    streaks = {}
    if not results:
        return streaks
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        for fp, ok, error in results:
            if ok:
                cursor.execute("UPDATE uptime_sources SET last_ok_at = ?, fail_streak = 0, last_error = NULL "
                               "WHERE fingerprint = ?", (now, fp))
            else:
                cursor.execute("UPDATE uptime_sources SET fail_streak = COALESCE(fail_streak, 0) + 1, last_error = ? "
                               "WHERE fingerprint = ?", (error, fp))
            cursor.execute("SELECT fail_streak FROM uptime_sources WHERE fingerprint = ?", (fp,))
            row = cursor.fetchone()
            if row:
                streaks[fp] = row[0] or 0
    return streaks


def set_cmping_verdicts_many(rows: list[dict], delete: list[tuple[str, str]] = ()):
    """Insert or replace verdict rows and delete others ((host, kind) pairs) in ONE write.
    Row keys: _VERDICT_COLS (missing ones are None / 0)."""
    if not rows and not delete:
        return
    data = [(r["host"], r.get("kind", "cmping"), r.get("state"), r.get("since"), r.get("checked_at"),
             r.get("source"), r.get("detail"), r.get("streak", 0), r.get("cycle")) for r in rows]
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        if delete:
            cursor.executemany("DELETE FROM cmping_verdicts WHERE host = ? AND kind = ?", list(delete))
        if data:
            cursor.executemany(
                "INSERT OR REPLACE INTO cmping_verdicts (host, kind, state, since, checked_at, source, detail, streak, cycle) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", data)


def get_cmping_verdicts() -> list[dict]:
    """Every verdict row (both kinds) in one query."""
    with _reader_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(f"SELECT {', '.join(_VERDICT_COLS)} FROM cmping_verdicts")
        return [dict(zip(_VERDICT_COLS, r)) for r in cursor.fetchall()]


def clear_cmping_verdicts():
    with _writer_transaction() as conn:
        conn.cursor().execute("DELETE FROM cmping_verdicts")
