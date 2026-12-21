"""GuardianAI Database - SQLite schema and initialization"""
import hashlib
import hmac
import os
import sqlite3
import stat
import threading
import warnings
from pathlib import Path

from guardian_ai.paths import data_dir

DB_PATH = str(data_dir() / "shield_ai.db")


def _chain_migration_marker(db_path: str) -> Path:
    """Per-database marker, stored with the KMS keys rather than in the
    DB. Once migration has happened, a legacy-looking database at the same
    path is a rollback attempt, not migration input: an attacker with DB
    write access can always rewrite rows into the unkeyed legacy format,
    so the format alone cannot prove 'this install never migrated'."""
    digest = hashlib.sha256(
        str(Path(db_path).resolve()).encode("utf-8")).hexdigest()
    return data_dir() / ".shield_keys" / f"audit_chain_migrated_{digest}"


def _record_chain_migration(db_path: str) -> None:
    """Best-effort migration marker write. The directory already has to be
    owner-writable for the KMS keys; failure here must not make a first
    migration unusable, but a successful write closes the legacy-format
    rollback path on subsequent starts."""
    try:
        path = _chain_migration_marker(db_path)
        if path.exists():
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(path.parent, 0o700)
            except OSError:
                pass
        path.write_text("1\n", encoding="ascii")
        if os.name != "nt":
            os.chmod(path, 0o600)
    except OSError:
        pass


_EXPECTED_TRIGGERS = (
    "audit_no_update", "audit_no_delete",
    "queue_no_update", "queue_no_delete",
    "tasks_no_update", "tasks_no_delete",
)

AGENTS = [
    ("accounting", "llama3:8b"),
    ("legal", "llama3:8b"),
    ("hr", "llama3:8b"),
    ("it", "llama3:8b"),
    ("developer", "llama3:8b"),
    ("medical", "llama3:8b"),
    ("general", "llama3:8b"),
]


def _is_pre_chain_state_db(conn: sqlite3.Connection) -> bool:
    """True only for the shapes a database could legitimately have before
    chain_state/HMAC existed: empty, completely unhashed, or an intact
    legacy bare-sha256 chain. Mixed or already-HMAC-shaped rows are not a
    migration input - re-signing those at startup would make init a
    signing oracle for rewritten data."""
    rows = conn.execute(
        "SELECT agent, request, result, timestamp, chain_hash "
        "FROM audit_logs ORDER BY id").fetchall()
    if not rows:
        return True
    hashes = [stored for _, _, _, _, stored in rows]
    if all(stored is None for stored in hashes):
        return True
    if any(stored is None for stored in hashes):
        return False
    prev = ""
    for agent, req, res, ts, stored in rows:
        if stored != _legacy_chain_hash(prev, agent, req, res, ts):
            return False
        prev = stored
    return True


def init_database(db_path: str = DB_PATH) -> sqlite3.Connection:
    """Initialize schema, seed agents, and return an open connection."""
    # check_same_thread=False lets the web UI pool connections across
    # request threads; SQLite itself is serialised so this is safe, and
    # _chain_lock covers the audit append critical section.
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.execute("PRAGMA foreign_keys = ON")
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS agents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            model TEXT NOT NULL,
            complexity TEXT DEFAULT 'medium',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            agent TEXT NOT NULL,
            request TEXT NOT NULL,
            result TEXT NOT NULL,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
            latency_ms INTEGER,
            chain_hash TEXT,
            FOREIGN KEY (agent) REFERENCES agents (name)
        )
    """)

    _migrate_chain_hash(conn)
    # chain_state was introduced together with the HMAC chain. Its absence
    # is a legitimate migration only when this path has no migration marker
    # and the audit rows still have a pre-HMAC shape; after that, init must
    # never re-sign or re-anchor a broken database (doing so would erase
    # the evidence it verifies).
    chain_state_exists = conn.execute(
        "SELECT 1 FROM sqlite_master "
        "WHERE type='table' AND name='chain_state'").fetchone() is not None
    if chain_state_exists:
        _record_chain_migration(db_path)
    legacy_migration = (not chain_state_exists
                        and not _chain_migration_marker(db_path).exists()
                        and _is_pre_chain_state_db(conn))
    conn.execute("BEGIN IMMEDIATE")
    try:
        # append-only triggers are dropped at init start so migrations can
        # still write (re-signed below); they are re-created at init end.
        conn.execute("DROP TRIGGER IF EXISTS audit_no_update")
        conn.execute("DROP TRIGGER IF EXISTS audit_no_delete")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS chain_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                row_count INTEGER NOT NULL,
                head TEXT NOT NULL,
                state_hmac TEXT NOT NULL
            )
        """)

        c.execute("""
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent TEXT NOT NULL,
                priority TEXT DEFAULT 'medium',
                description TEXT,
                audit_entry_id INTEGER,
                row_hmac TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        c.execute("""
            CREATE TABLE IF NOT EXISTS task_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER NOT NULL,
                agent TEXT NOT NULL,
                status TEXT DEFAULT 'pending',
                priority TEXT DEFAULT 'medium',
                row_hmac TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (task_id) REFERENCES tasks (id)
            )
        """)

        c.executemany(
            "INSERT OR IGNORE INTO agents (name, model) VALUES (?, ?)", AGENTS)

        if legacy_migration:
            _resign_legacy_chain(conn, commit=False)
            _backfill_chain(conn, commit=False)
            _bootstrap_chain_state(conn, commit=False)
        # append-only layer: block UPDATE/DELETE on audit_logs. Stops naive
        # edits and bugs (an attacker who owns the file can drop triggers,
        # which is why the keyed chain below is the real integrity check).
        for trig in ("audit_no_update", "audit_no_delete",
                     "tasks_no_update", "tasks_no_delete",
                     "queue_no_update", "queue_no_delete"):
            conn.execute(f"DROP TRIGGER IF EXISTS {trig}")
        conn.execute("""
            CREATE TRIGGER IF NOT EXISTS audit_no_update
            BEFORE UPDATE ON audit_logs
            BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END
        """)
        conn.execute("""
            CREATE TRIGGER IF NOT EXISTS audit_no_delete
            BEFORE DELETE ON audit_logs
            BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END
        """)
        # task_queue/tasks are written by INSERT only (record_tasks never
        # UPDATEs), so the same append-only rule protects them from a
        # silent status rewrite - verified the task record is not decorable.
        conn.execute("""
            CREATE TRIGGER IF NOT EXISTS queue_no_update
            BEFORE UPDATE ON task_queue
            BEGIN SELECT RAISE(ABORT, 'task_queue is append-only'); END
        """)
        conn.execute("""
            CREATE TRIGGER IF NOT EXISTS queue_no_delete
            BEFORE DELETE ON task_queue
            BEGIN SELECT RAISE(ABORT, 'task_queue is append-only'); END
        """)
        conn.execute("""
            CREATE TRIGGER IF NOT EXISTS tasks_no_update
            BEFORE UPDATE ON tasks
            BEGIN SELECT RAISE(ABORT, 'tasks is append-only'); END
        """)
        conn.execute("""
            CREATE TRIGGER IF NOT EXISTS tasks_no_delete
            BEFORE DELETE ON tasks
            BEGIN SELECT RAISE(ABORT, 'tasks is append-only'); END
        """)
        conn.commit()
    except Exception:
        conn.rollback()
        conn.close()
        raise
    if legacy_migration:
        _record_chain_migration(db_path)

    if os.name != "nt":
        try:
            if os.path.exists(db_path):
                os.chmod(db_path, 0o600)
        except OSError:
            pass
    tip = conn.execute(
        "SELECT id, chain_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if tip and tip[1]:
        row_count = conn.execute(
            "SELECT COUNT(*) FROM audit_logs").fetchone()[0]
        activation_recorded = (
            _record_chain_highwater_binding_activation(conn))
        highwater_recorded = _record_chain_highwater(
            conn, tip[0], row_count, tip[1], at_startup=True)
        if not highwater_recorded:
            _warn_chain_highwater_not_recorded()
        if not activation_recorded:
            _warn_chain_highwater_binding_activation_not_recorded()
    _anchor_work_signing_boundaries(conn)
    return conn


def _hmac_sha256(body: bytes) -> str:
    from guardian_ai.kms import get_key
    return hmac.new(get_key("audit_chain"), body,
                    hashlib.sha256).hexdigest()


def _legacy_keyed_chain_hash(prev: str, agent: str, request: str,
                             result: str, timestamp: str) -> str:
    """The first keyed chain format. It is accepted only for rows already
    written in that format: its plain `|` concatenation is ambiguous when
    the fields themselves contain the separator."""
    body = f"{prev}|{agent}|{request}|{result}|{timestamp}"
    return _hmac_sha256(body.encode("utf-8"))


def _length_prefixed(value: str) -> bytes:
    data = value.encode("utf-8")
    return str(len(data)).encode("ascii") + b":" + data + b";"


_LATENCY_UNSET = object()
_ROW_ID_UNSET = object()


def _canonical_scalar(value) -> str:
    """Type-tagged canonical form for a scalar row-metadata column.

    SQLite's INTEGER affinity normally returns int/None for latency_ms and
    INTEGER PRIMARY KEY returns int for id, but SQLite values are dynamically
    typed; including the type stops a text/integer type rewrite from being
    invisible to the row MAC."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return f"bool:{int(value)}"
    if isinstance(value, int):
        return f"int:{value}"
    if isinstance(value, float):
        return f"float:{value!r}"
    if isinstance(value, bytes):
        return "bytes:" + value.hex()
    return f"text:{value}"


def _chain_hash(prev: str, agent: str, request: str, result: str,
                timestamp: str, latency_ms=_LATENCY_UNSET, *,
                row_id=_ROW_ID_UNSET) -> str:
    """HMAC(key, prev + row fields) over the chain. A bare hash can be
    recomputed by anyone with DB access (forgeable); a keyed MAC needs the
    KMS key, which lives outside the DB (DPAPI-protected), so an attacker
    who can only write rows cannot re-sign a forged chain.

    v2 length-prefixes every content field before concatenation. The v1
    pipe-joined representation was ambiguous: moving a `|` between
    request/result (for example `a|x` + `y` -> `a` + `x|y`) left the MAC
    input unchanged. The explicit v2 domain prefix also prevents a v2 row
    from being interpreted as a v1 row during compatibility verification.

    v3 additionally authenticates the row id and latency_ms. Passing no
    metadata deliberately keeps calculating v2: rows written before v3 cannot
    be retroactively authenticated without trusting whatever metadata an
    attacker may already have written."""
    parts = (prev, agent, request, result, timestamp)
    if latency_ms is _LATENCY_UNSET and row_id is _ROW_ID_UNSET:
        body = b"guardianai-audit-chain-v2\0" + b"".join(
            _length_prefixed(part) for part in parts)
    elif latency_ms is _LATENCY_UNSET or row_id is _ROW_ID_UNSET:
        raise ValueError("v3 chain rows need both row_id and latency_ms")
    else:
        metadata = (_canonical_scalar(row_id),
                    _canonical_scalar(latency_ms))
        body = b"guardianai-audit-chain-v3\0" + b"".join(
            _length_prefixed(part) for part in parts + metadata)
    return _hmac_sha256(body)


def _chain_hash_version(prev: str, agent: str, request: str, result: str,
                        timestamp: str, stored: str,
                        latency_ms=_LATENCY_UNSET, *,
                        row_id=_ROW_ID_UNSET) -> int:
    """Return the chain format `stored` authenticates as, or 0.

    Trying v3/v2 before the v1 compatibility format is safe because the
    inputs are domain-separated: a signature from one format cannot become
    another format's signature merely by moving separator characters or
    omitting the latency field."""
    parts = (prev, agent, request, result, timestamp)
    if not isinstance(stored, str) or not all(
            isinstance(part, str) for part in parts):
        return 0
    if (latency_ms is not _LATENCY_UNSET
            and row_id is not _ROW_ID_UNSET
            and hmac.compare_digest(
                stored, _chain_hash(prev, agent, request, result, timestamp,
                                    latency_ms, row_id=row_id))):
        return 3
    if hmac.compare_digest(
            stored, _chain_hash(prev, agent, request, result, timestamp)):
        return 2
    if hmac.compare_digest(
            stored, _legacy_keyed_chain_hash(prev, agent, request, result,
                                             timestamp)):
        return 1
    return 0


def _verify_export_entries_impl(entries, head) -> dict:
    """Verify exported audit rows against the signed chain head.

    Export verification must not silently supply missing metadata. In
    particular, a missing latency_ms key is not the same as an explicit
    JSON null: v3 rows authenticate that value, so treating absence as
    null would make an incomplete export look fully verified. Legacy v1/v2
    rows remain verifiable for their content chain, and the result states
    how many rows cannot authenticate id/latency metadata."""
    result = {
        "ok": False, "broken_at": None, "entries": 0,
        "legacy_hash_rows": 0, "v2_hash_rows": 0, "v3_hash_rows": 0,
        "authenticated_fields": ["agent", "request", "result", "timestamp"],
        "metadata_fields": ["id", "latency_ms"],
        "metadata_authenticated_rows": 0,
        "metadata_unauthenticated_rows": 0,
        "reason": None,
    }
    if not isinstance(entries, list):
        result["reason"] = "entries missing or not a list - export is incomplete"
        return result
    result["entries"] = len(entries)
    if not isinstance(head, str):
        result["reason"] = "signed chain head missing or invalid - export is incomplete"
        return result
    for pos, entry in enumerate(entries):
        if not isinstance(entry, dict):
            result["reason"] = f"entry at position {pos} is not an object - export is incomplete"
            return result
        rid = entry.get("id", _ROW_ID_UNSET)
        if rid is _ROW_ID_UNSET:
            result["reason"] = f"entry at position {pos} is missing id - export is incomplete"
            return result
        if not isinstance(rid, int) or isinstance(rid, bool):
            result.update(broken_at=None,
                          reason="entry id is not an integer - export is incomplete")
            return result

    prev = ""
    for entry in sorted(entries, key=lambda item: item["id"]):
        rid = entry["id"]
        missing = [name for name in
                   ("agent", "request", "result", "timestamp", "chain_hash")
                   if name not in entry]
        if missing:
            result.update(
                broken_at=rid,
                reason="entry is missing required field(s) "
                       f"{', '.join(missing)} - export is incomplete")
            return result
        latency = (entry["latency_ms"] if "latency_ms" in entry
                   else _LATENCY_UNSET)
        stored = entry["chain_hash"]
        version = _chain_hash_version(
            prev, entry["agent"], entry["request"], entry["result"],
            entry["timestamp"], stored, latency, row_id=rid)
        if version == 0:
            result.update(
                broken_at=rid,
                key_mismatch_possible=True,
                reason="entry content, metadata, or chain_hash was "
                       "modified, required metadata is missing, or the "
                       "audit key changed")
            return result
        if version == 1:
            result["legacy_hash_rows"] += 1
            result["metadata_unauthenticated_rows"] += 1
        elif version == 2:
            result["v2_hash_rows"] += 1
            result["metadata_unauthenticated_rows"] += 1
        else:
            result["v3_hash_rows"] += 1
            result["metadata_authenticated_rows"] += 1
        prev = stored

    if prev != head:
        result["reason"] = ("entries chain mismatch - exported entries do "
                            "not reach the signed head")
        return result
    result["ok"] = True
    return result


def verify_export_entries(entries, head) -> dict:
    from guardian_ai.kms import KeyConfigurationError
    try:
        result = _verify_export_entries_impl(entries, head)
    except KeyConfigurationError as e:
        result = {
            "ok": False, "broken_at": None,
            "entries": len(entries) if isinstance(entries, list) else 0,
            "legacy_hash_rows": 0, "v2_hash_rows": 0, "v3_hash_rows": 0,
            "authenticated_fields": ["agent", "request", "result", "timestamp"],
            "metadata_fields": ["id", "latency_ms"],
            "metadata_authenticated_rows": 0,
            "metadata_unauthenticated_rows": 0,
            "key_configuration_error": True,
            "reason": str(e),
        }
    return _with_key_reinitialization_notice(result)


def _legacy_chain_hash(prev: str, agent: str, request: str, result: str,
                       timestamp: str) -> str:
    """The original bare-sha256 chain algo, kept only to detect intact
    legacy chains during migration."""
    body = f"{prev}|{agent}|{request}|{result}|{timestamp}"
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _resign_legacy_chain(conn: sqlite3.Connection,
                         commit: bool = True) -> None:
    """If every stored chain_hash still matches the *legacy* bare-sha256
    chain, the row data is intact but forgeable - re-sign the whole chain
    with the keyed HMAC. A chain matching neither algo is left alone
    (verify_audit_chain will honestly report it as broken)."""
    rows = conn.execute(
        "SELECT id, agent, request, result, timestamp, latency_ms, "
        "chain_hash FROM audit_logs ORDER BY id").fetchall()
    if not rows:
        return
    prev, legacy_ok = "", True
    for rid, agent, req, res, ts, latency, stored in rows:
        if stored != _legacy_chain_hash(prev, agent, req, res, ts):
            legacy_ok = False
            break
        prev = stored
    if not legacy_ok:
        return  # already HMAC (verify will pass) or genuinely tampered
    prev = ""
    for rid, agent, req, res, ts, latency, stored in rows:
        h = _chain_hash(prev, agent, req, res, ts, latency, row_id=rid)
        conn.execute("UPDATE audit_logs SET chain_hash = ? WHERE id = ?",
                     (h, rid))
        prev = h
    if commit:
        conn.commit()


def _migrate_chain_hash(conn: sqlite3.Connection) -> None:
    """Add chain_hash column to DBs created before it existed."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(audit_logs)")}
    if "chain_hash" not in cols:
        conn.execute("ALTER TABLE audit_logs ADD COLUMN chain_hash TEXT")
        conn.commit()
    if "latency_ms" not in cols:
        conn.execute("ALTER TABLE audit_logs ADD COLUMN latency_ms INTEGER")
        conn.commit()
    task_cols = {r[1] for r in conn.execute("PRAGMA table_info(tasks)")}
    if task_cols and "description" not in task_cols:
        conn.execute("ALTER TABLE tasks ADD COLUMN description TEXT")
        conn.commit()
    if task_cols and "audit_entry_id" not in task_cols:
        conn.execute("ALTER TABLE tasks ADD COLUMN audit_entry_id INTEGER")
        conn.commit()
    q_cols = {r[1] for r in conn.execute("PRAGMA table_info(task_queue)")}
    if q_cols and "row_hmac" not in q_cols:
        conn.execute("ALTER TABLE task_queue ADD COLUMN row_hmac TEXT")
        conn.commit()
    if task_cols and "row_hmac" not in task_cols:
        conn.execute("ALTER TABLE tasks ADD COLUMN row_hmac TEXT")
        conn.commit()


def _backfill_chain(conn: sqlite3.Connection,
                    commit: bool = True) -> None:
    """Hash existing rows (id order). Pre-chain rows become the trusted
    baseline - only NEW tampering can be detected, which is honest."""
    rows = conn.execute(
        "SELECT id, agent, request, result, timestamp, latency_ms, "
        "chain_hash FROM audit_logs ORDER BY id").fetchall()
    prev = ""
    dirty = False
    for rid, agent, req, res, ts, latency, existing in rows:
        if existing:
            prev = existing
            continue
        h = _chain_hash(prev, agent, req, res, ts, latency, row_id=rid)
        conn.execute("UPDATE audit_logs SET chain_hash = ? WHERE id = ?",
                     (h, rid))
        prev = h
        dirty = True
    if dirty and commit:
        conn.commit()


def _legacy_row_hmac(*parts) -> str:
    """The original work-record MAC, accepted only for rows already
    written in that format. Its pipe concatenation is ambiguous and the
    row id/table are outside the input, so new rows must use v2 below."""
    from guardian_ai.kms import get_key
    body = "|".join(str(p) for p in parts)
    return hmac.new(get_key("audit_chain"), body.encode("utf-8"),
                    hashlib.sha256).hexdigest()


def _work_record_hmac(table_name: str, row_id: int, *parts) -> str:
    """HMAC a work-record row so a forged INSERT is detectable - an
    attacker can add rows but cannot compute a valid signature without
    the KMS-protected key. Binding the table and row id stops a valid
    signature from being replayed onto a different row; length-prefixed,
    type-tagged fields keep delimiters and text/integer rewrites inside
    the authenticated content."""
    values = (table_name, row_id) + parts
    body = b"guardianai-work-record-v2\0" + b"".join(
        _length_prefixed(_canonical_scalar(value)) for value in values)
    return _hmac_sha256(body)


def _work_signature_version(table_name: str, row_id, stored, *parts) -> int:
    """Return the work-record MAC format `stored` authenticates as, or 0."""
    if (not isinstance(stored, str) or not isinstance(row_id, int)
            or isinstance(row_id, bool)):
        return 0
    if hmac.compare_digest(
            stored, _work_record_hmac(table_name, row_id, *parts)):
        return 2
    if hmac.compare_digest(stored, _legacy_row_hmac(*parts)):
        return 1
    return 0


def _row_hmac(row_id: int, agent: str, priority: str, description,
              audit_entry_id) -> str:
    return _work_record_hmac("tasks", row_id, agent, priority,
                             description, audit_entry_id)


def _task_hmac(row_id: int, task_id: int, agent: str, status: str,
               priority: str) -> str:
    return _work_record_hmac("task_queue", row_id, task_id, agent,
                             status, priority)


def _state_hmac(row_count: int, head: str) -> str:
    """Keyed MAC over the authenticated chain head+count. Deleting the
    newest rows leaves a valid chain but a stale state -> detected."""
    from guardian_ai.kms import get_key
    return hmac.new(get_key("audit_chain"),
                    f"{row_count}|{head}".encode("utf-8"),
                    hashlib.sha256).hexdigest()


def _update_chain_state(conn: sqlite3.Connection,
                        commit: bool = True) -> None:
    row = conn.execute(
        "SELECT COUNT(*), (SELECT chain_hash FROM audit_logs "
        "ORDER BY id DESC LIMIT 1) FROM audit_logs").fetchone()
    conn.execute(
        "INSERT INTO chain_state (id, row_count, head, state_hmac) "
        "VALUES (1, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
        "row_count=excluded.row_count, head=excluded.head, "
        "state_hmac=excluded.state_hmac",
        (row[0], row[1] or "", _state_hmac(row[0], row[1] or "")))
    if commit:
        conn.commit()


def _bootstrap_chain_state(conn: sqlite3.Connection,
                           commit: bool = True) -> None:
    """Create chain_state once for a fresh/pre-HMAC database. Unlike the
    old init-time resync this never repairs or overwrites an existing
    anchor: a mismatched or missing anchor is evidence for verify, not
    input to be normalised away."""
    exists = conn.execute(
        "SELECT 1 FROM chain_state WHERE id = 1").fetchone()
    if not exists:
        _update_chain_state(conn, commit=commit)


def _main_database_path(conn: sqlite3.Connection):
    try:
        for _, name, path in conn.execute("PRAGMA database_list"):
            if name == "main" and path:
                return str(Path(path).resolve())
    except (OSError, sqlite3.Error):
        pass
    return None


def _chain_highwater_store() -> Path:
    return data_dir() / ".shield_keys" / "audit_chain_highwater.db"


def _chain_highwater_key_file() -> Path:
    return data_dir() / ".shield_keys" / "audit_chain_highwater.key"


def _chain_highwater_v2_marker() -> Path:
    return data_dir() / ".shield_keys" / "audit_chain_highwater_v2"


def _chain_highwater_presence_marker(db_path: str) -> Path:
    digest = hashlib.sha256(
        str(Path(db_path).resolve()).encode("utf-8")).hexdigest()
    return (data_dir() / ".shield_keys" /
            f"audit_chain_highwater_anchored_{digest}")


def _chain_highwater_presence_present(db_path: str) -> bool:
    try:
        return _chain_highwater_presence_marker(db_path).is_file()
    except OSError:
        return False


def _record_chain_highwater_presence(db_path: str) -> bool:
    """Record that this database has a high-water anchor.

    The marker is part of the rollback evidence, not a decorative cache:
    a write failure therefore has to be visible to the caller instead of
    being treated as successful best-effort metadata."""
    try:
        path = _chain_highwater_presence_marker(db_path)
        if os.path.lexists(path):
            return path.is_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(path.parent, 0o700)
            except OSError:
                pass
        path.write_text("1\n", encoding="ascii")
        if os.name != "nt":
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        return path.is_file()
    except OSError:
        return False


def _chain_highwater_schema_versioned(hw: sqlite3.Connection) -> bool:
    cols = {r[1] for r in hw.execute("PRAGMA table_info(chain_highwater)")}
    return "mac_version" in cols


def _chain_highwater_v2_active(schema_versioned: bool) -> bool:
    """Evidence that this install has used the independent v2 high-water key.

    v1 rows are migration input only before that point. Afterwards the
    audit-chain-keyed v1 format is a downgrade path: anyone holding a
    retired audit key could otherwise re-sign a rollback anchor."""
    return (schema_versioned or _chain_highwater_key_file().exists()
            or _chain_highwater_v2_marker().exists())


def _record_chain_highwater_v2_activation() -> None:
    try:
        marker = _chain_highwater_v2_marker()
        marker.parent.mkdir(parents=True, exist_ok=True)
        if not marker.exists():
            marker.write_text("1\n", encoding="ascii")
        if os.name != "nt":
            os.chmod(marker, 0o600)
    except OSError:
        pass


def _legacy_chain_highwater_hmac(db_path: str, tip_id: int,
                                 row_count: int, head: str) -> str:
    parts = (db_path, str(tip_id), str(row_count), head)
    body = b"guardianai-audit-chain-highwater-v1\0" + b"".join(
        _length_prefixed(part) for part in parts)
    return _hmac_sha256(body)


def _chain_highwater_hmac(db_path: str, tip_id: int, row_count: int,
                          head: str) -> str:
    from guardian_ai.kms import get_key
    parts = (db_path, str(tip_id), str(row_count), head)
    body = b"guardianai-audit-chain-highwater-v2\0" + b"".join(
        _length_prefixed(part) for part in parts)
    return hmac.new(get_key("audit_chain_highwater", include_shared=False),
                    body, hashlib.sha256).hexdigest()


def _chain_highwater_mac_matches(version: int, db_path: str, tip_id: int,
                                 row_count: int, head: str, mac: str,
                                 *, allow_legacy_v1: bool = False) -> bool:
    if version == 1:
        if not allow_legacy_v1:
            return False
        expected = _legacy_chain_highwater_hmac(
            db_path, tip_id, row_count, head)
    elif version == 2:
        expected = _chain_highwater_hmac(
            db_path, tip_id, row_count, head)
    else:
        return False
    return hmac.compare_digest(mac, expected)


def _ensure_chain_highwater_schema(hw: sqlite3.Connection) -> None:
    hw.execute("""
        CREATE TABLE IF NOT EXISTS chain_highwater (
            db_path TEXT PRIMARY KEY,
            tip_id INTEGER NOT NULL,
            row_count INTEGER NOT NULL,
            head TEXT NOT NULL,
            row_hmac TEXT NOT NULL,
            mac_version INTEGER NOT NULL DEFAULT 1
        )
    """)
    cols = {r[1] for r in hw.execute("PRAGMA table_info(chain_highwater)")}
    if "mac_version" not in cols:
        hw.execute("ALTER TABLE chain_highwater ADD COLUMN "
                   "mac_version INTEGER NOT NULL DEFAULT 1")


def _read_chain_highwater_row(hw: sqlite3.Connection, db_path: str):
    cols = {r[1] for r in hw.execute("PRAGMA table_info(chain_highwater)")}
    if "mac_version" in cols:
        return hw.execute(
            "SELECT tip_id, row_count, head, row_hmac, mac_version "
            "FROM chain_highwater WHERE db_path = ?", (db_path,)).fetchone()
    row = hw.execute(
        "SELECT tip_id, row_count, head, row_hmac FROM chain_highwater "
        "WHERE db_path = ?", (db_path,)).fetchone()
    return (*row, 1) if row else None


_WORK_TABLES = ("tasks", "task_queue")


def _check_work_table(table_name: str) -> None:
    if table_name not in _WORK_TABLES:
        raise ValueError(f"unknown work-record table: {table_name}")


def _work_legacy_ids_digest(ids) -> str:
    body = b"guardianai-work-legacy-ids-v1\0" + b"".join(
        _length_prefixed(str(row_id)) for row_id in ids)
    return hashlib.sha256(body).hexdigest()


def _work_signing_boundary_hmac(db_path: str, table_name: str,
                                first_signed_id: int, legacy_count: int,
                                legacy_ids_digest: str) -> str:
    parts = (db_path, table_name, str(first_signed_id),
             str(legacy_count), legacy_ids_digest)
    body = b"guardianai-work-signing-boundary-v1\0" + b"".join(
        _length_prefixed(part) for part in parts)
    return _hmac_sha256(body)


def _unsigned_work_ids_before(conn: sqlite3.Connection, table_name: str,
                              row_id: int) -> list:
    _check_work_table(table_name)
    return [r[0] for r in conn.execute(
        f"SELECT id FROM {table_name} WHERE row_hmac IS NULL AND id < ? "
        "ORDER BY id", (row_id,)).fetchall()]


def _record_work_signing_boundary(conn: sqlite3.Connection,
                                  table_name: str, signed_id: int) -> bool:
    _check_work_table(table_name)
    db_path = _main_database_path(conn)
    if not db_path or not isinstance(signed_id, int) \
            or isinstance(signed_id, bool):
        return False
    hw = None
    try:
        store = _chain_highwater_store()
        store.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(store.parent, 0o700)
            except OSError:
                pass
        hw = sqlite3.connect(str(store), timeout=5)
        hw.execute("PRAGMA busy_timeout=5000")
        hw.execute("""
            CREATE TABLE IF NOT EXISTS work_signing_boundary (
                db_path TEXT NOT NULL,
                table_name TEXT NOT NULL,
                first_signed_id INTEGER NOT NULL,
                legacy_count INTEGER NOT NULL,
                legacy_ids_digest TEXT NOT NULL,
                row_hmac TEXT NOT NULL,
                PRIMARY KEY (db_path, table_name)
            )
        """)
        first = signed_id
        existing = hw.execute(
            "SELECT first_signed_id, legacy_count, legacy_ids_digest, "
            "row_hmac FROM work_signing_boundary "
            "WHERE db_path = ? AND table_name = ?",
            (db_path, table_name)).fetchone()
        if existing:
            old_first, old_count, old_digest, old_mac = existing
            valid_shape = (isinstance(old_first, int)
                           and not isinstance(old_first, bool)
                           and isinstance(old_count, int)
                           and not isinstance(old_count, bool)
                           and isinstance(old_digest, str)
                           and isinstance(old_mac, str))
            expected = (_work_signing_boundary_hmac(
                db_path, table_name, old_first, old_count, old_digest)
                if valid_shape else "")
            if not valid_shape or not hmac.compare_digest(old_mac, expected):
                return False
            if signed_id >= old_first:
                return True
            first = signed_id
        legacy_ids = _unsigned_work_ids_before(conn, table_name, first)
        legacy_count = len(legacy_ids)
        legacy_digest = _work_legacy_ids_digest(legacy_ids)
        mac = _work_signing_boundary_hmac(
            db_path, table_name, first, legacy_count, legacy_digest)
        hw.execute(
            "INSERT INTO work_signing_boundary "
            "(db_path, table_name, first_signed_id, legacy_count, "
            "legacy_ids_digest, row_hmac) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(db_path, table_name) DO UPDATE SET "
            "first_signed_id=excluded.first_signed_id, "
            "legacy_count=excluded.legacy_count, "
            "legacy_ids_digest=excluded.legacy_ids_digest, "
            "row_hmac=excluded.row_hmac "
            "WHERE excluded.first_signed_id < "
            "work_signing_boundary.first_signed_id",
            (db_path, table_name, first, legacy_count, legacy_digest, mac))
        hw.commit()
        if os.name != "nt":
            os.chmod(store, 0o600)
        return True
    except Exception:
        return False
    finally:
        if hw is not None:
            hw.close()


def _anchor_work_signing_boundaries(conn: sqlite3.Connection) -> None:
    for table in _WORK_TABLES:
        try:
            row = conn.execute(
                f"SELECT MIN(id) FROM {table} WHERE row_hmac IS NOT NULL"
            ).fetchone()
        except sqlite3.Error:
            continue
        if row and row[0] is not None:
            _record_work_signing_boundary(conn, table, row[0])


def _read_work_signing_boundary(conn: sqlite3.Connection, table_name: str):
    _check_work_table(table_name)
    db_path = _main_database_path(conn)
    if not db_path:
        return None, None
    store = _chain_highwater_store()
    if not store.exists():
        return None, None
    hw = None
    try:
        hw = sqlite3.connect(store.resolve().as_uri() + "?mode=ro",
                             uri=True, timeout=5)
        exists = hw.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='work_signing_boundary'").fetchone()
        if not exists:
            return None, None
        row = hw.execute(
            "SELECT first_signed_id, legacy_count, legacy_ids_digest, "
            "row_hmac FROM work_signing_boundary "
            "WHERE db_path = ? AND table_name = ?",
            (db_path, table_name)).fetchone()
    except sqlite3.Error as e:
        return None, ("work-record signing boundary store is unreadable: "
                      f"{e}")
    finally:
        if hw is not None:
            hw.close()
    if not row:
        return None, None
    first, count, digest, mac = row
    valid_shape = (isinstance(first, int) and not isinstance(first, bool)
                   and isinstance(count, int) and not isinstance(count, bool)
                   and isinstance(digest, str) and isinstance(mac, str))
    expected = (_work_signing_boundary_hmac(
        db_path, table_name, first, count, digest) if valid_shape else "")
    if not valid_shape or not hmac.compare_digest(mac, expected):
        return None, ("work-record signing boundary signature invalid - "
                      "the boundary store was modified or the audit key "
                      "changed")
    return {"first_signed_id": first, "legacy_count": count,
            "legacy_ids_digest": digest}, None


def _work_integrity_context(conn: sqlite3.Connection, table_name: str) -> dict:
    current_first = conn.execute(
        f"SELECT MIN(id) FROM {table_name} WHERE row_hmac IS NOT NULL"
    ).fetchone()[0]
    boundary, error = _read_work_signing_boundary(conn, table_name)
    starts = [value for value in (
        current_first,
        boundary["first_signed_id"] if boundary else None)
        if value is not None]
    legacy_mismatch = False
    if boundary:
        ids = _unsigned_work_ids_before(
            conn, table_name, boundary["first_signed_id"])
        legacy_mismatch = (
            len(ids) != boundary["legacy_count"]
            or _work_legacy_ids_digest(ids) != boundary["legacy_ids_digest"])
    return {"first_signed": min(starts) if starts else None,
            "boundary_error": error,
            "legacy_mismatch": legacy_mismatch}


def _warn_chain_highwater_not_recorded() -> None:
    warnings.warn(
        "audit high-water anchor is missing or could not be updated; "
        "audit verification will fail closed",
        RuntimeWarning, stacklevel=2)


def _warn_chain_highwater_reanchored(db_path: str, when: str) -> None:
    warnings.warn(
        "audit high-water trust-on-first-use anchor write completed at "
        f"{when}; database: {db_path}; store: {_chain_highwater_store()}; "
        "presence marker: "
        f"{_chain_highwater_presence_marker(db_path)}; this may be "
        "re-anchoring after a failed initial write or removed evidence, or "
        "a legitimate pre-highwater upgrade; continuity before the anchor "
        "is not independently proven",
        RuntimeWarning, stacklevel=2)


def _chain_highwater_reanchor_event_hmac(db_path: str, occurred_at: str,
                                         tip_id: int, row_count: int,
                                         head: str, at_startup: bool) -> str:
    """Authenticate additive trust-on-first-use evidence with the same
    independent key as the high-water anchor. The event remains forensic
    metadata rather than input to the rollback verdict."""
    from guardian_ai.kms import get_key
    parts = (db_path, occurred_at, str(tip_id), str(row_count), head,
             "1" if at_startup else "0")
    body = b"guardianai-audit-chain-highwater-reanchor-v1\0" + b"".join(
        _length_prefixed(part) for part in parts)
    return hmac.new(get_key("audit_chain_highwater", include_shared=False),
                    body, hashlib.sha256).hexdigest()


def _chain_highwater_reanchor_pending_hmac(
        db_path: str, started_at: str, tip_id: int, row_count: int,
        head: str, at_startup: bool) -> str:
    from guardian_ai.kms import get_key
    parts = (db_path, started_at, str(tip_id), str(row_count), head,
             "1" if at_startup else "0")
    body = (b"guardianai-audit-chain-highwater-reanchor-pending-v1\0"
            + b"".join(_length_prefixed(part) for part in parts))
    return hmac.new(get_key("audit_chain_highwater", include_shared=False),
                    body, hashlib.sha256).hexdigest()


def _ensure_chain_highwater_reanchor_pending_schema(
        hw: sqlite3.Connection) -> None:
    hw.execute("""
        CREATE TABLE IF NOT EXISTS chain_highwater_reanchor_pending (
            db_path TEXT PRIMARY KEY,
            started_at TEXT NOT NULL,
            tip_id INTEGER NOT NULL,
            row_count INTEGER NOT NULL,
            head TEXT NOT NULL,
            at_startup INTEGER NOT NULL,
            row_hmac TEXT NOT NULL
        )
    """)


def _write_chain_highwater_reanchor_pending(
        hw: sqlite3.Connection, db_path: str, started_at: str,
        tip_id: int, row_count: int, head: str, at_startup: bool) -> None:
    _ensure_chain_highwater_reanchor_pending_schema(hw)
    mac = _chain_highwater_reanchor_pending_hmac(
        db_path, started_at, tip_id, row_count, head, at_startup)
    hw.execute(
        "INSERT INTO chain_highwater_reanchor_pending "
        "(db_path, started_at, tip_id, row_count, head, at_startup, "
        "row_hmac) VALUES (?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(db_path) DO UPDATE SET "
        "started_at=excluded.started_at, tip_id=excluded.tip_id, "
        "row_count=excluded.row_count, head=excluded.head, "
        "at_startup=excluded.at_startup, row_hmac=excluded.row_hmac",
        (db_path, started_at, tip_id, row_count, head,
         1 if at_startup else 0, mac))


def _chain_highwater_reanchor_event_chain_step(previous_head: str,
                                                row_hmac: str) -> str:
    parts = (previous_head, row_hmac)
    body = (b"guardianai-audit-chain-highwater-reanchor-chain-v1\0"
            + b"".join(_length_prefixed(part) for part in parts))
    return hashlib.sha256(body).hexdigest()


def _chain_highwater_reanchor_event_chain_head(row_macs: list):
    head = ""
    for mac in row_macs:
        if not isinstance(mac, str):
            return None
        head = _chain_highwater_reanchor_event_chain_step(head, mac)
    return head


def _chain_highwater_reanchor_binding_hmac(db_path: str, event_count: int,
                                           event_head: str) -> str:
    from guardian_ai.kms import get_key
    parts = (db_path, str(event_count), event_head)
    body = (b"guardianai-audit-chain-highwater-reanchor-binding-v1\0"
            + b"".join(_length_prefixed(part) for part in parts))
    return hmac.new(get_key("audit_chain_highwater", include_shared=False),
                    body, hashlib.sha256).hexdigest()


def _ensure_chain_highwater_reanchor_binding_schema(
        hw: sqlite3.Connection) -> None:
    cols = {r[1] for r in hw.execute("PRAGMA table_info(chain_highwater)")}
    additions = (
        ("reanchor_event_chain_count", "INTEGER"),
        ("reanchor_event_chain_head", "TEXT"),
        ("reanchor_event_chain_hmac", "TEXT"),
    )
    for name, kind in additions:
        if name not in cols:
            hw.execute(f"ALTER TABLE chain_highwater ADD COLUMN "
                       f"{name} {kind}")


def _read_chain_highwater_reanchor_binding(hw: sqlite3.Connection,
                                           db_path: str) -> dict:
    try:
        cols = {r[1] for r in hw.execute(
            "PRAGMA table_info(chain_highwater)")}
        names = ("reanchor_event_chain_count",
                 "reanchor_event_chain_head",
                 "reanchor_event_chain_hmac")
        if any(name not in cols for name in names):
            return {"status": "absent"}
        row = hw.execute(
            "SELECT reanchor_event_chain_count, reanchor_event_chain_head, "
            "reanchor_event_chain_hmac FROM chain_highwater "
            "WHERE db_path = ?", (db_path,)).fetchone()
    except sqlite3.Error:
        return {"status": "unreadable"}
    if not row or all(value is None for value in row):
        return {"status": "absent"}
    if any(value is None for value in row):
        return {"status": "malformed"}
    count, head, mac = row
    valid_shape = (isinstance(count, int) and not isinstance(count, bool)
                   and isinstance(head, str) and isinstance(mac, str))
    if not valid_shape:
        return {"status": "malformed"}
    return {"status": "present", "count": count, "head": head, "hmac": mac}


def _chain_highwater_reanchor_binding_matches(
        binding: dict, db_path: str, row_macs: list) -> bool:
    if binding.get("status") != "present":
        return False
    actual_head = _chain_highwater_reanchor_event_chain_head(row_macs)
    if actual_head is None or binding["count"] != len(row_macs):
        return False
    if not hmac.compare_digest(binding["head"], actual_head):
        return False
    expected = _chain_highwater_reanchor_binding_hmac(
        db_path, binding["count"], binding["head"])
    return hmac.compare_digest(binding["hmac"], expected)


def _chain_highwater_binding_activation_hmac(
        db_path: str, observed_at: str, event_count: int,
        event_head: str, binding_hmac: str) -> str:
    """Authenticate the monotone fact that binding was observed active.

    The row is insert-once positive evidence. It intentionally does not
    try to prove absence when the row itself has been rolled back or
    deleted; its presence only proves that a valid binding existed at the
    recorded observation time."""
    from guardian_ai.kms import get_key
    parts = (db_path, observed_at, str(event_count), event_head,
             binding_hmac)
    body = (b"guardianai-audit-chain-highwater-binding-activation-v1\0"
            + b"".join(_length_prefixed(part) for part in parts))
    return hmac.new(get_key("audit_chain_highwater", include_shared=False),
                    body, hashlib.sha256).hexdigest()


def _ensure_chain_highwater_binding_activation_schema(
        hw: sqlite3.Connection) -> None:
    hw.execute("""
        CREATE TABLE IF NOT EXISTS chain_highwater_binding_activation (
            db_path TEXT PRIMARY KEY,
            observed_at TEXT NOT NULL,
            event_count INTEGER NOT NULL,
            event_head TEXT NOT NULL,
            binding_hmac TEXT NOT NULL,
            row_hmac TEXT NOT NULL
        )
    """)


def _write_chain_highwater_binding_activation(
        hw: sqlite3.Connection, db_path: str, observed_at: str,
        event_count: int, event_head: str, binding_hmac: str) -> int:
    _ensure_chain_highwater_binding_activation_schema(hw)
    mac = _chain_highwater_binding_activation_hmac(
        db_path, observed_at, event_count, event_head, binding_hmac)
    return hw.execute(
        "INSERT OR IGNORE INTO chain_highwater_binding_activation "
        "(db_path, observed_at, event_count, event_head, binding_hmac, "
        "row_hmac) VALUES (?, ?, ?, ?, ?, ?)",
        (db_path, observed_at, event_count, event_head, binding_hmac,
         mac)).rowcount


def _read_chain_highwater_binding_activation(hw: sqlite3.Connection,
                                             db_path: str) -> dict:
    try:
        exists = hw.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='chain_highwater_binding_activation'").fetchone()
        if not exists:
            return {"status": "absent"}
        row = hw.execute(
            "SELECT observed_at, event_count, event_head, binding_hmac, "
            "row_hmac FROM chain_highwater_binding_activation "
            "WHERE db_path = ?", (db_path,)).fetchone()
    except sqlite3.Error:
        return {"status": "unreadable"}
    if not row:
        return {"status": "absent"}
    observed_at, event_count, event_head, binding_hmac, mac = row
    valid_shape = (isinstance(observed_at, str)
                   and isinstance(event_count, int)
                   and not isinstance(event_count, bool)
                   and event_count > 0
                   and isinstance(event_head, str)
                   and isinstance(binding_hmac, str)
                   and isinstance(mac, str))
    valid = False
    if valid_shape:
        expected_binding = _chain_highwater_reanchor_binding_hmac(
            db_path, event_count, event_head)
        expected = _chain_highwater_binding_activation_hmac(
            db_path, observed_at, event_count, event_head, binding_hmac)
        valid = (hmac.compare_digest(binding_hmac, expected_binding)
                 and hmac.compare_digest(mac, expected))
    return {"status": "present", "valid": valid,
            "observed_at": observed_at, "event_count": event_count,
            "event_head": event_head, "binding_hmac": binding_hmac}


def _record_chain_highwater_binding_activation(
        conn: sqlite3.Connection) -> bool:
    """Backfill monotone activation evidence for a currently valid binding.

    Bindings written by this version record activation atomically with the
    binding update. Stores written by guardian42/43 can already contain a
    valid binding without activation evidence; the first write-path start
    under this version records that positive observation before startup's
    high-water write, without changing the binding, events, or verdict
    semantics."""
    db_path = _main_database_path(conn)
    if not db_path:
        return True
    hw = None
    try:
        store = _chain_highwater_store()
        if not store.exists():
            return True
        hw = sqlite3.connect(str(store), timeout=5)
        hw.execute("PRAGMA busy_timeout=5000")
        event_table = hw.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='chain_highwater_reanchor_event'").fetchone()
        if not event_table:
            return True
        row_macs = [r[0] for r in hw.execute(
            "SELECT row_hmac FROM chain_highwater_reanchor_event "
            "WHERE db_path = ? ORDER BY id", (db_path,)).fetchall()]
        binding = _read_chain_highwater_reanchor_binding(hw, db_path)
        if not _chain_highwater_reanchor_binding_matches(
                binding, db_path, row_macs):
            return True
        from datetime import datetime, timezone
        observed_at = datetime.now(timezone.utc).isoformat(
            timespec="seconds")
        _write_chain_highwater_binding_activation(
            hw, db_path, observed_at, binding["count"], binding["head"],
            binding["hmac"])
        hw.commit()
        if os.name != "nt":
            os.chmod(store, 0o600)
        return True
    except Exception:
        try:
            if hw is not None:
                hw.rollback()
        except Exception:
            pass
        return False
    finally:
        if hw is not None:
            hw.close()


def _warn_chain_highwater_binding_activation_not_recorded() -> None:
    warnings.warn(
        "audit high-water re-anchor binding activation evidence could not "
        "be recorded; downgrade warning coverage may be incomplete",
        RuntimeWarning, stacklevel=2)


def _ensure_chain_highwater_reanchor_schema(hw: sqlite3.Connection) -> None:
    hw.execute("""
        CREATE TABLE IF NOT EXISTS chain_highwater_reanchor_event (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            db_path TEXT NOT NULL,
            occurred_at TEXT NOT NULL,
            tip_id INTEGER NOT NULL,
            row_count INTEGER NOT NULL,
            head TEXT NOT NULL,
            at_startup INTEGER NOT NULL,
            row_hmac TEXT NOT NULL
        )
    """)


def _record_chain_highwater_reanchor_event(
        hw: sqlite3.Connection, db_path: str, occurred_at: str,
        tip_id: int, row_count: int, head: str, at_startup: bool) -> bool:
    try:
        hw.execute("BEGIN IMMEDIATE")
        _ensure_chain_highwater_reanchor_schema(hw)
        _ensure_chain_highwater_reanchor_binding_schema(hw)
        prior_macs = [r[0] for r in hw.execute(
            "SELECT row_hmac FROM chain_highwater_reanchor_event "
            "WHERE db_path = ? ORDER BY id", (db_path,)).fetchall()]
        binding = _read_chain_highwater_reanchor_binding(hw, db_path)
        prior_head = _chain_highwater_reanchor_event_chain_head(prior_macs)
        can_rebind = (
            prior_head is not None
            and (binding.get("status") == "absent"
                 or _chain_highwater_reanchor_binding_matches(
                     binding, db_path, prior_macs)))
        mac = _chain_highwater_reanchor_event_hmac(
            db_path, occurred_at, tip_id, row_count, head, at_startup)
        hw.execute(
            "INSERT INTO chain_highwater_reanchor_event "
            "(db_path, occurred_at, tip_id, row_count, head, at_startup, "
            "row_hmac) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (db_path, occurred_at, tip_id, row_count, head,
             1 if at_startup else 0, mac))
        if can_rebind:
            event_count = len(prior_macs) + 1
            event_head = _chain_highwater_reanchor_event_chain_step(
                prior_head, mac)
            binding_mac = _chain_highwater_reanchor_binding_hmac(
                db_path, event_count, event_head)
            updated = hw.execute(
                "UPDATE chain_highwater SET reanchor_event_chain_count=?, "
                "reanchor_event_chain_head=?, reanchor_event_chain_hmac=? "
                "WHERE db_path=?",
                (event_count, event_head, binding_mac, db_path)).rowcount
            if updated != 1:
                raise sqlite3.OperationalError(
                    "high-water anchor row missing for re-anchor binding")
            _write_chain_highwater_binding_activation(
                hw, db_path, occurred_at, event_count, event_head,
                binding_mac)
        pending_exists = hw.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='chain_highwater_reanchor_pending'").fetchone()
        if pending_exists:
            hw.execute(
                "DELETE FROM chain_highwater_reanchor_pending "
                "WHERE db_path = ?", (db_path,))
        hw.commit()
        return True
    except Exception:
        try:
            hw.rollback()
        except Exception:
            pass
        return False


def _record_and_warn_chain_highwater_reanchored(
        hw: sqlite3.Connection, db_path: str, tip_id: int, row_count: int,
        head: str, at_startup: bool) -> None:
    from datetime import datetime, timezone

    when = datetime.now(timezone.utc).isoformat(timespec="seconds")
    persisted = _record_chain_highwater_reanchor_event(
        hw, db_path, when, tip_id, row_count, head, at_startup)
    _warn_chain_highwater_reanchored(db_path, when)
    if not persisted:
        pending_survives = False
        try:
            pending_survives = hw.execute(
                "SELECT 1 FROM chain_highwater_reanchor_pending "
                "WHERE db_path = ?", (db_path,)).fetchone() is not None
        except Exception:
            pass
        if pending_survives:
            message = (
                "audit high-water trust-on-first-use anchor evidence could "
                "not be finalized; authenticated pending evidence remains "
                "in the high-water store")
        else:
            message = (
                "audit high-water trust-on-first-use anchor evidence could "
                "not be persisted; only the transient warning is available")
        warnings.warn(message, RuntimeWarning, stacklevel=2)


def _read_chain_highwater_reanchor_events(hw: sqlite3.Connection,
                                          db_path: str) -> dict:
    info = {
        "highwater_trust_on_first_use_events": 0,
        "highwater_trust_on_first_use_invalid": 0,
        "highwater_trust_on_first_use_latest": None,
        "highwater_trust_on_first_use_pending": 0,
        "highwater_trust_on_first_use_pending_invalid": 0,
        "highwater_trust_on_first_use_pending_latest": None,
        "highwater_trust_on_first_use_binding_present": False,
        "highwater_trust_on_first_use_binding_valid": None,
        "highwater_trust_on_first_use_binding_mismatch": False,
        "highwater_trust_on_first_use_binding_activation_present": False,
        "highwater_trust_on_first_use_binding_activation_valid": None,
        "highwater_trust_on_first_use_binding_activation_invalid": 0,
        "highwater_trust_on_first_use_binding_activation_first_observation": None,
        "highwater_trust_on_first_use_binding_activation_missing_binding": False,
    }
    rows = []
    unreadable = False
    try:
        exists = hw.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='chain_highwater_reanchor_event'").fetchone()
        if exists:
            rows = hw.execute(
                "SELECT id, occurred_at, tip_id, row_count, head, "
                "at_startup, row_hmac FROM chain_highwater_reanchor_event "
                "WHERE db_path = ? ORDER BY id", (db_path,)).fetchall()
    except sqlite3.Error:
        rows = None
        unreadable = True
    row_macs = []
    if rows is not None:
        for (_row_id, occurred_at, tip_id, row_count, head, at_startup,
             mac) in rows:
            row_macs.append(mac)
            valid_shape = (isinstance(occurred_at, str)
                           and isinstance(tip_id, int)
                           and not isinstance(tip_id, bool)
                           and isinstance(row_count, int)
                           and not isinstance(row_count, bool)
                           and isinstance(head, str)
                           and isinstance(at_startup, int)
                           and not isinstance(at_startup, bool)
                           and at_startup in (0, 1)
                           and isinstance(mac, str))
            expected = (_chain_highwater_reanchor_event_hmac(
                db_path, occurred_at, tip_id, row_count, head,
                bool(at_startup)) if valid_shape else "")
            if not valid_shape or not hmac.compare_digest(mac, expected):
                info["highwater_trust_on_first_use_invalid"] += 1
                continue
            info["highwater_trust_on_first_use_events"] += 1
            info["highwater_trust_on_first_use_latest"] = {
                "occurred_at": occurred_at,
                "tip_id": tip_id,
                "row_count": row_count,
                "head": head,
                "at_startup": bool(at_startup),
                "cause": "undetermined",
                "continuity_before_anchor_independently_proven": False,
            }
        binding = _read_chain_highwater_reanchor_binding(hw, db_path)
        if binding.get("status") == "present":
            valid = _chain_highwater_reanchor_binding_matches(
                binding, db_path, row_macs)
            info["highwater_trust_on_first_use_binding_present"] = True
            info["highwater_trust_on_first_use_binding_valid"] = valid
            info["highwater_trust_on_first_use_binding_mismatch"] = not valid
        elif binding.get("status") in ("malformed", "unreadable"):
            info["highwater_trust_on_first_use_binding_present"] = True
            info["highwater_trust_on_first_use_binding_valid"] = False
            info["highwater_trust_on_first_use_binding_mismatch"] = True
    activation = _read_chain_highwater_binding_activation(hw, db_path)
    if activation.get("status") == "unreadable":
        unreadable = True
    elif activation.get("status") == "present":
        info["highwater_trust_on_first_use_binding_activation_present"] = True
        valid = bool(activation.get("valid"))
        info["highwater_trust_on_first_use_binding_activation_valid"] = valid
        if valid:
            info["highwater_trust_on_first_use_binding_activation_first_observation"] = {
                "observed_at": activation["observed_at"],
                "event_count": activation["event_count"],
                "event_head": activation["event_head"],
                "positive_evidence_only": True,
                "absence_of_this_evidence_does_not_disprove_downgrade": True,
            }
            if not info["highwater_trust_on_first_use_binding_present"]:
                info["highwater_trust_on_first_use_binding_activation_missing_binding"] = True
        else:
            info["highwater_trust_on_first_use_binding_activation_invalid"] = 1
    try:
        pending_exists = hw.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='chain_highwater_reanchor_pending'").fetchone()
        pending_rows = (hw.execute(
            "SELECT started_at, tip_id, row_count, head, at_startup, "
            "row_hmac FROM chain_highwater_reanchor_pending "
            "WHERE db_path = ? ORDER BY started_at", (db_path,)).fetchall()
            if pending_exists else [])
    except sqlite3.Error:
        pending_rows = None
        unreadable = True
    if pending_rows is not None:
        for started_at, tip_id, row_count, head, at_startup, mac in pending_rows:
            valid_shape = (isinstance(started_at, str)
                           and isinstance(tip_id, int)
                           and not isinstance(tip_id, bool)
                           and isinstance(row_count, int)
                           and not isinstance(row_count, bool)
                           and isinstance(head, str)
                           and isinstance(at_startup, int)
                           and not isinstance(at_startup, bool)
                           and at_startup in (0, 1)
                           and isinstance(mac, str))
            expected = (_chain_highwater_reanchor_pending_hmac(
                db_path, started_at, tip_id, row_count, head,
                bool(at_startup)) if valid_shape else "")
            if not valid_shape or not hmac.compare_digest(mac, expected):
                info["highwater_trust_on_first_use_pending_invalid"] += 1
                continue
            info["highwater_trust_on_first_use_pending"] += 1
            info["highwater_trust_on_first_use_pending_latest"] = {
                "started_at": started_at,
                "tip_id": tip_id,
                "row_count": row_count,
                "head": head,
                "at_startup": bool(at_startup),
                "finalized": False,
                "cause": "undetermined",
                "continuity_before_anchor_independently_proven": False,
            }
    if unreadable:
        info["highwater_trust_on_first_use_unreadable"] = True
    return info


def _record_chain_highwater(conn: sqlite3.Connection, tip_id: int,
                            row_count: int, head: str, *,
                            at_startup: bool = False) -> bool:
    db_path = _main_database_path(conn)
    if not db_path:
        return True
    hw = None
    try:
        store = _chain_highwater_store()
        presence_marker = _chain_highwater_presence_marker(db_path)
        marker_obstruction = os.path.lexists(presence_marker)
        if not store.exists() and marker_obstruction:
            return False
        store.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(store.parent, 0o700)
            except OSError:
                pass
        hw = sqlite3.connect(str(store), timeout=5)
        hw.execute("PRAGMA busy_timeout=5000")
        schema_versioned = _chain_highwater_schema_versioned(hw)
        allow_legacy_v1 = not _chain_highwater_v2_active(schema_versioned)
        _ensure_chain_highwater_schema(hw)
        existing = _read_chain_highwater_row(hw, db_path)
        if not existing and marker_obstruction:
            return False
        trust_on_first_use = (
            (not existing
             and (at_startup or tip_id != 1 or row_count != 1))
            or (existing and not marker_obstruction))
        completed_missing_evidence = False
        write_v2 = True
        event_tip, event_count, event_head = tip_id, row_count, head
        if existing:
            old_tip, old_count, old_head, old_mac, old_version = existing
            valid_shape = (isinstance(old_tip, int)
                           and not isinstance(old_tip, bool)
                           and isinstance(old_count, int)
                           and not isinstance(old_count, bool)
                           and isinstance(old_head, str)
                           and isinstance(old_mac, str)
                           and isinstance(old_version, int)
                           and not isinstance(old_version, bool))
            if not valid_shape or not _chain_highwater_mac_matches(
                    old_version, db_path, old_tip, old_count, old_head,
                    old_mac, allow_legacy_v1=allow_legacy_v1):
                return False
            write_v2 = False
            if tip_id > old_tip:
                write_v2 = True
            elif (tip_id == old_tip and row_count == old_count
                  and head == old_head and old_version == 1):
                write_v2 = True
            if not write_v2:
                event_tip = old_tip
                event_count = old_count
                event_head = old_head
        if trust_on_first_use:
            from datetime import datetime, timezone
            started_at = datetime.now(timezone.utc).isoformat(
                timespec="seconds")
            try:
                _write_chain_highwater_reanchor_pending(
                    hw, db_path, started_at, event_tip, event_count,
                    event_head, at_startup)
            except Exception:
                try:
                    hw.rollback()
                except Exception:
                    pass
        if existing:
            if trust_on_first_use:
                try:
                    hw.commit()
                except Exception:
                    try:
                        hw.rollback()
                    except Exception:
                        pass
            if not _record_chain_highwater_presence(db_path):
                return False
            completed_missing_evidence = not marker_obstruction
            if tip_id > old_tip:
                anchor = conn.execute(
                    "SELECT chain_hash FROM audit_logs WHERE id = ?",
                    (old_tip,)).fetchone()
                if not anchor or anchor[0] != old_head:
                    return False
        if not write_v2:
            if trust_on_first_use and completed_missing_evidence:
                _record_and_warn_chain_highwater_reanchored(
                    hw, db_path, old_tip, old_count, old_head, at_startup)
            return True
        mac = _chain_highwater_hmac(db_path, tip_id, row_count, head)
        cursor = hw.execute(
            "INSERT INTO chain_highwater "
            "(db_path, tip_id, row_count, head, row_hmac, mac_version) "
            "VALUES (?, ?, ?, ?, ?, 2) ON CONFLICT(db_path) DO UPDATE SET "
            "tip_id=excluded.tip_id, row_count=excluded.row_count, "
            "head=excluded.head, row_hmac=excluded.row_hmac, "
            "mac_version=2 "
            "WHERE excluded.tip_id > chain_highwater.tip_id "
            "OR (excluded.tip_id = chain_highwater.tip_id "
            "AND excluded.row_count = chain_highwater.row_count "
            "AND excluded.head = chain_highwater.head "
            "AND chain_highwater.mac_version = 1)",
            (db_path, tip_id, row_count, head, mac))
        hw.commit()
        if cursor.rowcount:
            _record_chain_highwater_v2_activation()
            if not _record_chain_highwater_presence(db_path):
                return False
            completed_missing_evidence = True
        if os.name != "nt":
            os.chmod(store, 0o600)
        if trust_on_first_use and completed_missing_evidence:
            _record_and_warn_chain_highwater_reanchored(
                hw, db_path, tip_id, row_count, head, at_startup)
        return True
    except Exception:
        return False
    finally:
        if hw is not None:
            hw.close()


def _verify_chain_highwater(conn: sqlite3.Connection, rows: list,
                            *, require_anchor: bool = True) -> dict:
    result = {"ok": True, "highwater_anchor": False}
    db_path = _main_database_path(conn)
    if not db_path:
        result["highwater_anchor"] = None
        return result
    store = _chain_highwater_store()
    anchored = _chain_highwater_presence_present(db_path)
    initial_anchor_required = require_anchor and bool(rows)
    if not store.exists():
        if anchored:
            result.update(
                ok=False, highwater_missing=True,
                reason="audit high-water store is missing after an anchor "
                       "was recorded - rollback evidence was removed")
        elif initial_anchor_required:
            result.update(
                ok=False, highwater_missing=True,
                reason="audit rows exist but the initial high-water anchor "
                       "is missing - the anchor write failed or rollback "
                       "evidence was removed")
        return result
    hw = None
    allow_legacy_v1 = False
    try:
        hw = sqlite3.connect(store.resolve().as_uri() + "?mode=ro",
                             uri=True, timeout=5)
        schema_versioned = _chain_highwater_schema_versioned(hw)
        allow_legacy_v1 = not _chain_highwater_v2_active(schema_versioned)
        row = _read_chain_highwater_row(hw, db_path)
        result.update(_read_chain_highwater_reanchor_events(hw, db_path))
    except sqlite3.Error as e:
        result.update(ok=False,
                      reason="audit high-water store is unreadable: "
                             f"{e}")
        return result
    finally:
        if hw is not None:
            hw.close()
    if not row:
        if anchored:
            result.update(
                ok=False, highwater_missing=True,
                reason="audit high-water record is missing after an anchor "
                       "was recorded - rollback evidence was removed")
        elif initial_anchor_required:
            result.update(
                ok=False, highwater_missing=True,
                reason="audit rows exist but the initial high-water anchor "
                       "is missing - the anchor write failed or rollback "
                       "evidence was removed")
        return result
    tip_id, row_count, hw_head, mac, mac_version = row
    valid_shape = (isinstance(tip_id, int) and not isinstance(tip_id, bool)
                   and isinstance(row_count, int)
                   and not isinstance(row_count, bool)
                   and isinstance(hw_head, str) and isinstance(mac, str)
                   and isinstance(mac_version, int)
                   and not isinstance(mac_version, bool))
    if not valid_shape or not _chain_highwater_mac_matches(
            mac_version, db_path, tip_id, row_count, hw_head, mac,
            allow_legacy_v1=allow_legacy_v1):
        result.update(ok=False,
                      highwater_anchor=True,
                      key_mismatch_possible=True,
                      reason="audit high-water signature invalid - the "
                             "high-water store was modified or its signing "
                             "key changed")
        return result
    result.update(highwater_anchor=True, highwater_tip_id=tip_id,
                  highwater_row_count=row_count)
    current_tip = rows[-1][0] if rows else 0
    if tip_id > current_tip:
        result.update(ok=False, rollback_detected=True,
                      reason="audit rows deleted or database rolled back "
                             "behind the recorded high-water mark")
        return result
    if tip_id:
        stored = conn.execute(
            "SELECT chain_hash FROM audit_logs WHERE id = ?",
            (tip_id,)).fetchone()
        if not stored or stored[0] != hw_head:
            result.update(ok=False, rollback_detected=True,
                          reason="recorded high-water audit row is missing "
                                 "or replaced - rollback or fork detected")
            return result
    if require_anchor and not anchored:
        result.update(
            ok=False, highwater_marker_missing=True,
            reason="audit high-water presence marker is missing - the "
                   "marker write failed or anchor evidence was removed")
    return result


_chain_lock = threading.Lock()


def audit_log(conn: sqlite3.Connection, agent: str, request: str,
              result: str, latency_ms: int = None) -> int:
    """Append one entry to audit_logs, commit, and return its row id.

    The read-head -> hash -> insert -> update_state sequence is a single
    critical section: two concurrent writers (e.g. ThreadingHTTPServer
    request threads, each with its own connection) would otherwise chain
    off the same prev head and fork the chain - which verify then reports
    as 'broken' even though nobody tampered. The lock serialises threads
    in-process; BEGIN IMMEDIATE serialises writers across CLI/UI processes
    before the head is read."""
    with _chain_lock:
        conn.execute("BEGIN IMMEDIATE")
        try:
            prev_row = conn.execute(
                "SELECT chain_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev = prev_row[0] if prev_row and prev_row[0] else ""
            ts = conn.execute("SELECT CURRENT_TIMESTAMP").fetchone()[0]
            # BEGIN IMMEDIATE above serialises writers, so the next id can
            # be calculated before insert. Use sqlite_sequence as well as
            # MAX(id): AUTOINCREMENT must not reuse an id after a rolled-back
            # or tamper-deleted row, because tasks reference audit_entry_id.
            # Hashing the id matters too: without it, rewriting an id while
            # preserving sort order left the chain unchanged even though
            # audit-entry references had been retargeted.
            has_sequence = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='sqlite_sequence'").fetchone() is not None
            max_id = conn.execute(
                "SELECT COALESCE(MAX(id), 0) FROM audit_logs"
            ).fetchone()[0]
            sequence = 0
            if has_sequence:
                seq_row = conn.execute(
                    "SELECT seq FROM sqlite_sequence WHERE name='audit_logs'"
                ).fetchone()
                sequence = seq_row[0] if seq_row else 0
            next_id = max(max_id, sequence) + 1
            h = _chain_hash(prev, agent, request, result, ts, latency_ms,
                            row_id=next_id)
            cur = conn.execute(
                "INSERT INTO audit_logs (id, agent, request, result, timestamp, "
                "latency_ms, chain_hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (next_id, agent, request, result, ts, latency_ms, h))
            # one transaction: the row insert + chain_state update commit
            # together, so a crash can never leave a committed row beside a
            # stale state (which would read as 'tail deleted' - a false
            # tamper report).
            _update_chain_state(conn, commit=False)
            row_count = conn.execute(
                "SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        activation_recorded = (
            _record_chain_highwater_binding_activation(conn))
        highwater_recorded = _record_chain_highwater(
            conn, next_id, row_count, h)
        if not highwater_recorded:
            _warn_chain_highwater_not_recorded()
        if not activation_recorded:
            _warn_chain_highwater_binding_activation_not_recorded()
        return cur.lastrowid


def _key_reinitialization_notices() -> dict:
    from guardian_ai.kms import key_reinitialization
    notices = {}
    for service in ("audit_chain", "audit_chain_highwater"):
        notice = key_reinitialization(service)
        if notice:
            notices[service] = notice
    return notices


def _with_key_reinitialization_notice(result: dict) -> dict:
    notices = _key_reinitialization_notices()
    if not notices:
        return result
    result["key_reinitialized"] = True
    result["reinitialized_keys"] = sorted(notices)
    notice = notices.get("audit_chain")
    if notice:
        if notice.get("reinitialized_at"):
            result["key_reinitialized_at"] = notice["reinitialized_at"]
        if notice.get("backup_file"):
            result["key_backup_file"] = notice["backup_file"]
        if notice.get("backup_path"):
            result["key_backup_path"] = notice["backup_path"]
    if result.get("ok"):
        services = ", ".join(sorted(notices))
        result.update(
            ok=False, broken_at=None,
            reason="key reinitialization is recorded for "
                   f"{services} - the current chain can authenticate "
                   "only under replacement key material, so continuity "
                   "before the replacement cannot be verified")
        return result
    evidence = []
    if notice and notice.get("backup_file"):
        evidence.append(f"backup: {notice['backup_file']}")
    if notice and notice.get("marker_file"):
        evidence.append(f"record: {notice['marker_file']}")
    if notice:
        detail = "audit_chain key reinitialization is recorded"
    else:
        detail = ("key reinitialization is recorded for "
                  + ", ".join(sorted(notices)))
    if evidence:
        detail += " (" + ", ".join(evidence) + ")"
    result["reason"] = (
        f"{result.get('reason')}; {detail} - the verification failure "
        "may be caused by the key replacement")
    return result


def _audit_id_gap(conn: sqlite3.Connection, rows: list):
    sequence = 0
    try:
        row = conn.execute(
            "SELECT seq FROM sqlite_sequence WHERE name='audit_logs'"
        ).fetchone()
        if row and isinstance(row[0], int) and not isinstance(row[0], bool):
            sequence = max(0, row[0])
    except sqlite3.Error:
        pass
    max_id = rows[-1][0] if rows else 0
    span = max(max_id, sequence)
    missing_count = span - len(rows)
    if missing_count <= 0:
        return None
    expected = 1
    first_missing = None
    for row in rows:
        rid = row[0]
        if rid > expected:
            first_missing = expected
            break
        if rid == expected:
            expected += 1
    if first_missing is None:
        first_missing = max_id + 1 if rows else 1
    return {"count": missing_count, "first": first_missing}


def _verify_audit_chain_impl(conn: sqlite3.Connection,
                             *, require_highwater_anchor: bool = True) -> dict:
    """Recompute the whole chain + the authenticated head. Returns
    {'ok': bool, 'broken_at': id|None}. The chain_state check catches
    truncation: deleting the newest rows leaves a valid-looking chain but
    a stale count/head that only the key-holder could update."""
    try:
        quick = conn.execute("PRAGMA quick_check").fetchone()[0]
    except sqlite3.Error as e:
        return {"ok": False, "broken_at": None,
                "reason": f"sqlite quick_check could not run: {e}"}
    if quick != "ok":
        detail = " ".join(str(quick).split())
        return {"ok": False, "broken_at": None,
                "sqlite_quick_check": detail,
                "reason": f"sqlite quick_check failed: {detail}"}
    rows = conn.execute(
        "SELECT id, agent, request, result, timestamp, latency_ms, "
        "chain_hash FROM audit_logs ORDER BY id").fetchall()
    prev = ""
    legacy_rows = 0
    v2_rows = 0
    v3_rows = 0
    for rid, agent, req, res, ts, latency, stored in rows:
        if stored is None:
            return _with_key_reinitialization_notice(
                {"ok": False, "broken_at": rid, "reason": "missing chain_hash"})
        version = _chain_hash_version(prev, agent, req, res, ts, stored,
                                      latency, row_id=rid)
        if version == 0:
            return _with_key_reinitialization_notice(
                {"ok": False, "broken_at": rid,
                 "key_mismatch_possible": True,
                 "reason": "row content or chain_hash was modified, "
                           "or the audit key changed"})
        if version == 1:
            legacy_rows += 1
        elif version == 2:
            v2_rows += 1
        else:
            v3_rows += 1
        prev = stored
    state = conn.execute(
        "SELECT row_count, head, state_hmac FROM chain_state "
        "WHERE id = 1").fetchone()
    # Missing chain_state IS tampering - init always creates it, even for
    # an empty database. Otherwise deleting every row plus the state would
    # look identical to a never-used install.
    if not state:
        return _with_key_reinitialization_notice(
            {"ok": False, "broken_at": None,
             "reason": "chain_state missing - possible tamper"})
    if state:
        scount, shead, shmac = state
        if shmac != _state_hmac(scount, shead):
            return _with_key_reinitialization_notice(
                {"ok": False, "broken_at": None,
                 "key_mismatch_possible": True,
                 "reason": "chain_state signature invalid - the state "
                           "was modified or the audit key changed"})
        if scount != len(rows) or shead != (prev or ""):
            return _with_key_reinitialization_notice(
                {"ok": False, "broken_at": None,
                 "reason": "tail rows deleted or head replaced"})
    highwater = _verify_chain_highwater(
        conn, rows, require_anchor=require_highwater_anchor)
    highwater_info = {k: v for k, v in highwater.items() if k != "ok"}
    id_gap = _audit_id_gap(conn, rows)
    if id_gap:
        reason = (f"{id_gap['count']} audit row(s) missing from "
                  "the id sequence - rows were deleted or the "
                  "database was rolled back")
        if not highwater.get("ok") and highwater.get("reason"):
            reason += ("; high-water check also failed: "
                       + highwater["reason"])
        return _with_key_reinitialization_notice(
            {"ok": False, "broken_at": id_gap["first"],
             "missing_audit_rows": id_gap["count"],
             **highwater_info,
             "reason": reason})
    if not highwater.get("ok"):
        failure = {"ok": False, "broken_at": None}
        failure.update(highwater_info)
        return _with_key_reinitialization_notice(failure)
    # The append-only layer is enforcement, not content - verify it is
    # actually present (an attacker could DROP the triggers while the
    # chain stays intact, so reporting its presence is honest).
    present = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
    missing = [t for t in _EXPECTED_TRIGGERS if t not in present]
    # Work-record integrity: forged tasks/task_queue rows (invalid HMAC
    # or unsigned inserts after signing began) are detected here too,
    # so a fabricated 'done' record is not mistaken for real work. The
    # format counts disclose the verification scope: legacy work MACs
    # authenticate their fields but not the row id/table binding that v2
    # adds (same historical-compatibility rule as pre-v3 audit rows).
    work_scan = _scan_work_signatures(conn)
    bad = _forged_work_records(conn, work_scan)
    return _with_key_reinitialization_notice(
        {"ok": bad == 0, "broken_at": None, "entries": len(rows),
         "triggers_missing": missing, "forged_tasks": bad,
         "legacy_hash_rows": legacy_rows,
         "v2_hash_rows": v2_rows,
         "v3_hash_rows": v3_rows,
         "authenticated_fields": ["agent", "request", "result", "timestamp"],
         "metadata_fields": ["id", "latency_ms"],
         "metadata_authenticated_rows": v3_rows,
         "metadata_unauthenticated_rows": legacy_rows + v2_rows,
         "work_signature_legacy_rows": work_scan["legacy"],
         "work_signature_v2_rows": work_scan["v2"],
         "work_signature_replayed_rows": work_scan["replayed"],
         **highwater_info,
         "reason": f"{bad} forged work-record row(s) - invalid or "
                   "replayed signature" if bad else None})


def _verify_audit_chain_checked(conn: sqlite3.Connection,
                                *, require_highwater_anchor: bool) -> dict:
    from guardian_ai.kms import KeyConfigurationError
    try:
        return _verify_audit_chain_impl(
            conn, require_highwater_anchor=require_highwater_anchor)
    except KeyConfigurationError as e:
        return {"ok": False, "broken_at": None,
                "key_configuration_error": True,
                "reason": str(e)}


def verify_audit_chain(conn: sqlite3.Connection) -> dict:
    return _verify_audit_chain_checked(
        conn, require_highwater_anchor=True)


def audit_chain_evidence_advisories(verify_result: dict) -> list:
    """Additive forensic-evidence warnings in a verify result.

    These are presentation inputs only: none of them participates in the
    chain verdict, and a valid legacy/unbound store therefore produces no
    advisory merely because binding columns are absent.
    """
    if not isinstance(verify_result, dict):
        return []
    advisories = []
    if verify_result.get(
            "highwater_trust_on_first_use_binding_mismatch"):
        advisories.append({"code": "binding_mismatch"})
    if verify_result.get(
            "highwater_trust_on_first_use_binding_activation_missing_binding"):
        advisories.append({"code": "binding_missing_after_activation"})
    activation_invalid = verify_result.get(
        "highwater_trust_on_first_use_binding_activation_invalid") or 0
    if activation_invalid:
        advisories.append({"code": "binding_activation_invalid",
                           "count": activation_invalid})
    pending = verify_result.get(
        "highwater_trust_on_first_use_pending") or 0
    if pending:
        advisories.append({"code": "pending_unfinalized",
                           "count": pending})
    pending_invalid = verify_result.get(
        "highwater_trust_on_first_use_pending_invalid") or 0
    if pending_invalid:
        advisories.append({"code": "pending_invalid",
                           "count": pending_invalid})
    invalid = verify_result.get(
        "highwater_trust_on_first_use_invalid") or 0
    if invalid:
        advisories.append({"code": "event_invalid",
                           "count": invalid})
    if verify_result.get("highwater_trust_on_first_use_unreadable"):
        advisories.append({"code": "evidence_unreadable"})
    if verify_result.get("live_anchor_trust_on_first_use"):
        advisories.append({"code": "live_anchor_trust_on_first_use",
                           "count": verify_result.get(
                               "live_trust_on_first_use_events") or 0})
    return advisories


def verify_backup_chain(backup_conn: sqlite3.Connection,
                        live_conn: sqlite3.Connection) -> dict:
    """Verify a backup's integrity and its currency against the live chain.

    verify_audit_chain() is intentionally self-contained: an obsolete but
    untampered backup still verifies because its embedded chain_state was
    signed with the same KMS key. That is not sufficient evidence for a
    restore decision - copying that snapshot over the live DB would erase
    newer audit rows. A restorable backup must therefore both verify
    internally and match the live chain's authenticated head/count.
    When the live chain itself was adopted trust-on-first-use on this
    machine, that adoption is reported in the result
    (live_anchor_trust_on_first_use): the match then proves equality
    with a chain whose pre-anchor continuity is unproven here, and
    the presentation layer says so instead of letting 'current'
    imply more than was shown.
    """
    try:
        result = _verify_audit_chain_checked(
            backup_conn, require_highwater_anchor=False)
    except sqlite3.Error as e:
        return {"ok": False, "broken_at": None,
                "backup_status": "incompatible-format",
                "format_incompatible": True,
                "reason": "backup schema is not readable as a "
                          f"GuardianAI audit backup: {e}"}
    if not result.get("ok"):
        result["backup_status"] = "broken"
        return result

    live = verify_audit_chain(live_conn)
    backup_state = backup_conn.execute(
        "SELECT row_count, head FROM chain_state WHERE id = 1").fetchone()
    live_state = live_conn.execute(
        "SELECT row_count, head FROM chain_state WHERE id = 1").fetchone()
    bcount, bhead = backup_state[:2] if backup_state else (None, None)
    lcount, lhead = live_state[:2] if live_state else (None, None)
    result["backup_entries"] = bcount
    result["live_entries"] = lcount

    # Provenance of the comparison itself: a 'current' verdict below
    # proves this backup equals the live chain's authenticated
    # head/count. If that live chain was adopted trust-on-first-use on
    # this machine (a restored or moved DB), its continuity before the
    # local anchor is not independently proven - the verdict must not
    # silently borrow credibility the anchor does not have, so the
    # adoption is carried into the result for presentation.
    live_tofu_events = live.get("highwater_trust_on_first_use_events") or 0
    if live_tofu_events:
        result["live_anchor_trust_on_first_use"] = True
        result["live_trust_on_first_use_events"] = live_tofu_events

    live_rollback = bool(live.get("rollback_detected"))
    if not live.get("ok") and not live_rollback:
        result.update(
            ok=False,
            backup_status="live-unverified",
            reason="live audit chain is broken - cannot establish "
                   "whether this backup is current")
        return result
    if live_rollback:
        result["live_rollback_detected"] = True

    if (bcount, bhead) == (lcount, lhead):
        if live_rollback:
            result.update(
                ok=False, broken_at=None,
                backup_status="live-rolled-back",
                reason="live database is behind its recorded high-water "
                       "mark even though it matches this backup")
            return result
        result["backup_status"] = "current"
        return result

    status = "diverged"
    if bcount < lcount:
        if bcount == 0:
            live_prefix_head = ""
        else:
            row = live_conn.execute(
                "SELECT chain_hash FROM audit_logs ORDER BY id "
                "LIMIT 1 OFFSET ?", (bcount - 1,)).fetchone()
            live_prefix_head = row[0] if row else None
        if live_prefix_head == bhead:
            status = "outdated"
            delta = lcount - bcount
            noun = "entry" if delta == 1 else "entries"
            reason = (f"backup is outdated: it ends at entry {bcount}; "
                      f"the live chain has {lcount} entries - restoring "
                      f"it would erase {delta} newer {noun}")
        else:
            reason = ("backup chain diverges from the live audit chain - "
                      "restoring it would replace current records")
    elif bcount > lcount:
        status = "newer-than-live"
        reason = ("backup is newer than the live database: the live "
                  "database may already have been rolled back")
    else:
        reason = ("backup chain head differs from the live audit chain "
                  "at the same length - diverged or tampered")
    result.update(ok=False, broken_at=None, backup_status=status,
                  reason=reason)
    return result


def _iter_signed_work_rows(conn: sqlite3.Connection):
    for rid, tid, agent, st, pri, sig in conn.execute(
            "SELECT id, task_id, agent, status, priority, row_hmac "
            "FROM task_queue WHERE row_hmac IS NOT NULL ORDER BY id"):
        yield ("task_queue", rid, sig, _work_signature_version(
            "task_queue", rid, sig, tid, agent, st, pri))
    for rid, ag, pri, desc, eid, sig in conn.execute(
            "SELECT id, agent, priority, description, audit_entry_id, "
            "row_hmac FROM tasks WHERE row_hmac IS NOT NULL ORDER BY id"):
        yield ("tasks", rid, sig, _work_signature_version(
            "tasks", rid, sig, ag, pri, desc, eid))


def _work_duplicate_signature_is_replay(table_name: str, version: int) -> bool:
    """Whether a repeated otherwise-valid work-record signature is decisive
    replay evidence. v2 authenticates the row id, and legacy task_queue
    signatures authenticate a distinct task id. Legacy tasks signatures do
    not: same-type steps without descriptions in one request legitimately
    share every signed field."""
    return version == 2 or (version == 1 and table_name == "task_queue")


def _scan_work_signatures(conn: sqlite3.Connection) -> dict:
    """Classify signed work-record rows by the MAC format they satisfy.
    A repeated signature inside one table is replay evidence only when the
    authenticated input must differ between legitimate rows. That premise
    holds for task_queue (whose legacy input includes the task id) and v2
    (which binds the row id), but not for legacy tasks rows: the historical
    writer could sign identical no-description same-type steps in one
    request."""
    scan = {"invalid": 0, "legacy": 0, "v2": 0, "replayed": 0}
    seen = {table: set() for table in _WORK_TABLES}
    for table, _, sig, version in _iter_signed_work_rows(conn):
        if version == 0:
            scan["invalid"] += 1
        elif (sig in seen[table]
              and _work_duplicate_signature_is_replay(table, version)):
            scan["replayed"] += 1
            continue
        else:
            scan[{2: "v2", 1: "legacy"}[version]] += 1
        seen[table].add(sig)
    return scan


def _forged_work_records(conn: sqlite3.Connection, scan: dict = None) -> int:
    """Count work-record rows (tasks + task_queue) whose HMAC signature
    is invalid or decisive replay evidence, plus unsigned rows inside the
    authenticated signing range - i.e. forged INSERTs that could not produce
    a valid signature."""
    scan = scan if scan is not None else _scan_work_signatures(conn)
    bad = scan["invalid"] + scan["replayed"]
    contexts = {table: _work_integrity_context(conn, table)
                for table in _WORK_TABLES}
    for table, ctx in contexts.items():
        if ctx["boundary_error"]:
            bad += 1
        if ctx["legacy_mismatch"]:
            bad += 1
        first_signed = ctx["first_signed"]
        if first_signed is not None:
            bad += conn.execute(
                f"SELECT COUNT(*) FROM {table} WHERE row_hmac IS NULL "
                "AND id >= ?", (first_signed,)).fetchone()[0]
    return bad


def _forged_rows(conn: sqlite3.Connection) -> list:
    """List the forged work-record rows so a 'forged: N' count can be
    investigated - a count alone can't show WHICH rows were fabricated."""
    out = []
    contexts = {table: _work_integrity_context(conn, table)
                for table in _WORK_TABLES}
    for table, ctx in contexts.items():
        if ctx["boundary_error"]:
            out.append({"table": table, "id": None, "agent": "",
                        "reason": ctx["boundary_error"]})
        if ctx["legacy_mismatch"]:
            out.append({"table": table, "id": None, "agent": "",
                        "reason": "legacy unsigned-row boundary changed"})
    seen_signatures = {table: set() for table in _WORK_TABLES}
    for rid, tid, agent, st, pri, sig in conn.execute(
            "SELECT id, task_id, agent, status, priority, row_hmac "
            "FROM task_queue ORDER BY id").fetchall():
        if sig is None:
            continue
        version = _work_signature_version(
            "task_queue", rid, sig, tid, agent, st, pri)
        if not version:
            out.append({"table": "task_queue", "id": rid, "agent": agent,
                        "status": st, "reason": "invalid signature"})
        elif (sig in seen_signatures["task_queue"]
              and _work_duplicate_signature_is_replay(
                  "task_queue", version)):
            out.append({"table": "task_queue", "id": rid, "agent": agent,
                        "status": st, "reason": "duplicate signature"})
        seen_signatures["task_queue"].add(sig)
    first_signed = contexts["task_queue"]["first_signed"]
    if first_signed is not None:
        for rid, agent in conn.execute(
                "SELECT id, agent FROM task_queue WHERE row_hmac IS NULL "
                "AND id >= ?", (first_signed,)).fetchall():
            out.append({"table": "task_queue", "id": rid, "agent": agent,
                        "reason": "unsigned insert"})
    for rid, ag, pri, desc, eid, sig in conn.execute(
            "SELECT id, agent, priority, description, audit_entry_id, "
            "row_hmac FROM tasks ORDER BY id").fetchall():
        if sig is None:
            continue
        version = _work_signature_version(
            "tasks", rid, sig, ag, pri, desc, eid)
        if not version:
            out.append({"table": "tasks", "id": rid, "agent": ag,
                        "description": desc, "reason": "invalid signature"})
        elif (sig in seen_signatures["tasks"]
              and _work_duplicate_signature_is_replay("tasks", version)):
            out.append({"table": "tasks", "id": rid, "agent": ag,
                        "description": desc, "reason": "duplicate signature"})
        seen_signatures["tasks"].add(sig)
    first_signed = contexts["tasks"]["first_signed"]
    if first_signed is not None:
        for rid, agent in conn.execute(
                "SELECT id, agent FROM tasks WHERE row_hmac IS NULL "
                "AND id >= ?", (first_signed,)).fetchall():
            out.append({"table": "tasks", "id": rid, "agent": agent,
                        "reason": "unsigned insert"})
    return out


def _verify_task_signatures(conn: sqlite3.Connection) -> dict:
    bad = _forged_work_records(conn)
    return {"ok": bad == 0, "broken_at": None,
            "forged_tasks": bad,
            "reason": f"{bad} forged work-record row(s) - invalid or "
                      "replayed signature" if bad else None}


def _next_work_row_id(conn: sqlite3.Connection, table_name: str) -> int:
    """Next AUTOINCREMENT row id for a work table. The id is part of the
    v2 signature input, so it must be known before the INSERT."""
    _check_work_table(table_name)
    max_id = conn.execute(
        f"SELECT COALESCE(MAX(id), 0) FROM {table_name}").fetchone()[0]
    sequence = 0
    has_sequence = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' "
        "AND name='sqlite_sequence'").fetchone() is not None
    if has_sequence:
        seq_row = conn.execute(
            "SELECT seq FROM sqlite_sequence WHERE name=?",
            (table_name,)).fetchone()
        sequence = seq_row[0] if seq_row else 0
    return max(max_id, sequence) + 1


def record_tasks(conn: sqlite3.Connection, agent: str, complexity: str,
                 steps: list, execution_steps: list = None,
                 audit_entry_id: int = None) -> None:
    """Persist plan steps into tasks + task_queue.

    `execution_steps` (Executor's step outcomes) supply real statuses;
    without them every step is assumed 'done'."""
    priority = "high" if complexity == "complex" else "medium"
    normalize = {"ok": "done", "fail": "failed",
                 "blocked": "blocked", "partial": "failed",
                 "redacted": "done"}
    status_by_type = {}
    for s in execution_steps or []:
        status_by_type.setdefault(
            s.get("step"), normalize.get(s.get("status"), "done"))
    started_immediate = False
    if not conn.in_transaction:
        # Hold the write lock before computing row ids. Without this two
        # concurrent request threads could choose the same next id; the
        # loser must fail visibly rather than sign the wrong row identity.
        conn.execute("BEGIN IMMEDIATE")
        started_immediate = True
    try:
        for step in steps:
            stype = step.get("type")
            if stype == "audit":
                status = "done"  # this record itself is the audit trail
            elif execution_steps is None:
                status = "pending"  # no execution info - do not claim 'done'
            else:
                status = status_by_type.get(stype, "skipped")
                # 'skipped' is honest when a gate (e.g. PHI) stopped the run
            desc = (step.get("description") or step.get("desc")
                    or step.get("text") or stype)
            task_row_id = _next_work_row_id(conn, "tasks")
            conn.execute(
                "INSERT INTO tasks (id, agent, priority, description, "
                "audit_entry_id, row_hmac) VALUES (?, ?, ?, ?, ?, ?)",
                (task_row_id, agent, priority, desc, audit_entry_id,
                 _row_hmac(task_row_id, agent, priority, desc,
                           audit_entry_id)))
            tid = task_row_id
            queue_row_id = _next_work_row_id(conn, "task_queue")
            conn.execute(
                "INSERT INTO task_queue (id, task_id, agent, status, "
                "priority, row_hmac) VALUES (?, ?, ?, ?, ?, ?)",
                (queue_row_id, tid, agent, status, priority,
                 _task_hmac(queue_row_id, tid, agent, status, priority)))
        conn.commit()
    except Exception:
        if started_immediate:
            conn.rollback()
        raise
    _anchor_work_signing_boundaries(conn)


def _prune_rotated_files(directory, pattern: str, keep: int = 10) -> None:
    """Best-effort pruning for rotation files without failing the writer."""
    try:
        matches = list(directory.glob(pattern))
    except OSError:
        return
    entries = []
    for path in matches:
        try:
            info = path.stat()
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        entries.append((info.st_mtime_ns, path.name, path))
    entries.sort(key=lambda entry: (entry[0], entry[1]))
    for _, _, old in entries[:-keep]:
        try:
            old.unlink()
        except OSError:
            continue


def export_audit(conn: sqlite3.Connection, limit: int = None,
                 out_dir: str = None) -> str:
    """Export audit entries as an AES-256-GCM file. Exports ALL entries by
    default - a partial export is not a complete audit trail. `truncated`
    flags an intentional cap (limit set).

    Requires the `cryptography` package. Returns the .enc file path.

    Evidence scope (docs/ARCHITECTURE.md, "Forensic evidence scope"):
    the payload carries the entries, the work record and the signed
    chain_state head - that head is the export's own portable anchor.
    The machine-local high-water store and re-anchor events are NOT
    exported; they stay in .shield_keys by design.
    """
    import json
    from datetime import datetime
    from pathlib import Path

    from guardian_ai.encryption import Encryption

    # `limit` feeds the SQL LIMIT clause: negative values are SQLite's
    # "unlimited", and strings coerce - both misreport `truncated`.
    if limit is not None and (isinstance(limit, bool)
                              or not isinstance(limit, int) or limit < 0):
        raise ValueError("export limit must be a non-negative integer or None")
    # Entries, chain_state, and the work record must come from one SQLite
    # snapshot. Otherwise a concurrent audit append can land after the
    # entries scan but before the signed head is read, producing an export
    # whose entries can never reach that head. sqlite3 only auto-opens
    # transactions for writes, so BEGIN explicitly; rollback simply ends
    # this read-only snapshot.
    snapshot = not conn.in_transaction
    if snapshot:
        conn.execute("BEGIN")
    try:
        total = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
        if limit is None:
            rows = conn.execute(
                "SELECT id, agent, request, result, timestamp, latency_ms, "
                "chain_hash FROM audit_logs ORDER BY id DESC").fetchall()
        else:
            rows = conn.execute(
                "SELECT id, agent, request, result, timestamp, latency_ms, "
                "chain_hash FROM audit_logs ORDER BY id DESC LIMIT ?",
                (min(limit, total),)).fetchall()
        truncated = len(rows) < total
        state = conn.execute(
            "SELECT row_count, head, state_hmac FROM chain_state "
            "WHERE id = 1").fetchone()
        # A complete audit snapshot includes the work record, not just the
        # event log - tasks/task_queue show what was planned and its outcome.
        tasks = conn.execute(
            "SELECT t.id, t.agent, t.priority, t.description, "
            "t.audit_entry_id, q.status FROM tasks t "
            "LEFT JOIN task_queue q ON q.task_id = t.id").fetchall()
    finally:
        if snapshot:
            conn.rollback()
    # Anchor: embedding the signed chain head lets a stored export prove
    # the DB state at export time - an attacker who later rolls back
    # audit rows + chain_state cannot alter this file (AES-GCM, key kept
    # outside the DB), so the rollback becomes detectable.
    payload = json.dumps(
        {"chain_state": {"row_count": state[0], "head": state[1],
                         "state_hmac": state[2]} if state else None,
         "truncated": truncated,
         "entries": [{"id": r[0], "agent": r[1], "request": r[2],
                      "result": r[3], "timestamp": r[4],
                      "latency_ms": r[5], "chain_hash": r[6]}
                     for r in reversed(rows)],
         # work_record is operational state, not audit-grade - it is not
         # chain-protected and can be falsified by INSERT (task_queue is
         # the working queue, audit_logs is the immutable record). Mark
         # it so the snapshot is not mistaken for verified audit data.
         "work_record_unverified": True,
         "work_record": [{"id": t[0], "agent": t[1], "priority": t[2],
                          "description": t[3], "audit_entry_id": t[4],
                          "status": t[5]} for t in tasks]},
        ensure_ascii=False, indent=2)
    blob = Encryption().encrypt(payload)

    directory = Path(out_dir) if out_dir else Path(DB_PATH).parent
    if out_dir:
        directory.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(directory, 0o700)
            except OSError:
                pass
    stamp = f"{datetime.now():%Y%m%d_%H%M%S}"
    path = directory / f"audit_export_{stamp}.enc"
    suffix = 2
    while path.exists():
        path = directory / f"audit_export_{stamp}_{suffix}.enc"
        suffix += 1
    path.write_text(blob, encoding="utf-8")
    if os.name != "nt":
        os.chmod(path, 0o600)
    # keep only the latest 10 exports - an unbounded folder would repeat
    # the audit-growth problem it was meant to solve.
    _prune_rotated_files(directory, "audit_export_*.enc")
    return str(path)


def backup_database(conn: sqlite3.Connection, out_dir: str = None) -> str:
    """Write a consistent VACUUM INTO snapshot and return its path.

    Same-second backups never overwrite each other: audit-..._2.db,
    audit-..._3.db, ... . The audit-*.db rotation keeps the latest 10.

    Evidence scope (docs/ARCHITECTURE.md, "Forensic evidence scope"):
    the snapshot carries the main DB only. The machine-local rollback
    evidence (the .shield_keys high-water store, its signing key and
    the presence markers) is deliberately NOT included - backups are
    rotated plaintext files, so embedding signing-key material would
    spread it across copies, and a copied-back store could overwrite
    newer live evidence with older evidence.
    """
    from datetime import datetime
    from pathlib import Path

    directory = Path(out_dir) if out_dir else data_dir() / "backups"
    directory.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
    stamp = f"{datetime.now():%Y%m%d-%H%M%S}"
    path = directory / f"audit-{stamp}.db"
    suffix = 2
    while path.exists():
        path = directory / f"audit-{stamp}_{suffix}.db"
        suffix += 1
    conn.execute("VACUUM INTO ?", (str(path),))
    if os.name != "nt":
        os.chmod(path, 0o600)
    _prune_rotated_files(directory, "audit-*.db")
    return str(path)


__all__ = ["init_database", "audit_log", "record_tasks", "export_audit",
           "backup_database", "verify_audit_chain", "verify_backup_chain",
           "verify_export_entries", "audit_chain_evidence_advisories",
           "DB_PATH"]
