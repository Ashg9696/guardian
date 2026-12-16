"""Almacén Transaccional Único SQLite WAL + mmap (`guardian.db`) para GUARDIÁN.

Centraliza buzones P2P/Pub-Sub, colas FIFO por sesión, tickets asíncronos,
Blob Store de contexto zero-copy, índice FTS5 de chats, procesos gestionados y cadena forense SHA-256.

Implementa Mejoras #3, #8, #9, #11, #12, #15, #26 y #29.
"""
from __future__ import annotations

import contextlib
import datetime
import gzip
import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .config import (
    CFG,
    LOGS_DIR,
    RUNS_DIR,
    STATE_DIR,
    is_path_within,
    redact_secrets,
)

try:
    import zstandard as _zstd
except ImportError:
    _zstd = None

EN_VUELO_ASTRA = ("ENVIADO", "TOMADO", "RECIBIDO", "EN_CURSO", "BLOQUEO")
FINALES_ASTRA = ("TERMINADO", "ENTREGO", "ANULADO", "ERROR", "SIN_RESPUESTA")
ACUSES_ASTRA = ("RECIBIDO", "EN_CURSO", "ENTREGO", "BLOQUEO")
PLAZO_PERDIDO_S = 180
PLAZO_HUERFANO_S = 3600

_REF_PATTERN = re.compile(r"\[\[REF\s+(?P<scheme>blob|file)://(?P<target>[^\]\r\n]+?)\]\]")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta_kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS agents_registry (
    uuid TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    aliases_json TEXT NOT NULL DEFAULT '[]',
    platform TEXT NOT NULL DEFAULT 'claude',
    kind TEXT NOT NULL DEFAULT 'web',
    project TEXT,
    cwd TEXT,
    registered_at TEXT NOT NULL,
    last_seen_at TEXT
);

CREATE TABLE IF NOT EXISTS mailboxes_messages (
    id TEXT PRIMARY KEY,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    topic TEXT,
    priority INTEGER NOT NULL DEFAULT 10,
    body TEXT NOT NULL,
    payload_json TEXT,
    status TEXT NOT NULL DEFAULT 'PENDIENTE',
    ack_token TEXT,
    confirmation TEXT,
    created_at TEXT NOT NULL,
    delivered_at TEXT,
    acked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_mailbox_rec_status ON mailboxes_messages(recipient, status, priority, created_at);
CREATE INDEX IF NOT EXISTS idx_mailbox_topic ON mailboxes_messages(topic, status, created_at);

CREATE TABLE IF NOT EXISTS tickets (
    ticket TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    origin_json TEXT,
    progress_pct REAL NOT NULL DEFAULT 0.0,
    progress_text TEXT NOT NULL DEFAULT '',
    result_text TEXT,
    error_text TEXT,
    created_epoch REAL NOT NULL,
    updated_epoch REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tickets_created ON tickets(created_epoch);

CREATE TABLE IF NOT EXISTS astra_states (
    sid TEXT PRIMARY KEY,
    chat_name TEXT NOT NULL,
    ticket TEXT,
    status TEXT NOT NULL,
    sent_utc TEXT,
    updated_utc TEXT,
    summary TEXT,
    origin_json TEXT,
    acks_json TEXT NOT NULL DEFAULT '[]',
    history_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS session_queues (
    queue_id INTEGER PRIMARY KEY AUTOINCREMENT,
    platform TEXT NOT NULL,
    session_id TEXT NOT NULL,
    ticket TEXT NOT NULL UNIQUE,
    priority INTEGER NOT NULL DEFAULT 10,
    is_wakeup INTEGER NOT NULL DEFAULT 0,
    prompt TEXT NOT NULL,
    options_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'QUEUED',
    created_epoch REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_q_pop ON session_queues(platform, session_id, status, priority, queue_id);

CREATE TABLE IF NOT EXISTS blobs (
    sha256 TEXT PRIMARY KEY,
    label TEXT NOT NULL DEFAULT '',
    mime TEXT NOT NULL DEFAULT 'text/plain',
    size_bytes INTEGER NOT NULL,
    content BLOB NOT NULL,
    created_epoch REAL NOT NULL,
    expires_epoch REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_blobs_exp ON blobs(expires_epoch);

CREATE TABLE IF NOT EXISTS source_offsets (
    source_key TEXT PRIMARY KEY,
    mtime_ns INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL,
    cached_json TEXT NOT NULL DEFAULT '[]',
    updated_epoch REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS chat_index (
    platform TEXT NOT NULL,
    chat_id TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'conversation',
    cwd TEXT NOT NULL DEFAULT '',
    aliases_text TEXT NOT NULL DEFAULT '',
    preview TEXT NOT NULL DEFAULT '',
    updated_at TEXT,
    sort_ts REAL NOT NULL DEFAULT 0.0,
    meta_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (platform, chat_id)
);
CREATE INDEX IF NOT EXISTS idx_chat_sort ON chat_index(platform, sort_ts DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS chat_index_fts USING fts5(
    platform,
    chat_id,
    name,
    aliases_text,
    cwd,
    preview
);

CREATE TABLE IF NOT EXISTS managed_processes (
    pid INTEGER NOT NULL,
    create_time_100ns INTEGER NOT NULL,
    job_name TEXT NOT NULL DEFAULT '',
    image_path TEXT NOT NULL DEFAULT '',
    task_id TEXT NOT NULL DEFAULT '',
    platform TEXT NOT NULL DEFAULT '',
    session_id TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'FULLSTACK_RELEASE',
    cwd TEXT NOT NULL DEFAULT '',
    started_epoch REAL NOT NULL,
    timeout_s REAL NOT NULL DEFAULT 3600.0,
    status TEXT NOT NULL DEFAULT 'RUNNING',
    exit_code INTEGER,
    ended_epoch REAL,
    PRIMARY KEY (pid, create_time_100ns)
);
CREATE INDEX IF NOT EXISTS idx_mproc_status ON managed_processes(status);

CREATE TABLE IF NOT EXISTS encargos_state (
    encargo_id TEXT PRIMARY KEY,
    project TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT '',
    agent_ref TEXT NOT NULL DEFAULT '',
    vida TEXT NOT NULL DEFAULT 'NO_MEDIDO',
    cabal TEXT NOT NULL DEFAULT 'SIN_REVISAR',
    causa TEXT NOT NULL DEFAULT 'NINGUNA',
    wakeups INTEGER NOT NULL DEFAULT 0,
    reopens INTEGER NOT NULL DEFAULT 0,
    escalated INTEGER NOT NULL DEFAULT 0,
    since_epoch REAL NOT NULL,
    last_activity_epoch REAL,
    last_wakeup_epoch REAL,
    extra_json TEXT NOT NULL DEFAULT '{}',
    updated_epoch REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_epoch REAL NOT NULL,
    project TEXT NOT NULL,
    encargo_id TEXT NOT NULL,
    code TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ABIERTA',
    detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_open ON alerts(project, encargo_id, code, status);

CREATE TABLE IF NOT EXISTS audit_chain (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    detail_redacted TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"""


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def _seconds_since(iso_str: str | None) -> float:
    if not iso_str:
        return 1e9
    try:
        dt = datetime.datetime.fromisoformat(iso_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return (datetime.datetime.now(datetime.timezone.utc) - dt).total_seconds()
    except Exception:
        return 1e9


class GuardianDB:
    """Motor SQLite WAL + mmap con sincronización en memoria para despertares en 0 ms."""

    def __init__(self, db_path: Path | None = None):
        self.db_path = Path(db_path or (STATE_DIR / "guardian.db"))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.RLock()
        self._local = threading.local()
        self._bus_cond = threading.Condition(threading.Lock())
        self._tickets_cond = threading.Condition(threading.Lock())
        self._initialized = False
        self.ensure_schema()

    def _conn(self) -> sqlite3.Connection:
        con: sqlite3.Connection | None = getattr(self._local, "con", None)
        if con is None:
            con = sqlite3.connect(
                str(self.db_path),
                timeout=15.0,
                isolation_level=None,  # Autocommit; transacciones explícitas con BEGIN IMMEDIATE
                check_same_thread=False,
            )
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA synchronous=NORMAL")
            con.execute("PRAGMA temp_store=MEMORY")
            con.execute("PRAGMA mmap_size=268435456")
            con.execute("PRAGMA busy_timeout=8000")
            con.execute("PRAGMA foreign_keys=ON")
            self._local.con = con
        return con

    @contextlib.contextmanager
    def write_tx(self):
        with self._write_lock:
            con = self._conn()
            con.execute("BEGIN IMMEDIATE")
            try:
                yield con
                con.execute("COMMIT")
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    con.execute("ROLLBACK")
                raise

    def ensure_schema(self) -> None:
        if self._initialized:
            return
        with self._write_lock:
            if self._initialized:
                return
            con = self._conn()
            con.executescript(_SCHEMA_SQL)
            now = utc_now_iso()
            for item in CFG.get().get("seeded_coordinators") or []:
                if isinstance(item, dict) and item.get("uuid") and item.get("name"):
                    con.execute(
                        "INSERT OR IGNORE INTO agents_registry "
                        "(uuid, name, aliases_json, platform, kind, registered_at) VALUES (?,?,?,?,?,?)",
                        (
                            str(item["uuid"]),
                            str(item["name"]),
                            json.dumps(item.get("aliases") or [], ensure_ascii=False),
                            str(item.get("platform") or "claude"),
                            str(item.get("kind") or "web"),
                            now,
                        ),
                    )
            self._initialized = True
            self._migrate_legacy_once()

    def _migrate_legacy_once(self) -> None:
        """Importa bases heredadas declaradas opcionalmente en `guardian.json -> legacy_paths`."""
        con = self._conn()
        row = con.execute("SELECT value FROM meta_kv WHERE key='legacy_migrated_v1'").fetchone()
        if row:
            return

        legacy_coord_db = CFG.legacy_path("coordinador_db")
        if legacy_coord_db and legacy_coord_db.is_file():
            try:
                lcon = sqlite3.connect(f"file:{legacy_coord_db}?mode=ro", uri=True, timeout=5.0)
                lcon.row_factory = sqlite3.Row
                with self.write_tx() as wcon:
                    with contextlib.suppress(sqlite3.Error):
                        for ch in lcon.execute("SELECT * FROM chats").fetchall():
                            wcon.execute(
                                "INSERT OR IGNORE INTO agents_registry "
                                "(uuid, name, aliases_json, platform, kind, project, cwd, registered_at, last_seen_at) "
                                "VALUES (?,?,?,?,?,?,?,?,?)",
                                (
                                    ch["uuid"],
                                    ch["nombre"],
                                    ch["alias"] or "[]",
                                    "claude",
                                    ch["tipo"] or "web",
                                    ch["proyecto"],
                                    ch["cwd"],
                                    ch["registrado"] or utc_now_iso(),
                                    ch["visto"],
                                ),
                            )
                    with contextlib.suppress(sqlite3.Error):
                        for m in lcon.execute("SELECT * FROM mensajes").fetchall():
                            st_map = {
                                "PENDIENTE": "PENDIENTE",
                                "ENTREGADO": "ENTREGADO",
                                "ACUSADO": "ACUSADO",
                            }
                            wcon.execute(
                                "INSERT OR IGNORE INTO mailboxes_messages "
                                "(id, sender, recipient, priority, body, status, ack_token, confirmation, created_at, delivered_at, acked_at) "
                                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                                (
                                    m["id"],
                                    "legacy_bridge",
                                    m["destino"],
                                    10,
                                    m["texto"],
                                    st_map.get(m["estado"], m["estado"] or "PENDIENTE"),
                                    m["token"],
                                    m["confirmacion"],
                                    m["creado"] or utc_now_iso(),
                                    m["entregado"],
                                    m["acuse"],
                                ),
                            )
                lcon.close()
            except Exception:
                pass

        legacy_astras = CFG.legacy_path("astras_json")
        if legacy_astras and legacy_astras.is_file():
            try:
                raw_a = json.loads(legacy_astras.read_text(encoding="utf-8-sig"))
                if isinstance(raw_a, dict):
                    with self.write_tx() as wcon:
                        for sid, entry in raw_a.items():
                            if not isinstance(entry, dict):
                                continue
                            wcon.execute(
                                "INSERT OR IGNORE INTO astra_states "
                                "(sid, chat_name, ticket, status, sent_utc, updated_utc, summary, origin_json, acks_json, history_json) "
                                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                                (
                                    str(sid),
                                    str(entry.get("chat") or ""),
                                    entry.get("ticket"),
                                    str(entry.get("estado") or "SIN_VIGENTE"),
                                    entry.get("enviado"),
                                    entry.get("actualizado"),
                                    str(entry.get("resumen") or ""),
                                    json.dumps(entry["origen"], ensure_ascii=False) if entry.get("origen") else None,
                                    json.dumps(entry.get("acuses") or [], ensure_ascii=False),
                                    json.dumps(entry.get("historial") or [], ensure_ascii=False),
                                ),
                            )
            except Exception:
                pass

        with self.write_tx() as wcon:
            wcon.execute(
                "INSERT OR REPLACE INTO meta_kv (key, value, updated_at) VALUES ('legacy_migrated_v1', '1', ?)",
                (time.time(),),
            )

    # =========================================================================
    # BITÁCORA FORENSE ENCADENADA CON SHA-256 (Mejora #29)
    # =========================================================================
    def append_audit(self, actor: str, action: str, target: str = "", detail: str = "") -> str:
        clean_detail = redact_secrets(detail, max_len=1500)
        ts = utc_now_iso()
        with self.write_tx() as con:
            row = con.execute("SELECT entry_hash FROM audit_chain ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = row["entry_hash"] if row else ("0" * 64)
            material = f"{prev_hash}|{ts}|{actor}|{action}|{target}|{clean_detail}".encode("utf-8")
            entry_hash = hashlib.sha256(material).hexdigest()
            con.execute(
                "INSERT INTO audit_chain (ts_utc, actor, action, target, detail_redacted, prev_hash, entry_hash) "
                "VALUES (?,?,?,?,?,?,?)",
                (ts, actor, action, target, clean_detail, prev_hash, entry_hash),
            )
        return entry_hash

    def verify_audit_chain(self, limit: int = 500) -> tuple[bool, int]:
        rows = self._conn().execute(
            "SELECT seq, ts_utc, actor, action, target, detail_redacted, prev_hash, entry_hash "
            "FROM audit_chain ORDER BY seq ASC LIMIT ?",
            (limit,),
        ).fetchall()
        expected_prev = "0" * 64
        for idx, r in enumerate(rows):
            if idx > 0 and r["prev_hash"] != expected_prev:
                return False, int(r["seq"])
            base_prev = r["prev_hash"] if idx == 0 else expected_prev
            mat = f"{base_prev}|{r['ts_utc']}|{r['actor']}|{r['action']}|{r['target']}|{r['detail_redacted']}".encode("utf-8")
            if hashlib.sha256(mat).hexdigest() != r["entry_hash"]:
                return False, int(r["seq"])
            expected_prev = r["entry_hash"]
        return True, len(rows)

    # =========================================================================
    # REGISTRO UNIVERSAL DE AGENTES Y BUZÓN P2P / PUB-SUB (Mejora #8 + Compat)
    # =========================================================================
    def _row_to_agent(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "uuid": row["uuid"],
            "nombre": row["name"],
            "name": row["name"],
            "alias": json.loads(row["aliases_json"] or "[]"),
            "plataforma": row["platform"],
            "platform": row["platform"],
            "tipo": row["kind"],
            "kind": row["kind"],
            "proyecto": row["project"],
            "cwd": row["cwd"],
            "registrado": row["registered_at"],
            "visto": row["last_seen_at"],
        }

    def register_agent(
        self,
        name: str,
        agent_uuid: str | None = None,
        project: str | None = None,
        aliases: list[str] | str | None = None,
        kind: str = "web",
        platform: str = "claude",
        cwd: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(name, str) or not name.strip() or len(name) > 120:
            raise ValueError("nombre inválido")
        clean_name = " ".join(name.split())
        if kind not in ("web", "cli", "daemon", "bot", "astra"):
            raise ValueError("tipo inválido")
        if agent_uuid is not None:
            agent_uuid = str(uuid.UUID(str(agent_uuid).strip().lower()))
        if kind == "cli" and platform == "claude" and agent_uuid is None:
            raise ValueError("CLI_REQUIERE_UUID: el uuid debe ser el id real de la sesión de Claude Code")
        if isinstance(aliases, str):
            aliases = [aliases]
        norm_aliases: list[str] = []
        for a in aliases or []:
            if not isinstance(a, str) or not a.strip():
                raise ValueError("alias inválido")
            ca = " ".join(a.split()).casefold()
            if ca not in norm_aliases:
                norm_aliases.append(ca)
        valid_cwd = cwd if isinstance(cwd, str) and cwd and Path(cwd).is_dir() else None

        with self.write_tx() as con:
            rows = con.execute("SELECT * FROM agents_registry").fetchall()
            prev = next((r for r in rows if r["name"].casefold() == clean_name.casefold()), None)
            if prev and agent_uuid is not None and agent_uuid != prev["uuid"]:
                raise ValueError("NOMBRE_OCUPADO")
            if prev and prev["kind"] != kind:
                raise ValueError("TIPO_DISTINTO")
            own_uid = prev["uuid"] if prev else None
            if not prev and agent_uuid is not None and any(r["uuid"] == agent_uuid for r in rows):
                raise ValueError("UUID_OCUPADO")

            def _owner(key: str):
                for r in rows:
                    if r["uuid"] == own_uid:
                        continue
                    r_al = json.loads(r["aliases_json"] or "[]")
                    if key == r["uuid"].casefold() or key == r["name"].casefold() or key in r_al:
                        return r
                return None

            for key in norm_aliases + ([] if prev else [clean_name.casefold()]):
                if _owner(key) or (prev is None and agent_uuid and key == agent_uuid):
                    raise ValueError("ALIAS_OCUPADO")

            if prev:
                existing_al = json.loads(prev["aliases_json"] or "[]")
                merged = existing_al + [a for a in norm_aliases if a not in existing_al]
                con.execute(
                    "UPDATE agents_registry SET aliases_json=?, project=COALESCE(?,project), cwd=COALESCE(?,cwd) WHERE uuid=?",
                    (json.dumps(merged, ensure_ascii=False), project, valid_cwd, own_uid),
                )
                uid = own_uid
            else:
                uid = agent_uuid or str(uuid.uuid4())
                con.execute(
                    "INSERT INTO agents_registry (uuid, name, aliases_json, platform, kind, project, cwd, registered_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (uid, clean_name, json.dumps(norm_aliases, ensure_ascii=False), platform, kind, project, valid_cwd, utc_now_iso()),
                )
            row = con.execute("SELECT * FROM agents_registry WHERE uuid=?", (uid,)).fetchone()
            return self._row_to_agent(row)

    def resolve_registered_agent(self, ref: str | None) -> dict[str, Any] | None:
        if not isinstance(ref, str) or not ref.strip():
            return None
        key = " ".join(ref.strip().split()).casefold()
        rows = self._conn().execute("SELECT * FROM agents_registry").fetchall()
        for r in rows:
            if key == r["uuid"].casefold() or key == r["name"].casefold() or key in json.loads(r["aliases_json"] or "[]"):
                return self._row_to_agent(r)
        return None

    def is_web_coordinator(self, ref: str | None) -> bool:
        ag = self.resolve_registered_agent(ref)
        return bool(ag and ag["kind"] == "web")

    def list_registered_agents(self, platform: str | None = None) -> list[dict[str, Any]]:
        if platform:
            rows = self._conn().execute(
                "SELECT * FROM agents_registry WHERE platform=? ORDER BY registered_at, name",
                (platform,),
            ).fetchall()
        else:
            rows = self._conn().execute("SELECT * FROM agents_registry ORDER BY registered_at, name").fetchall()
        return [self._row_to_agent(r) for r in rows]

    def touch_agent_seen(self, agent_uuid: str) -> None:
        with self.write_tx() as con:
            con.execute("UPDATE agents_registry SET last_seen_at=? WHERE uuid=?", (utc_now_iso(), agent_uuid))

    def publish_message(
        self,
        body: str,
        recipient: str,
        *,
        sender: str = "guardian",
        topic: str | None = None,
        priority: int = 10,
        message_id: str | None = None,
        payload: dict[str, Any] | None = None,
        require_registered_web: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(body, str) or not body.strip() or len(body) > 500_000:
            raise ValueError("Mensaje vacío o demasiado largo")
        resolved = self.resolve_registered_agent(recipient)
        if require_registered_web:
            if not resolved or resolved["kind"] != "web":
                raise ValueError("Destinatario no es el coordinador web")
            dest_id = resolved["uuid"]
        else:
            dest_id = resolved["uuid"] if resolved else str(recipient).strip()

        mid = str(uuid.UUID(message_id)) if message_id is not None else str(uuid.uuid4())
        now = utc_now_iso()
        with self.write_tx() as con:
            prev = con.execute("SELECT * FROM mailboxes_messages WHERE id=?", (mid,)).fetchone()
            if prev:
                if prev["body"] != body or prev["recipient"] != dest_id:
                    raise ValueError("message_id reutilizado con contenido distinto")
                return {
                    "estado": "YA_EN_COLA",
                    "message_id": mid,
                    "destino": dest_id,
                    "estado_mensaje": prev["status"],
                    "nota": "en buzón duradero; no implica lectura humana",
                }
            con.execute(
                "INSERT INTO mailboxes_messages "
                "(id, sender, recipient, topic, priority, body, payload_json, status, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    mid,
                    sender,
                    dest_id,
                    topic,
                    int(priority),
                    body,
                    json.dumps(payload, ensure_ascii=False) if payload else None,
                    "PENDIENTE",
                    now,
                ),
            )
        with self._bus_cond:
            self._bus_cond.notify_all()
        return {
            "estado": "EN_COLA",
            "message_id": mid,
            "destino": dest_id,
            "topic": topic,
            "nota": "en buzón duradero; no implica lectura humana",
        }

    def read_inbox(
        self,
        recipient: str,
        limit: int = 20,
        *,
        topic: str | None = None,
        wait_s: float = 0.0,
        require_registered_web: bool = False,
    ) -> dict[str, Any]:
        resolved = self.resolve_registered_agent(recipient)
        if require_registered_web:
            if not resolved or resolved["kind"] != "web":
                raise ValueError("Destinatario no es el coordinador web")
            dest_id = resolved["uuid"]
        else:
            dest_id = resolved["uuid"] if resolved else str(recipient).strip()

        lim = max(1, min(int(limit or 20), 100))
        deadline = time.monotonic() + max(0.0, min(float(wait_s or 0.0), 55.0))

        while True:
            with self.write_tx() as con:
                if topic:
                    rows = con.execute(
                        "SELECT * FROM mailboxes_messages "
                        "WHERE (recipient=? OR topic=?) AND status IN ('PENDIENTE','ENTREGADO') "
                        "ORDER BY priority ASC, created_at ASC LIMIT ?",
                        (dest_id, topic, lim),
                    ).fetchall()
                else:
                    rows = con.execute(
                        "SELECT * FROM mailboxes_messages "
                        "WHERE recipient=? AND status IN ('PENDIENTE','ENTREGADO') "
                        "ORDER BY priority ASC, created_at ASC LIMIT ?",
                        (dest_id, lim),
                    ).fetchall()

                if rows or time.monotonic() >= deadline:
                    now = utc_now_iso()
                    if resolved:
                        con.execute("UPDATE agents_registry SET last_seen_at=? WHERE uuid=?", (now, dest_id))
                    msgs: list[dict[str, Any]] = []
                    for r in rows:
                        tok = r["ack_token"] or secrets.token_hex(16)
                        deliv = r["delivered_at"] or now
                        con.execute(
                            "UPDATE mailboxes_messages SET status='ENTREGADO', delivered_at=?, ack_token=? WHERE id=?",
                            (deliv, tok, r["id"]),
                        )
                        item: dict[str, Any] = {
                            "message_id": r["id"],
                            "sender": r["sender"],
                            "creado": r["created_at"],
                            "entregado": deliv,
                            "estado": "ENTREGADO_SIN_ACUSE",
                            "ack_token": tok,
                            "texto": r["body"],
                        }
                        if r["topic"]:
                            item["topic"] = r["topic"]
                        if r["payload_json"]:
                            with contextlib.suppress(ValueError):
                                item["payload"] = json.loads(r["payload_json"])
                        msgs.append(item)
                    return {
                        "destino": dest_id,
                        "pendientes": len(msgs),
                        "mensajes": msgs,
                        "nota": "ENTREGADO_SIN_ACUSE no acredita lectura; acusar con ack_claude_message / guardian_recv",
                    }

            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            with self._bus_cond:
                self._bus_cond.wait(timeout=min(rem, 1.0))

        return {"destino": dest_id, "pendientes": 0, "mensajes": []}

    def ack_message(self, recipient: str, message_id: str, ack_token: str, confirmation: str) -> dict[str, Any]:
        resolved = self.resolve_registered_agent(recipient)
        dest_id = resolved["uuid"] if resolved else str(recipient).strip()
        mid = str(uuid.UUID(message_id))
        if not isinstance(ack_token, str) or len(ack_token) < 16:
            raise ValueError("ack_token inválido")
        if not isinstance(confirmation, str) or not confirmation.strip():
            raise ValueError("confirmacion requerida")
        now = utc_now_iso()
        with self.write_tx() as con:
            row = con.execute("SELECT * FROM mailboxes_messages WHERE id=? AND recipient=?", (mid, dest_id)).fetchone()
            if not row:
                raise ValueError("Mensaje no encontrado para ese destinatario")
            if row["status"] == "ACUSADO":
                return {"estado": "YA_ACUSADO", "message_id": mid, "acuse": row["acked_at"]}
            if row["status"] != "ENTREGADO" or not row["ack_token"] or not secrets.compare_digest(row["ack_token"], ack_token):
                raise ValueError("Mensaje no entregado o ack_token no coincide")
            con.execute(
                "UPDATE mailboxes_messages SET status='ACUSADO', acked_at=?, confirmation=? WHERE id=?",
                (now, confirmation.strip()[:500], mid),
            )
            if resolved:
                con.execute("UPDATE agents_registry SET last_seen_at=? WHERE uuid=?", (now, dest_id))
        return {"estado": "ACUSADO", "message_id": mid, "acuse": now}

    def pending_inbox_count(self, recipient: str | None = None) -> int:
        con = self._conn()
        if recipient:
            resolved = self.resolve_registered_agent(recipient)
            dest_id = resolved["uuid"] if resolved else str(recipient).strip()
            row = con.execute(
                "SELECT COUNT(*) FROM mailboxes_messages WHERE recipient=? AND status IN ('PENDIENTE','ENTREGADO')",
                (dest_id,),
            ).fetchone()
        else:
            row = con.execute(
                "SELECT COUNT(*) FROM mailboxes_messages WHERE status IN ('PENDIENTE','ENTREGADO')"
            ).fetchone()
        return int(row[0]) if row else 0

    def attach_inbox_notice(self, response_text: str, recipient: str | None = None) -> str:
        n = self.pending_inbox_count(recipient)
        if not n:
            return response_text
        resolved = self.resolve_registered_agent(recipient) if recipient else None
        default_inbox = str((CFG.get().get("default_astra") or {}).get("coordinator_inbox") or "coordinator")
        arg = resolved["uuid"] if resolved else default_inbox
        banner = f"[BUZÓN: {n} mensaje(s) pendiente(s) de acuse -> read_claude_inbox('{arg}')]"
        try:
            obj = json.loads(response_text)
            if isinstance(obj, dict):
                obj["buzon_pendientes"] = n
                obj["buzon_aviso"] = banner
                return json.dumps(obj, ensure_ascii=False)
        except (ValueError, TypeError):
            pass
        return f"{banner}\n\n{response_text}"

    # =========================================================================
    # TICKETS TRANSACCIONALES Y JOIN MULTI-TICKET (Mejora #9)
    # =========================================================================
    def create_ticket(
        self,
        ticket: str | None = None,
        *,
        platform: str = "",
        target_id: str = "",
        origin: dict[str, Any] | None = None,
    ) -> str:
        tid = ticket or uuid.uuid4().hex
        now = time.time()
        with self.write_tx() as con:
            con.execute(
                "INSERT OR REPLACE INTO tickets "
                "(ticket, status, platform, target_id, origin_json, progress_pct, progress_text, created_epoch, updated_epoch) "
                "VALUES (?,?,?,?,?,0.0,'EN_CURSO',?,?)",
                (tid, "EN_CURSO", platform, target_id, json.dumps(origin, ensure_ascii=False) if origin else None, now, now),
            )
        return tid

    def update_ticket_progress(self, ticket: str, progress_text: str, progress_pct: float = 0.0) -> None:
        with self.write_tx() as con:
            con.execute(
                "UPDATE tickets SET progress_text=?, progress_pct=?, updated_epoch=? WHERE ticket=? AND status='EN_CURSO'",
                (redact_secrets(progress_text, 400), float(progress_pct), time.time(), ticket),
            )

    def complete_ticket(self, ticket: str, *, result_text: str | None = None, error_text: str | None = None) -> None:
        status = "ERROR" if error_text else "TERMINADO"
        now = time.time()
        with self.write_tx() as con:
            con.execute(
                "UPDATE tickets SET status=?, result_text=?, error_text=?, progress_pct=100.0, updated_epoch=? WHERE ticket=?",
                (status, result_text, error_text, now, ticket),
            )
        with self._tickets_cond:
            self._tickets_cond.notify_all()

    def get_ticket(self, ticket: str) -> dict[str, Any] | None:
        row = self._conn().execute("SELECT * FROM tickets WHERE ticket=?", (ticket,)).fetchone()
        return dict(row) if row else None

    def wait_tickets(
        self,
        tickets: list[str],
        *,
        mode: str = "all",
        timeout_s: float = 50.0,
    ) -> dict[str, dict[str, Any]]:
        """Espera reactivamente (0 ms wakeup) hasta que todos ('all') o el primero ('first') terminen."""
        clean_ids = [str(t).strip().lower() for t in tickets if str(t).strip()]
        deadline = time.monotonic() + max(0.0, float(timeout_s))

        while True:
            states: dict[str, dict[str, Any]] = {}
            done_count = 0
            for tid in clean_ids:
                row = self.get_ticket(tid)
                if row is None:
                    states[tid] = {"estado": "NO_ENCONTRADO", "ticket": tid}
                    done_count += 1
                elif row["status"] in ("TERMINADO", "ERROR", "INTERRUMPIDO"):
                    states[tid] = {
                        "estado": row["status"],
                        "ticket": tid,
                        "respuesta": row["result_text"],
                        "error": row["error_text"],
                    }
                    done_count += 1
                else:
                    states[tid] = {
                        "estado": "EN_CURSO",
                        "ticket": tid,
                        "progreso": row["progress_text"],
                        "pct": row["progress_pct"],
                    }

            if not clean_ids:
                return states
            if mode == "first" and done_count >= 1:
                return states
            if mode != "first" and done_count == len(clean_ids):
                return states

            rem = deadline - time.monotonic()
            if rem <= 0:
                return states
            with self._tickets_cond:
                self._tickets_cond.wait(timeout=min(rem, 0.5))

    # =========================================================================
    # ESTADO DE ASTRAS Y COLA FIFO POR SESIÓN (Mejora #15, Cero WinError 5)
    # =========================================================================
    def get_astra_state(self, sid: str) -> dict[str, Any] | None:
        row = self._conn().execute("SELECT * FROM astra_states WHERE sid=?", (sid,)).fetchone()
        if not row:
            return None
        return {
            "chat": row["chat_name"],
            "ticket": row["ticket"],
            "estado": row["status"],
            "enviado": row["sent_utc"],
            "actualizado": row["updated_utc"],
            "resumen": row["summary"],
            "origen": json.loads(row["origin_json"]) if row["origin_json"] else None,
            "acuses": json.loads(row["acks_json"] or "[]"),
            "historial": json.loads(row["history_json"] or "[]"),
        }

    def list_all_astras(self) -> dict[str, dict[str, Any]]:
        rows = self._conn().execute("SELECT sid FROM astra_states").fetchall()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            st = self.get_astra_state(r["sid"])
            if st:
                out[r["sid"]] = st
        return out

    def find_astra_by_ticket_prefix(self, ticket_prefix: str) -> dict[str, Any] | None:
        pref = str(ticket_prefix or "").strip().lower()
        if len(pref) < 8:
            return None
        rows = self._conn().execute("SELECT * FROM astra_states WHERE lower(ticket) LIKE ?", (pref + "%",)).fetchall()
        if rows:
            return self.get_astra_state(rows[0]["sid"])
        # Fallback: buscar en tickets generales para que reply_to_origin funcione con cualquier plataforma
        t_row = self._conn().execute("SELECT * FROM tickets WHERE lower(ticket) LIKE ? LIMIT 1", (pref + "%",)).fetchone()
        if t_row and t_row["origin_json"]:
            return {
                "chat": t_row["target_id"] or t_row["platform"],
                "ticket": t_row["ticket"],
                "origen": json.loads(t_row["origin_json"]),
            }
        return None

    def register_astra_send(
        self,
        sid: str,
        chat_name: str,
        ticket: str,
        summary: str,
        origin: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        clean_sum = " ".join(str(summary).split())[:160]
        with self.write_tx() as con:
            prev = self.get_astra_state(sid)
            hist = list((prev or {}).get("historial") or [])
            if prev and prev.get("estado") in EN_VUELO_ASTRA:
                hist.append({
                    "utc": now,
                    "ticket": prev.get("ticket"),
                    "estado": "ANULADO",
                    "detalle": "reemplazado por " + ticket[:8],
                })
            hist = hist[-40:]
            orig_slim = {k: origin.get(k) for k in ("uuid", "nombre", "tipo", "plataforma") if origin.get(k)} if origin else None
            con.execute(
                "INSERT OR REPLACE INTO astra_states "
                "(sid, chat_name, ticket, status, sent_utc, updated_utc, summary, origin_json, acks_json, history_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    sid,
                    chat_name,
                    ticket,
                    "ENVIADO",
                    now,
                    now,
                    clean_sum,
                    json.dumps(orig_slim, ensure_ascii=False) if orig_slim else None,
                    "[]",
                    json.dumps(hist, ensure_ascii=False),
                ),
            )
        return self.get_astra_state(sid) or {}

    def mark_astra_state(self, sid: str, ticket: str, new_status: str, detail: str = "") -> bool:
        now = utc_now_iso()
        clean_det = " ".join(redact_secrets(detail).split())[:300]
        entry = {"utc": now, "ticket": ticket, "estado": new_status, "detalle": clean_det}
        with self.write_tx() as con:
            curr = self.get_astra_state(sid)
            if not curr or curr.get("ticket") != ticket:
                hist = list((curr or {}).get("historial") or [])
                hist.append({**entry, "nota": "ticket no vigente"})
                con.execute(
                    "INSERT OR REPLACE INTO astra_states "
                    "(sid, chat_name, ticket, status, sent_utc, updated_utc, summary, origin_json, acks_json, history_json) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        sid,
                        (curr or {}).get("chat") or "",
                        (curr or {}).get("ticket"),
                        (curr or {}).get("estado") or "SIN_VIGENTE",
                        (curr or {}).get("enviado"),
                        now,
                        (curr or {}).get("resumen") or "",
                        json.dumps(curr["origen"], ensure_ascii=False) if (curr and curr.get("origen")) else None,
                        json.dumps((curr or {}).get("acuses") or [], ensure_ascii=False),
                        json.dumps(hist[-40:], ensure_ascii=False),
                    ),
                )
                return False

            acks = list(curr.get("acuses") or [])
            if new_status in ACUSES_ASTRA:
                acks.append(entry)
            eff_status = curr["estado"]
            if eff_status not in FINALES_ASTRA or new_status == "ENTREGO":
                if not (new_status in ACUSES_ASTRA and eff_status == "TERMINADO" and new_status != "ENTREGO"):
                    eff_status = new_status
            hist = list(curr.get("historial") or [])
            hist.append(entry)
            con.execute(
                "UPDATE astra_states SET status=?, updated_utc=?, acks_json=?, history_json=? WHERE sid=?",
                (eff_status, now, json.dumps(acks[-20:], ensure_ascii=False), json.dumps(hist[-40:], ensure_ascii=False), sid),
            )
            return True

    def cancel_astra_in_flight(self, sid: str, reason: str) -> dict[str, Any] | None:
        with self.write_tx() as con:
            curr = self.get_astra_state(sid)
            if not curr or curr.get("estado") not in EN_VUELO_ASTRA:
                return None
            now = utc_now_iso()
            hist = list(curr.get("historial") or [])
            hist.append({"utc": now, "ticket": curr.get("ticket"), "estado": "ANULADO", "detalle": reason[:200]})
            con.execute(
                "UPDATE astra_states SET status='ANULADO', updated_utc=?, history_json=? WHERE sid=?",
                (now, json.dumps(hist[-40:], ensure_ascii=False), sid),
            )
            return self.get_astra_state(sid)

    def reconcile_astra(self, sid: str, turn_open: bool | None = None) -> dict[str, Any] | None:
        curr = self.get_astra_state(sid)
        if not curr or curr.get("estado") not in EN_VUELO_ASTRA:
            return curr
        ticket = curr.get("ticket") or ""
        t_row = self.get_ticket(ticket) if ticket else None
        if t_row and t_row["status"] == "TERMINADO":
            self.mark_astra_state(sid, ticket, "TERMINADO", f"ticket {ticket[:8]} completado")
            return self.get_astra_state(sid)
        age = _seconds_since(curr.get("enviado"))
        if age > PLAZO_HUERFANO_S or (turn_open is False and age > PLAZO_PERDIDO_S and curr.get("estado") == "ENVIADO"):
            self.mark_astra_state(sid, ticket, "SIN_RESPUESTA", f"sin turno abierto ni respuesta tras {int(age)}s")
            return self.get_astra_state(sid)
        return curr

    def enqueue_session_message(
        self,
        platform: str,
        session_id: str,
        ticket: str,
        prompt: str,
        *,
        priority: int = 10,
        is_wakeup: bool = False,
        options: dict[str, Any] | None = None,
    ) -> int:
        """Cola FIFO por sesión (Mejora #15). Si entra trabajo real, purga despertares redundantes en espera."""
        now = time.time()
        with self.write_tx() as con:
            if not is_wakeup:
                con.execute(
                    "DELETE FROM session_queues WHERE platform=? AND session_id=? AND status='QUEUED' AND is_wakeup=1",
                    (platform, session_id),
                )
            else:
                dup = con.execute(
                    "SELECT queue_id FROM session_queues WHERE platform=? AND session_id=? AND status='QUEUED' LIMIT 1",
                    (platform, session_id),
                ).fetchone()
                if dup:
                    return int(dup["queue_id"])
            cur = con.execute(
                "INSERT INTO session_queues (platform, session_id, ticket, priority, is_wakeup, prompt, options_json, status, created_epoch) "
                "VALUES (?,?,?,?,?,?,?,'QUEUED',?)",
                (
                    platform,
                    session_id,
                    ticket,
                    int(priority),
                    1 if is_wakeup else 0,
                    prompt,
                    json.dumps(options or {}, ensure_ascii=False),
                    now,
                ),
            )
            return int(cur.lastrowid)

    def pop_next_session_message(self, platform: str, session_id: str) -> dict[str, Any] | None:
        with self.write_tx() as con:
            row = con.execute(
                "SELECT * FROM session_queues WHERE platform=? AND session_id=? AND status='QUEUED' "
                "ORDER BY priority ASC, queue_id ASC LIMIT 1",
                (platform, session_id),
            ).fetchone()
            if not row:
                return None
            con.execute("UPDATE session_queues SET status='DISPATCHED' WHERE queue_id=?", (row["queue_id"],))
            out = dict(row)
            out["options"] = json.loads(row["options_json"] or "{}")
            return out

    def session_queue_depth(self, platform: str, session_id: str) -> int:
        row = self._conn().execute(
            "SELECT COUNT(*) FROM session_queues WHERE platform=? AND session_id=? AND status='QUEUED'",
            (platform, session_id),
        ).fetchone()
        return int(row[0]) if row else 0

    # =========================================================================
    # CONTEXT BLOB STORE Y EXPANSIÓN ZERO-COPY `[[REF ...]]` (Mejora #12)
    # =========================================================================
    def put_blob(self, content: str | bytes, label: str = "", mime: str = "text/plain", ttl_hours: float | None = None) -> dict[str, Any]:
        raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        digest = hashlib.sha256(raw).hexdigest()
        cfg_ttl = float(ttl_hours if ttl_hours is not None else CFG.get().get("gc", {}).get("blob_ttl_hours", 48))
        now = time.time()
        exp = now + max(1.0, cfg_ttl) * 3600.0
        with self.write_tx() as con:
            con.execute(
                "INSERT OR REPLACE INTO blobs (sha256, label, mime, size_bytes, content, created_epoch, expires_epoch) "
                "VALUES (?,?,?,?,?,?,?)",
                (digest, label[:160], mime[:80], len(raw), raw, now, exp),
            )
        return {
            "sha256": digest,
            "size_bytes": len(raw),
            "label": label[:160],
            "ref_tag": f"[[REF blob://{digest}]]",
        }

    def get_blob_text(self, sha256_hex: str) -> str | None:
        row = self._conn().execute(
            "SELECT content FROM blobs WHERE sha256=? AND expires_epoch > ?",
            (sha256_hex.strip().lower(), time.time()),
        ).fetchone()
        if not row:
            return None
        raw = row["content"]
        return raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)

    def expand_context_refs(self, prompt: str, allowed_roots: list[str] | None = None) -> str:
        """Expande `[[REF blob://<sha256>]]` y `[[REF file://<ruta>#L10-L80]]` validando fronteras reales."""
        if "[[REF " not in prompt:
            return prompt
        roots = allowed_roots if allowed_roots is not None else CFG.get().get("allowed_roots", [])

        def _replacer(match: re.Match[str]) -> str:
            scheme = match.group("scheme")
            target = match.group("target").strip()
            if scheme == "blob":
                txt = self.get_blob_text(target)
                if txt is None:
                    return f"[REF blob://{target} NO_ENCONTRADO_O_EXPIRADO]"
                return f"\n--- [CONTEXT BLOB {target[:12]}] ---\n{txt}\n--- [/CONTEXT BLOB] ---\n"
            if scheme == "file":
                path_part, _, frag = target.partition("#")
                path_clean = path_part.lstrip("/").replace("/", "\\") if (len(path_part) >= 3 and path_part[0] == "/" and path_part[2] == ":") else path_part
                if not is_path_within(path_clean, roots):
                    return f"[REF file BLOQUEADO_FUERA_DE_RAIZ: {path_clean}]"
                fp = Path(path_clean)
                if not fp.is_file():
                    return f"[REF file NO_EXISTE: {path_clean}]"
                try:
                    lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
                    m_ln = re.fullmatch(r"L(\d+)(?:-L?(\d+))?", frag.strip(), re.IGNORECASE)
                    if m_ln:
                        s_ln = max(1, int(m_ln.group(1)))
                        e_ln = min(len(lines), int(m_ln.group(2) or s_ln))
                        chunk = "\n".join(lines[s_ln - 1 : e_ln])
                        hdr = f"{fp.name}:{s_ln}-{e_ln}"
                    else:
                        chunk = "\n".join(lines[:400])
                        hdr = fp.name
                    return f"\n--- [CONTEXT FILE {hdr}] ---\n{chunk}\n--- [/CONTEXT FILE] ---\n"
                except OSError as exc:
                    return f"[REF file ERROR_LECTURA: {exc}]"
            return match.group(0)

        return _REF_PATTERN.sub(_replacer, prompt)

    # =========================================================================
    # TABLA KERNEL DE PROCESOS GESTIONADOS (Mejoras #2, #23, #24, #28)
    # =========================================================================
    def register_managed_process(
        self,
        *,
        pid: int,
        create_time_100ns: int,
        job_name: str = "",
        image_path: str = "",
        task_id: str = "",
        platform: str = "",
        session_id: str = "",
        role: str = "FULLSTACK_RELEASE",
        cwd: str = "",
        timeout_s: float = 3600.0,
    ) -> None:
        with self.write_tx() as con:
            con.execute(
                "INSERT OR REPLACE INTO managed_processes "
                "(pid, create_time_100ns, job_name, image_path, task_id, platform, session_id, role, cwd, started_epoch, timeout_s, status) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,'RUNNING')",
                (
                    int(pid),
                    int(create_time_100ns),
                    job_name,
                    image_path,
                    task_id,
                    platform,
                    session_id,
                    role,
                    cwd,
                    time.time(),
                    float(timeout_s),
                ),
            )

    def mark_process_exited(self, pid: int, create_time_100ns: int, exit_code: int | None, status: str = "EXITED") -> None:
        with self.write_tx() as con:
            con.execute(
                "UPDATE managed_processes SET status=?, exit_code=?, ended_epoch=? WHERE pid=? AND create_time_100ns=?",
                (status, exit_code, time.time(), int(pid), int(create_time_100ns)),
            )

    def list_running_managed_processes(self) -> list[dict[str, Any]]:
        rows = self._conn().execute("SELECT * FROM managed_processes WHERE status='RUNNING'").fetchall()
        return [dict(r) for r in rows]

    def is_kernel_protected_process(self, pid: int, create_time_100ns: int, tolerance_100ns: int = 20_000_000) -> bool:
        """Verifica en O(1) si (PID, CreationTime) pertenece a un agente vivo gestionado por Guardián."""
        rows = self._conn().execute(
            "SELECT create_time_100ns FROM managed_processes WHERE pid=? AND status='RUNNING'",
            (int(pid),),
        ).fetchall()
        for r in rows:
            if abs(int(r["create_time_100ns"]) - int(create_time_100ns)) <= tolerance_100ns:
                return True
        return False

    # =========================================================================
    # ÍNDICE INCREMENTAL Y CACHÉ DE OFFSETS PARA DESCUBRIMIENTO (< 0.5 ms)
    # =========================================================================
    def get_source_offset(self, source_key: str) -> tuple[int, int, list[dict[str, Any]]]:
        row = self._conn().execute(
            "SELECT mtime_ns, byte_offset, cached_json FROM source_offsets WHERE source_key=?",
            (source_key,),
        ).fetchone()
        if not row:
            return 0, 0, []
        try:
            items = json.loads(row["cached_json"] or "[]")
        except ValueError:
            items = []
        return int(row["mtime_ns"]), int(row["byte_offset"]), items

    def set_source_offset(self, source_key: str, mtime_ns: int, byte_offset: int, items: list[dict[str, Any]]) -> None:
        with self.write_tx() as con:
            con.execute(
                "INSERT OR REPLACE INTO source_offsets (source_key, mtime_ns, byte_offset, cached_json, updated_epoch) "
                "VALUES (?,?,?,?,?)",
                (source_key, int(mtime_ns), int(byte_offset), json.dumps(items, ensure_ascii=False), time.time()),
            )

    def sync_platform_chats(self, platform: str, items: list[dict[str, Any]]) -> None:
        with self.write_tx() as con:
            con.execute("DELETE FROM chat_index WHERE platform=?", (platform,))
            con.execute("DELETE FROM chat_index_fts WHERE platform=?", (platform,))
            for idx, it in enumerate(items):
                cid = str(it.get("id") or "")
                if not cid:
                    continue
                name = str(it.get("name") or cid)
                kind = str(it.get("kind") or "conversation")
                cwd = str(it.get("cwd") or it.get("project") or "")
                aliases_txt = " ".join(str(a) for a in (it.get("aliases") or []) if a)
                preview = str(it.get("title_preview") or it.get("last_prompt") or "")
                upd = it.get("updated_at")
                sort_ts = float(len(items) - idx)
                con.execute(
                    "INSERT OR REPLACE INTO chat_index "
                    "(platform, chat_id, name, kind, cwd, aliases_text, preview, updated_at, sort_ts, meta_json) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        platform,
                        cid,
                        name,
                        kind,
                        cwd,
                        aliases_txt,
                        preview,
                        upd,
                        sort_ts,
                        json.dumps(it, ensure_ascii=False),
                    ),
                )
                con.execute(
                    "INSERT INTO chat_index_fts (platform, chat_id, name, aliases_text, cwd, preview) VALUES (?,?,?,?,?,?)",
                    (platform, cid, name, aliases_txt, cwd, preview),
                )

    def search_chats_fts(self, query: str, platform: str | None = None, limit: int = 25) -> list[dict[str, Any]]:
        tokens = [re.sub(r"[^A-Za-z0-9_]", "", tok) for tok in query.split()]
        tokens = [t for t in tokens if t]
        if not tokens:
            return []
        fts_q = " AND ".join(f'"{t}"*' for t in tokens)
        if platform:
            rows = self._conn().execute(
                "SELECT c.meta_json FROM chat_index_fts f "
                "JOIN chat_index c ON c.platform = f.platform AND c.chat_id = f.chat_id "
                "WHERE chat_index_fts MATCH ? AND c.platform = ? LIMIT ?",
                (fts_q, platform, limit),
            ).fetchall()
        else:
            rows = self._conn().execute(
                "SELECT c.meta_json FROM chat_index_fts f "
                "JOIN chat_index c ON c.platform = f.platform AND c.chat_id = f.chat_id "
                "WHERE chat_index_fts MATCH ? LIMIT ?",
                (fts_q, limit),
            ).fetchall()
        out = []
        for r in rows:
            with contextlib.suppress(ValueError):
                out.append(json.loads(r["meta_json"]))
        return out

    # =========================================================================
    # ESTADO DE ENCARGOS Y ALERTAS DEL VIGILANTE + HOT GC (Mejora #26)
    # =========================================================================
    def upsert_encargo_state(self, state: dict[str, Any]) -> None:
        now = time.time()
        with self.write_tx() as con:
            con.execute(
                "INSERT OR REPLACE INTO encargos_state "
                "(encargo_id, project, platform, agent_ref, vida, cabal, causa, wakeups, reopens, escalated, "
                "since_epoch, last_activity_epoch, last_wakeup_epoch, extra_json, updated_epoch) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    state["encargo_id"],
                    state.get("project", "default"),
                    state.get("platform", ""),
                    state.get("agent_ref", ""),
                    state.get("vida", "NO_MEDIDO"),
                    state.get("cabal", "SIN_REVISAR"),
                    state.get("causa", "NINGUNA"),
                    int(state.get("wakeups", 0)),
                    int(state.get("reopens", 0)),
                    1 if state.get("escalated") else 0,
                    float(state.get("since_epoch", now)),
                    state.get("last_activity_epoch"),
                    state.get("last_wakeup_epoch"),
                    json.dumps(state.get("extra", {}), ensure_ascii=False),
                    now,
                ),
            )

    def get_encargo_state(self, encargo_id: str) -> dict[str, Any] | None:
        row = self._conn().execute("SELECT * FROM encargos_state WHERE encargo_id=?", (encargo_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["escalated"] = bool(row["escalated"])
        d["extra"] = json.loads(row["extra_json"] or "{}")
        return d

    def list_encargos_states(self, project: str | None = None) -> list[dict[str, Any]]:
        if project:
            rows = self._conn().execute("SELECT * FROM encargos_state WHERE project=? ORDER BY updated_epoch DESC", (project,)).fetchall()
        else:
            rows = self._conn().execute("SELECT * FROM encargos_state ORDER BY updated_epoch DESC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["escalated"] = bool(r["escalated"])
            d["extra"] = json.loads(r["extra_json"] or "{}")
            out.append(d)
        return out

    def open_alert(self, project: str, encargo_id: str, code: str, detail: str) -> bool:
        """Registra una alerta ABIERTA idempotente por episodio (no repite spam si ya está abierta)."""
        clean = redact_secrets(detail, 600)
        with self.write_tx() as con:
            existing = con.execute(
                "SELECT alert_id FROM alerts WHERE project=? AND encargo_id=? AND code=? AND status='ABIERTA' LIMIT 1",
                (project, encargo_id, code),
            ).fetchone()
            if existing:
                return False
            con.execute(
                "INSERT INTO alerts (ts_epoch, project, encargo_id, code, status, detail) VALUES (?,?,?,?,'ABIERTA',?)",
                (time.time(), project, encargo_id, code, clean),
            )
            return True

    def resolve_alert(self, project: str, encargo_id: str, code: str, reason: str = "causa resuelta") -> int:
        with self.write_tx() as con:
            cur = con.execute(
                "UPDATE alerts SET status='RESUELTA', detail = detail || ' · [RESUELTA: ' || ? || ']' "
                "WHERE project=? AND encargo_id=? AND code=? AND status='ABIERTA'",
                (redact_secrets(reason, 200), project, encargo_id, code),
            )
            return int(cur.rowcount or 0)

    def list_alerts(self, status: str | None = "ABIERTA", limit: int = 50) -> list[dict[str, Any]]:
        if status:
            rows = self._conn().execute(
                "SELECT * FROM alerts WHERE status=? ORDER BY alert_id DESC LIMIT ?",
                (status, limit),
            ).fetchall()
        else:
            rows = self._conn().execute("SELECT * FROM alerts ORDER BY alert_id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def run_gc(self) -> dict[str, int]:
        """Hot Garbage Collection: purga blobs vencidos, tickets antiguos, colas cerradas y rota logs > N MB."""
        cfg_gc = CFG.get().get("gc", {})
        now = time.time()
        ticket_cutoff = now - float(cfg_gc.get("ticket_ttl_hours", 72)) * 3600.0
        rotate_bytes = int(float(cfg_gc.get("log_rotate_mb", 50)) * 1024 * 1024)

        with self.write_tx() as con:
            b_del = con.execute("DELETE FROM blobs WHERE expires_epoch <= ?", (now,)).rowcount or 0
            t_del = con.execute(
                "DELETE FROM tickets WHERE status != 'EN_CURSO' AND updated_epoch < ?",
                (ticket_cutoff,),
            ).rowcount or 0
            q_del = con.execute(
                "DELETE FROM session_queues WHERE status != 'QUEUED' AND created_epoch < ?",
                (ticket_cutoff,),
            ).rowcount or 0
            p_del = con.execute(
                "DELETE FROM managed_processes WHERE status != 'RUNNING' AND COALESCE(ended_epoch, started_epoch) < ?",
                (ticket_cutoff,),
            ).rowcount or 0

        with contextlib.suppress(sqlite3.Error):
            self._conn().execute("PRAGMA wal_checkpoint(TRUNCATE)")

        rotated = 0
        for log_dir in (LOGS_DIR, RUNS_DIR):
            if not log_dir.is_dir():
                continue
            for lf in log_dir.glob("*.jsonl"):
                try:
                    if lf.stat().st_size < rotate_bytes:
                        continue
                    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                    raw_bytes = lf.read_bytes()
                    if _zstd is not None:
                        arch = lf.with_name(f"{lf.stem}.{stamp}.jsonl.zst")
                        arch.write_bytes(_zstd.ZstdCompressor(level=5).compress(raw_bytes))
                    else:
                        arch = lf.with_name(f"{lf.stem}.{stamp}.jsonl.gz")
                        arch.write_bytes(gzip.compress(raw_bytes, compresslevel=6))
                    lf.write_text("", encoding="utf-8")
                    rotated += 1
                except OSError:
                    continue

        return {
            "blobs_purged": int(b_del),
            "tickets_purged": int(t_del),
            "queues_purged": int(q_del),
            "processes_purged": int(p_del),
            "logs_rotated": rotated,
        }


DB = GuardianDB()
