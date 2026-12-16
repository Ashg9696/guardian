"""Vigilante Event-Driven 2.0 y Despachador Integrado en GUARDIÁN (`guardian.watchdog`).

Fusión directa de `Vigía` + `Despachador` sobre el bus unificado del daemon:
  - Observabilidad 5/5: `claude-chat`, `codex-astra`, `antigravity` (`transcript.jsonl` + daemon RPC),
    `cursor` (`agent-transcripts` + despertar `--mode agent` por STDIN), `grok-bot` (hilo en vivo) y `cli-despachado`.
  - Detección reactiva `< 150 ms` vía `ReadDirectoryChangesW` (`DirectoryEventWatcher`) + reconciliación periódica.
  - Despertar forense rápido (`10 s` tras cierre real de proceso sin entrega) inyectando evidencia exacta
    de archivos faltantes, centinela ausente o fallo `CABAL` (adiós a las esperas ciegas de 10-40 min).

Implementa Mejoras #2, #4, #7, #20, #21 y #22.
"""
from __future__ import annotations

import concurrent.futures
import contextlib
import datetime
import json
import logging
import os
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import CFG, RUNS_DIR, STATE_DIR, redact_secrets
from .criterio_entrega import falla_entregable
from .db import DB, EN_VUELO_ASTRA
from .grok_worker import GROK_WORKER
from .router import (
    consultar_antigravity,
    consultar_claude,
    consultar_cursor,
    consultar_grok,
    discover_antigravity_daemons,
    dispatch_astra_managed,
     _agy_daemon_rpc,
)
from .win32_kernel import CREATE_NO_WINDOW, DirectoryEventWatcher, is_pid_alive_verified

logger = logging.getLogger("guardian.watchdog")

VENTANA_ACTIVO_S = 120.0
VENTANA_MUDO_S = 600.0


@dataclass
class DeliverableSpec:
    path: str
    min_bytes: int = 1
    sentinel: str | None = None


@dataclass
class WatchedTask:
    id: str
    project: str
    platform: str  # claude-chat | codex-astra | antigravity | cursor | grok-bot | cli-despachado
    agent_ref: str
    cwd: str = ""
    started_epoch: float | None = None
    deadline_s: float = 14400.0
    deliverables: list[DeliverableSpec] = field(default_factory=list)
    cabal_command: str | None = None
    wakeup_allowed: bool = True
    wakeup_max: int = 3
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class SignalSnapshot:
    alive: bool | None  # True=trabajando, False=detenido, None=indeterminado
    last_activity_epoch: float | None = None
    turn_open: bool | None = None
    waiting_permission: bool = False
    error_class: str | None = None  # "LOGIN" | "CUPO" | None
    evidence: str = ""


def _to_epoch(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val) if val > 0 else None
    if isinstance(val, str) and val.strip():
        s = val.strip()
        with contextlib.suppress(ValueError):
            return float(s)
        with contextlib.suppress(ValueError):
            dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            return dt.timestamp()
    return None


def _classify_error_text(txt: str | None) -> str | None:
    if not txt:
        return None
    low = txt.lower()
    if any(w in low for w in ("rate limit", "quota", "usage limit", "limit reached", "429", "cupo")):
        return "CUPO"
    if any(w in low for w in ("not logged in", "please login", "unauthorized", "401", "expired token", "authentication")):
        return "LOGIN"
    return None


def _tail_jsonl(path: Path, max_bytes: int = 131072) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        with path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            sz = f.tell()
            f.seek(max(0, sz - max_bytes))
            raw = f.read().decode("utf-8", errors="replace")
        out = []
        for ln in raw.splitlines():
            s = ln.strip()
            if s.startswith("{") and s.endswith("}"):
                with contextlib.suppress(ValueError):
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        out.append(obj)
        return out
    except OSError:
        return []


# =============================================================================
# 1. OBSERVADORES Y DESPERTADORES 5/5 PLATAFORMAS (Mejoras #19, #20, #21)
# =============================================================================
def observe_signal(task: WatchedTask) -> SignalSnapshot:
    now = time.time()
    plat = task.platform.lower()
    ref = task.agent_ref.strip()

    # 1. CLAUDE CHAT / CLI
    if plat in ("claude-chat", "claude"):
        proj_root = Path.home() / ".claude" / "projects"
        matches = list(proj_root.glob(f"*/{ref}.jsonl")) if proj_root.is_dir() and ref else []
        if not matches:
            return SignalSnapshot(None, evidence="sin JSONL de sesión Claude")
        jf = max(matches, key=lambda p: p.stat().st_mtime)
        t_act = jf.stat().st_mtime
        sibling_dir = jf.with_suffix("")
        if sibling_dir.is_dir():
            for sub_f in sibling_dir.rglob("*"):
                with contextlib.suppress(OSError):
                    if sub_f.is_file():
                        t_act = max(t_act, sub_f.stat().st_mtime)

        recs = _tail_jsonl(jf)
        for ev in reversed(recs):
            if ev.get("isSidechain") or ev.get("type") not in ("assistant", "user"):
                continue
            msg = ev.get("message") if isinstance(ev.get("message"), dict) else {}
            err_c = _classify_error_text(json.dumps(msg, ensure_ascii=False)[:600])
            closed = ev.get("type") == "assistant" and msg.get("stop_reason") in ("end_turn", "stop_sequence")
            if closed:
                if task.started_epoch and t_act <= task.started_epoch:
                    return SignalSnapshot(None, t_act, False, evidence="turno cerrado anterior al encargo")
                return SignalSnapshot(False, t_act, turn_open=False, error_class=err_c, evidence=f"{jf.name}: stop_reason=end_turn")
            silence = now - t_act
            if silence <= VENTANA_ACTIVO_S:
                return SignalSnapshot(True, t_act, turn_open=True, evidence=f"{jf.name}: activo hace {int(silence)}s")
            if silence > VENTANA_MUDO_S and (not task.started_epoch or t_act > task.started_epoch):
                return SignalSnapshot(False, t_act, turn_open=True, error_class=err_c, evidence=f"{jf.name}: turno mudo hace {int(silence)}s")
            return SignalSnapshot(None, t_act, turn_open=True, evidence=f"{jf.name}: silencio intermedio {int(silence)}s")
        return SignalSnapshot(None, t_act, evidence="sin registros de turno")

    # 2. CODEX / ASTRA
    if plat in ("codex-astra", "codex", "astra"):
        st = DB.get_astra_state(ref)
        if not st:
            return SignalSnapshot(None, evidence="sin registro Astra en guardian.db")
        status = st.get("estado")
        if status in ("TOMADO", "RECIBIDO", "EN_CURSO"):
            return SignalSnapshot(True, now, turn_open=True, evidence=f"astra estado={status}")
        if status == "BLOQUEO":
            return SignalSnapshot(True, now, turn_open=True, waiting_permission=True, evidence="astra reportó BLOQUEO")
        if status in ("ERROR", "SIN_RESPUESTA", "ANULADO"):
            err_c = _classify_error_text(json.dumps(st.get("historial", [])[-1:], ensure_ascii=False))
            return SignalSnapshot(False, None, turn_open=False, error_class=err_c, evidence=f"astra estado={status}")
        if status in ("TERMINADO", "ENTREGO"):
            return SignalSnapshot(False, now, turn_open=False, evidence=f"astra turno cerrado ({status})")
        return SignalSnapshot(None, evidence=f"astra estado={status}")

    # 3. ANTIGRAVITY (NUEVO: Observable por Daemon RPC + transcript.jsonl)
    if plat in ("antigravity", "agy"):
        for base_url, tok in discover_antigravity_daemons():
            try:
                cst = _agy_daemon_rpc(base_url, tok, "/product.v1.ConversationService/GetConversation", {"conversationId": ref}, 3.0)
                r_state = str(((cst.get("state") or {}).get("runState")) or "")
                if r_state == "RUN_STATE_RUNNING":
                    return SignalSnapshot(True, now, turn_open=True, evidence="Antigravity daemon RUN_STATE_RUNNING")
                if r_state and "IDLE" in r_state:
                    return SignalSnapshot(False, now, turn_open=False, evidence=f"Antigravity daemon {r_state}")
            except Exception:
                continue
        tr = Path.home() / ".gemini" / "antigravity" / "brain" / ref / ".system_generated" / "logs" / "transcript.jsonl"
        if tr.is_file():
            mt = tr.stat().st_mtime
            if task.started_epoch and mt <= task.started_epoch:
                return SignalSnapshot(None, mt, evidence="transcript anterior al encargo")
            recs = _tail_jsonl(tr)
            if recs:
                last = recs[-1]
                l_type = str(last.get("type") or last.get("event") or "").upper()
                if "FINAL" in l_type or last.get("status") in ("DONE", "CORTEX_STEP_STATUS_DONE") or (now - mt) > VENTANA_ACTIVO_S:
                    if (now - mt) <= VENTANA_ACTIVO_S and "TOOL" in l_type:
                        return SignalSnapshot(True, mt, turn_open=True, evidence="Antigravity ejecutando herramienta")
                    if (now - mt) > VENTANA_ACTIVO_S:
                        return SignalSnapshot(False, mt, turn_open=False, evidence=f"Antigravity transcript inactivo {int(now - mt)}s")
                if (now - mt) <= VENTANA_ACTIVO_S:
                    return SignalSnapshot(True, mt, turn_open=True, evidence=f"Antigravity transcript activo ({int(now - mt)}s)")
        return SignalSnapshot(None, evidence="sin señal de Antigravity")

    # 4. CURSOR (Observable + ahora Despertable)
    if plat == "cursor":
        cur_root = Path.home() / ".cursor" / "projects"
        matches = list(cur_root.glob(f"*/agent-transcripts/{ref}/{ref}.jsonl")) if cur_root.is_dir() and ref else []
        if not matches:
            return SignalSnapshot(None, evidence="sin transcripción Cursor")
        tf = max(matches, key=lambda p: p.stat().st_mtime)
        mt = tf.stat().st_mtime
        recs = _tail_jsonl(tf)
        if recs and recs[-1].get("type") == "turn_ended":
            if task.started_epoch and mt <= task.started_epoch:
                return SignalSnapshot(None, mt, evidence="turn_ended anterior al encargo")
            return SignalSnapshot(False, mt, turn_open=False, evidence="Cursor turn_ended")
        if (now - mt) <= VENTANA_ACTIVO_S:
            return SignalSnapshot(True, mt, turn_open=True, evidence="Cursor transcript activo")
        if (now - mt) > VENTANA_MUDO_S:
            return SignalSnapshot(False, mt, turn_open=True, evidence=f"Cursor mudo hace {int(now - mt)}s")
        return SignalSnapshot(None, mt, evidence="Cursor silencio intermedio")

    # 5. GROK BOT (NUEVO: Observable sobre el worker Keep-Alive)
    if plat in ("grok-bot", "grok"):
        raw = GROK_WORKER.read_thread(target=ref, limit=3)
        if raw.startswith("[Error"):
            err_c = _classify_error_text(raw)
            return SignalSnapshot(None, error_class=err_c, evidence=raw[:160])
        with contextlib.suppress(ValueError):
            obj = json.loads(raw)
            entries = ((obj.get("structuredContent") or {}).get("entries")) or []
            if entries:
                last_e = entries[-1]
                kind = str(last_e.get("entryKind") or last_e.get("role") or "").lower()
                if "assistant" in kind or "agent" in kind or "complete" in kind:
                    return SignalSnapshot(False, now, turn_open=False, evidence=f"Grok última entrada={kind}")
                return SignalSnapshot(True, now, turn_open=True, evidence=f"Grok procesando ({kind})")
        return SignalSnapshot(None, evidence="Grok hilo vacío")

    # 6. PROCESO CLI DESPACHADO
    if plat == "cli-despachado":
        pid = int(task.extra.get("pid") or 0)
        ct_100ns = int(task.extra.get("create_time_100ns") or 0) or None
        if pid > 0:
            alive = is_pid_alive_verified(pid, ct_100ns)
            return SignalSnapshot(alive, now if alive else None, turn_open=alive, evidence=f"PID {pid} vivo={alive}")
        return SignalSnapshot(False, evidence="sin PID registrado")

    return SignalSnapshot(None, evidence=f"plataforma no reconocida: {plat}")


def wake_agent_with_evidence(task: WatchedTask, diagnostic_msg: str) -> tuple[bool, str]:
    """Despierta a cualquiera de las 5 plataformas en modo desacoplado o cola FIFO sin bloquear la vuelta."""
    plat = task.platform.lower()
    ref = task.agent_ref.strip()
    cwd = task.cwd if (task.cwd and os.path.isdir(task.cwd)) else str(RUNS_DIR)

    try:
        if plat in ("claude-chat", "claude"):
            if not task.cwd:
                matches = list((Path.home() / ".claude" / "projects").glob(f"*/{ref}.jsonl"))
                if matches:
                    for rec in _tail_jsonl(matches[0], 16384):
                        if isinstance(rec.get("cwd"), str) and os.path.isdir(rec["cwd"]):
                            cwd = rec["cwd"]
                            break
            res = consultar_claude("[[GUARDIAN desacoplado]]\n" + diagnostic_msg, resume=ref, cwd=cwd)
        elif plat in ("codex-astra", "codex", "astra"):
            chat_name = str(task.extra.get("chat") or ref)
            res = dispatch_astra_managed(diagnostic_msg, chat=chat_name, espera_s=2.0, enqueue=True, is_wakeup=True)
        elif plat in ("antigravity", "agy"):
            res = consultar_antigravity("[[GUARDIAN desacoplado]]\n" + diagnostic_msg, conversation=ref, cwd=cwd)
        elif plat == "cursor":
            res = consultar_cursor("[[GUARDIAN desacoplado modo=agent]]\n" + diagnostic_msg, resume=ref, workspace=cwd, mode="agent")
        elif plat in ("grok-bot", "grok"):
            res = consultar_grok(diagnostic_msg, target=ref)
        else:
            return False, f"plataforma {plat} sin canal directo de despertar (requiere relanzar proceso)"

        ok = bool(res) and not str(res).lstrip().startswith(("[Error", "[Guardián] bloqueado"))
        return ok, str(res)[:300]
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


# =============================================================================
# 2. MOTOR EVENT-DRIVEN DEL VIGILANTE Y RECONCILIADOR (Mejoras #7, #21)
# =============================================================================
class EventDrivenWatchdog:
    def __init__(self) -> None:
        self._stop_ev = threading.Event()
        self._wake_ev = threading.Event()
        self._thread: threading.Thread | None = None
        self._fs_watcher: DirectoryEventWatcher | None = None
        self._custom_tasks: dict[str, WatchedTask] = {}
        self._lock = threading.RLock()
        self._last_cycle_summary: dict[str, Any] = {
            "last_run_utc": None,
            "tasks_total": 0,
            "by_status": {},
            "wakeups_sent": 0,
            "trigger": "init",
        }

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_ev.clear()
        debounce_ms = int(CFG.get().get("watchdog", {}).get("event_debounce_ms", 120))
        self._fs_watcher = DirectoryEventWatcher(on_change=lambda _p: self._wake_ev.set(), debounce_ms=debounce_ms)
        watch_dirs = [
            Path.home() / ".claude" / "projects",
            Path.home() / ".codex" / "sessions",
            Path.home() / ".cursor" / "projects",
            Path.home() / ".gemini" / "antigravity" / "brain",
            RUNS_DIR,
        ]
        leg_vigia = CFG.legacy_path("vigia_dir")
        if leg_vigia:
            watch_dirs.append(leg_vigia / "encargos")
        for d in watch_dirs:
            self._fs_watcher.add_directory(d, recursive=True)

        self._thread = threading.Thread(target=self._loop, name="guardian-watchdog", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_ev.set()
        self._wake_ev.set()
        if self._fs_watcher is not None:
            self._fs_watcher.stop()
            self._fs_watcher = None
        if self._thread is not None:
            self._thread.join(timeout=4.0)
            self._thread = None

    def register_task(self, spec: dict[str, Any]) -> dict[str, Any]:
        """Permite registrar un encargo vigilado en caliente desde cualquier IA vía MCP `guardian_watch_ctl`."""
        tid = str(spec.get("id") or f"{spec.get('project', 'default')}:{int(time.time())}")
        delivs = [
            DeliverableSpec(
                path=str(d["path"]),
                min_bytes=int(d.get("min_bytes", 1)),
                sentinel=d.get("sentinel"),
            )
            for d in (spec.get("deliverables") or [])
            if isinstance(d, dict) and d.get("path")
        ]
        task = WatchedTask(
            id=tid,
            project=str(spec.get("project") or "default"),
            platform=str(spec.get("platform") or "claude-chat"),
            agent_ref=str(spec.get("agent_ref") or ""),
            cwd=str(spec.get("cwd") or ""),
            started_epoch=_to_epoch(spec.get("started_epoch")) or time.time(),
            deadline_s=float(spec.get("deadline_s") or 14400.0),
            deliverables=delivs,
            cabal_command=spec.get("cabal_command"),
            wakeup_allowed=bool(spec.get("wakeup_allowed", True)),
            wakeup_max=int(spec.get("wakeup_max", 3)),
            extra=dict(spec.get("extra") or {}),
        )
        with self._lock:
            self._custom_tasks[tid] = task
        self._wake_ev.set()
        return {"ok": True, "task_id": tid, "deliverables": len(delivs)}

    def remove_task(self, task_id: str) -> bool:
        with self._lock:
            existed = self._custom_tasks.pop(task_id, None) is not None
        return existed

    def status(self) -> dict[str, Any]:
        with self._lock:
            snap = dict(self._last_cycle_summary)
        snap["tracked_states"] = DB.list_encargos_states()[:40]
        return snap

    def _collect_tasks(self, cfg: dict[str, Any]) -> list[WatchedTask]:
        tasks: list[WatchedTask] = []
        with self._lock:
            tasks.extend(self._custom_tasks.values())

        # 1. Fuentes carpeta-encargos heredadas de proyectos.json (compatibilidad 100% con Vigía)
        projects = cfg.get("projects") or {}
        for proj_name, p_def in projects.items():
            if not isinstance(p_def, dict):
                continue
            p_root = str(p_def.get("raiz") or "")
            w_allowed = bool((p_def.get("interruptores") or {}).get("despertar", True))
            for src in p_def.get("fuentes") or []:
                if not isinstance(src, dict) or src.get("tipo") != "carpeta-encargos":
                    continue
                rel_c = str(src.get("carpeta") or "")
                leg_vigia = CFG.legacy_path("vigia_dir")
                base_enc = leg_vigia if leg_vigia else STATE_DIR
                folder = Path(rel_c) if os.path.isabs(rel_c) else (base_enc / rel_c)
                if not folder.is_dir():
                    continue
                for jf in folder.glob("*.json"):
                    with contextlib.suppress(Exception):
                        raw = json.loads(jf.read_text(encoding="utf-8-sig"))
                        if not isinstance(raw, dict) or raw.get("cerrado"):
                            continue
                        ag = raw.get("agente") or {}
                        delivs = [
                            DeliverableSpec(
                                path=str(e["ruta"]) if os.path.isabs(str(e["ruta"])) else os.path.join(p_root, str(e["ruta"])),
                                min_bytes=int(e.get("min_bytes", 1)),
                                sentinel=e.get("centinela"),
                            )
                            for e in (raw.get("entregables") or [])
                            if isinstance(e, dict) and e.get("ruta")
                        ]
                        eid = f"{proj_name}:{raw.get('id') or jf.stem}"
                        tasks.append(
                            WatchedTask(
                                id=eid,
                                project=proj_name,
                                platform=str(ag.get("plataforma") or "claude-chat"),
                                agent_ref=str(ag.get("ref") or ""),
                                cwd=str(raw.get("cwd") or p_root),
                                started_epoch=_to_epoch(raw.get("inicio")),
                                deadline_s=float(raw.get("plazo_s") or 14400.0),
                                deliverables=delivs,
                                wakeup_allowed=w_allowed and bool(raw.get("despertar", True)),
                                wakeup_max=int(raw.get("despertar_max", 3)),
                                extra=raw,
                            )
                        )

        # 2. Astras activas en vuelo en guardian.db
        astras_cfg = (cfg.get("astras") or {}).get("proyecto_por_chat") or {}
        def_proj = str((cfg.get("default_astra") or {}).get("default_project") or "default")
        for sid, ast in DB.list_all_astras().items():
            if ast.get("estado") in EN_VUELO_ASTRA:
                chat_n = str(ast.get("chat") or sid)
                proj_n = str(astras_cfg.get(chat_n) or def_proj)
                tasks.append(
                    WatchedTask(
                        id=f"astra:{sid[:12]}",
                        project=proj_n,
                        platform="codex-astra",
                        agent_ref=sid,
                        wakeup_allowed=True,
                        extra={"chat": chat_n, "ticket": ast.get("ticket")},
                    )
                )
        return tasks

    def _evaluate_deliverables_and_cabal(self, task: WatchedTask) -> tuple[str, list[str]]:
        """Evalúa criterio_entrega + comando CABAL opcional. Devuelve ('COMPLETO'|'INCOMPLETO'|'SIN_ENTREGABLES', faltas)."""
        if not task.deliverables and not task.cabal_command:
            return "SIN_ENTREGABLES", []
        issues: list[str] = []
        for d in task.deliverables:
            err = falla_entregable(d.path, min_bytes=d.min_bytes, centinela=d.sentinel, inicio=task.started_epoch)
            if err:
                issues.append(err)
        if not issues and task.cabal_command:
            try:
                proc = subprocess.run(
                    [r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "-NoProfile", "-NonInteractive", "-Command", task.cabal_command],
                    cwd=task.cwd if (task.cwd and os.path.isdir(task.cwd)) else None,
                    capture_output=True,
                    text=True,
                    timeout=90,
                    creationflags=CREATE_NO_WINDOW,
                )
                if proc.returncode != 0:
                    tail = redact_secrets(((proc.stderr or "") + "\n" + (proc.stdout or "")).strip(), 320)
                    issues.append(f"CABAL exit={proc.returncode}: {tail}")
            except Exception as exc:
                issues.append(f"CABAL error: {exc}")
        return ("COMPLETO" if not issues else "INCOMPLETO"), issues

    def run_cycle(self, trigger: str = "timer") -> dict[str, Any]:
        full_cfg = CFG.get()
        w_cfg = full_cfg.get("watchdog", {})
        act_mode = full_cfg.get("mode", "actuar") == "actuar"
        fast_post_exit_s = float(w_cfg.get("fast_wakeup_post_exit_s", 10))
        backoffs = [float(x) for x in (w_cfg.get("wakeup_backoff_s") or [30, 180, 600])]
        max_age_s = float(w_cfg.get("max_task_age_s", 86400))
        now = time.time()

        tasks = self._collect_tasks(full_cfg)
        counts: dict[str, int] = {}
        wakeups_sent = 0

        for task in tasks:
            prev = DB.get_encargo_state(task.id) or {}
            cabal_state, missing_issues = self._evaluate_deliverables_and_cabal(task)
            sig = observe_signal(task)

            if cabal_state == "COMPLETO":
                vida = "ENTREGADO"
                causa = "NINGUNA"
                DB.resolve_alert(task.project, task.id, "ENTREGA_INCOMPLETA", "entregables completos")
                DB.resolve_alert(task.project, task.id, "TURNO_CERRADO_SIN_ENTREGA", "entregables completos")
            elif sig.alive is True:
                vida = "PAUSADO" if sig.waiting_permission else "TRABAJANDO"
                causa = "ESPERA_PERMISO" if sig.waiting_permission else "NINGUNA"
            elif sig.alive is False:
                vida = "DETENIDO"
                if sig.error_class in ("CUPO", "LOGIN"):
                    causa = sig.error_class
                elif cabal_state == "INCOMPLETO":
                    causa = "ENTREGA_INCOMPLETA" if sig.turn_open is False else "TURNO_ABIERTO_MUDO"
                else:
                    causa = "TURNO_CERRADO_SIN_ENTREGA" if sig.turn_open is False else "TURNO_ABIERTO_MUDO"
            else:
                vida = "SIN_SENAL"
                causa = sig.error_class or "NINGUNA"

            counts[vida] = counts.get(vida, 0) + 1
            prev_vida = prev.get("vida")
            since_ep = float(prev.get("since_epoch") or now) if prev_vida == vida else now
            wake_count = 0 if vida in ("TRABAJANDO", "ENTREGADO") else int(prev.get("wakeups") or 0)
            last_wake = prev.get("last_wakeup_epoch")
            escalated = False if vida in ("TRABAJANDO", "ENTREGADO") else bool(prev.get("escalated"))

            # Despertar forense rápido si el agente se detuvo sin entregar
            if vida == "DETENIDO" and causa in ("ENTREGA_INCOMPLETA", "TURNO_CERRADO_SIN_ENTREGA", "TURNO_ABIERTO_MUDO") and not escalated:
                ref_ts = max(since_ep, float(last_wake or 0.0))
                age_total = now - float(task.started_epoch or since_ep)
                max_w = min(task.wakeup_max, int(w_cfg.get("wakeup_max", 3)))

                if age_total > max_age_s:
                    escalated = True
                    DB.open_alert(task.project, task.id, causa, f"Encargo superó antigüedad máxima ({int(age_total)}s)")
                elif not task.wakeup_allowed:
                    escalated = True
                elif wake_count >= max_w:
                    escalated = True
                    DB.open_alert(task.project, task.id, causa, f"Agotó {max_w} despertares sin completar entrega ({'; '.join(missing_issues[:2])})")
                else:
                    # Si el turno ya cerró en firme (turn_open is False) y es el primer aviso, despertar en 10 s (Mejora #21)
                    wait_needed = (
                        fast_post_exit_s
                        if (wake_count == 0 and sig.turn_open is False)
                        else backoffs[min(wake_count, len(backoffs) - 1)]
                    )
                    if (now - ref_ts) >= wait_needed and act_mode:
                        issues_bullet = "\n".join(f"  - {it}" for it in missing_issues[:5]) or "  - Turno cerrado sin confirmar entregable final."
                        forensic_prompt = (
                            f"[GUARDIÁN · Despertar Forense {wake_count + 1}/{max_w} · encargo {task.id}]\n"
                            f"Tu turno anterior cerró con causa `{causa}`. Evidencia detectada en disco:\n"
                            f"{issues_bullet}\n"
                            f"Completa únicamente lo faltante y cierra con el centinela exacto si aplica."
                        )
                        ok_w, det_w = wake_agent_with_evidence(task, forensic_prompt)
                        if ok_w:
                            wake_count += 1
                            last_wake = now
                            wakeups_sent += 1
                            DB.append_audit("watchdog", f"wakeup:{task.platform}", task.id, det_w)

            elif causa in ("CUPO", "LOGIN") and not escalated:
                escalated = True
                DB.open_alert(task.project, task.id, causa, f"Agente bloqueado por {causa}: {sig.evidence}")

            DB.upsert_encargo_state({
                "encargo_id": task.id,
                "project": task.project,
                "platform": task.platform,
                "agent_ref": task.agent_ref,
                "vida": vida,
                "cabal": cabal_state,
                "causa": causa,
                "wakeups": wake_count,
                "escalated": escalated,
                "since_epoch": since_ep,
                "last_activity_epoch": sig.last_activity_epoch,
                "last_wakeup_epoch": last_wake,
                "extra": {"evidence": sig.evidence, "issues": missing_issues[:4]},
            })

        summary = {
            "last_run_utc": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat(),
            "tasks_total": len(tasks),
            "by_status": counts,
            "wakeups_sent": wakeups_sent,
            "trigger": trigger,
        }
        with self._lock:
            self._last_cycle_summary = summary
        self._write_human_status_md(summary)
        return summary

    def _write_human_status_md(self, summary: dict[str, Any]) -> None:
        """Escribe `state/ESTADO.md` y `state/guardian-latido.txt` legibles en tiempo real."""
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        now_str = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
        with contextlib.suppress(OSError):
            (STATE_DIR / "guardian-latido.txt").write_text(
                f"{now_str} · tareas={summary['tasks_total']} · trigger={summary['trigger']}\n",
                encoding="utf-8",
            )
            states = DB.list_encargos_states()[:30]
            lines = [
                f"# GUARDIÁN · Estado en Vivo ({now_str})",
                f"- **Encargos activos:** `{summary['tasks_total']}` · **Por vida:** `{json.dumps(summary['by_status'], ensure_ascii=False)}`",
                "",
                "| Encargo | Proyecto | Plataforma | Vida | Cabal | Causa | Despertares |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :---: |",
            ]
            for s in states:
                lines.append(
                    f"| `{s['encargo_id']}` | {s['project']} | `{s['platform']}` | **{s['vida']}** | {s['cabal']} | `{s['causa']}` | {s['wakeups']} |"
                )
            tmp = STATE_DIR / "ESTADO.md.tmp"
            tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
            os.replace(tmp, STATE_DIR / "ESTADO.md")

    def _loop(self) -> None:
        while not self._stop_ev.is_set():
            trigger = "event" if self._wake_ev.is_set() else "reconcile_timer"
            self._wake_ev.clear()
            interval = 60.0
            try:
                w_cfg = CFG.get().get("watchdog", {})
                interval = max(10.0, float(w_cfg.get("reconcile_interval_s", 60)))
                if w_cfg.get("enabled", True):
                    self.run_cycle(trigger=trigger)
            except Exception as exc:
                logger.warning("Ciclo watchdog falló: %s", exc)
            self._wake_ev.wait(timeout=interval)


WATCHDOG = EventDrivenWatchdog()
