"""Router Multi-IA Elástico, Catálogo Incremental de 5 Plataformas, Ejecutor Zero-Tempfile,
Cola FIFO por Sesión, Gestor de Git Worktrees + NTFS Junctions y Smart Router por Cuotas.

Implementa Mejoras #9, #11, #12, #13, #14, #15, #16, #17, #18, #19 y #22,
conservando 100 % de retrocompatibilidad con `puente.py` (incluyendo P1, P2 y P3).
"""
from __future__ import annotations

import concurrent.futures
import contextlib
import ctypes
from ctypes import wintypes
import datetime
import importlib.util
import json
import logging
import math
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

import psutil

from .config import CFG, RUNS_DIR, redact_secrets
from .criterio_entrega import falla_entregable
from .db import ACUSES_ASTRA, DB, EN_VUELO_ASTRA, utc_now_iso
from .grok_worker import GROK_WORKER
from .security import evaluate_prompt_ring0, validate_and_extend_trace
from .win32_kernel import (
    CREATE_NEW_PROCESS_GROUP,
    CREATE_NO_WINDOW,
    ManagedJobHandle,
    get_process_identity,
    launch_detached_monitored,
    terminate_verified_process,
)

logger = logging.getLogger("guardian.router")

TIMEOUT_RAPIDO = 180.0
TIMEOUT_TRABAJO = 3600.0
CURSOR_MODELO_DEFAULT = "grok-4.7-high"

WATCHTOWER_QUOTAS_URL = "http://127.0.0.1:4317/api/usage-indicators"
COLLECTOR_BASE_URL = "http://127.0.0.1:7420"
COLLECTOR_SCRIPT = Path.home() / ".gemini" / "antigravity" / "scratch" / "ai-usage-widgets" / "src" / "server.js"

_ID_OK = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}")
_UUID_DIR_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_DIRECTIVA_RE = re.compile(r"\A\[\[(?:GUARDIAN|PUENTE)(?P<cuerpo>[^\]\r\n]*)\]\][ \t]*\r?\n", re.IGNORECASE)

_AGY_BUILTIN_SUBAGENTS = (
    {"id": "subagent:self", "name": "self", "description": "Subagente con configuración completa del agente padre"},
    {"id": "subagent:research", "name": "research", "description": "Subagente read-only de investigación de código"},
    {"id": "subagent:browser", "name": "browser", "description": "Subagente de navegador webview integrado"},
    {"id": "subagent:image-generator", "name": "image-generator", "description": "Subagente generador/editor de imágenes"},
    {"id": "subagent:ai-architect", "name": "ai-architect", "description": "Arquitecto de aplicaciones IA"},
    {"id": "subagent:deployment-expert", "name": "deployment-expert", "description": "Experto en despliegues Vercel y CI/CD"},
    {"id": "subagent:performance-optimizer", "name": "performance-optimizer", "description": "Optimizador de rendimiento web"},
)


def _norm(texto: str | None) -> str:
    if not texto:
        return ""
    s = unicodedata.normalize("NFD", str(texto).strip().lower())
    return "".join(c for c in s if unicodedata.category(c) != "Mn")


def _ts_iso(ts: int | float | None) -> str | None:
    if not ts:
        return None
    try:
        val = float(ts)
        if val > 1e11:
            val /= 1000.0
        return datetime.datetime.fromtimestamp(val, tz=datetime.timezone.utc).isoformat()
    except Exception:
        return str(ts)


def _valid_id(val: Any, label: str) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    if not _ID_OK.fullmatch(s):
        raise ValueError(f"{label} inválido: {val!r}")
    return s


def _validate_timeout(timeout_s: float | None, default: float = TIMEOUT_TRABAJO) -> float:
    if timeout_s is None:
        return float(default)
    val = float(timeout_s)
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"timeout_s inválido: {timeout_s!r}")
    return min(val, 86400.0)


def parse_directives(prompt: str) -> tuple[dict[str, Any], str]:
    """Extrae directivas `[[GUARDIAN ...]]` o `[[PUENTE ...]]` de la primera línea."""
    m = _DIRECTIVA_RE.match(prompt or "")
    if not m:
        return {}, prompt
    out: dict[str, Any] = {}
    for tok in m.group("cuerpo").split():
        k, sep, v = tok.partition("=")
        k_clean = k.strip().lower()
        if k_clean:
            out[k_clean] = (v.strip() if sep and v.strip() else True)
    return out, prompt[m.end() :]


# =============================================================================
# 1. RESOLUCIÓN DE EJECUTABLES Y CONECTORES LOCALES
# =============================================================================
def _known_exe_paths(name: str) -> list[Path]:
    n = name.lower().removesuffix(".exe").removesuffix(".cmd").removesuffix(".bat")
    appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
    local = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    if n == "agy":
        return [
            local / "agy" / "bin" / "agy.exe",
            local / "Programs" / "Antigravity" / "bin" / "agy.exe",
        ]
    if n == "codex":
        return [
            appdata / "npm" / "codex.cmd",
            appdata / "npm" / "codex.exe",
            local / "Microsoft" / "WindowsApps" / "codex.exe",
        ]
    if n == "claude":
        return [
            appdata / "npm" / "claude.cmd",
            appdata / "npm" / "claude.exe",
            Path.home() / ".local" / "bin" / "claude.exe",
        ]
    if n == "node":
        return [
            Path(r"C:\nvm4w\nodejs\node.exe"),
            Path(os.environ.get("ProgramFiles") or r"C:\Program Files") / "nodejs" / "node.exe",
        ]
    if n in ("cursor-agent", "agent"):
        return [
            local / "cursor-agent" / "cursor-agent.cmd",
            local / "cursor-agent" / "cursor-agent.exe",
        ]
    return [appdata / "npm" / f"{n}.cmd", appdata / "npm" / f"{n}.exe"]


def resolve_cli_exe(name: str) -> str:
    hit = shutil.which(name)
    if hit and Path(hit).exists():
        return hit
    for cand in _known_exe_paths(name):
        with contextlib.suppress(OSError):
            if cand.is_file():
                return str(cand)
    raise FileNotFoundError(f"no encuentro '{name}' en el PATH ni en rutas conocidas")


def resolve_cursor_argv() -> list[str]:
    local = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    versions_dir = local / "cursor-agent" / "versions"
    if versions_dir.is_dir():
        candidates = [
            d for d in versions_dir.iterdir()
            if d.is_dir() and (d / "node.exe").is_file() and (d / "index.js").is_file()
        ]
        if candidates:
            candidates.sort(key=lambda d: (d.stat().st_mtime, d.name))
            best = candidates[-1]
            return [str(best / "node.exe"), str(best / "index.js")]
    for n in ("cursor-agent", "agent"):
        with contextlib.suppress(FileNotFoundError):
            exe = resolve_cli_exe(n)
            if exe.lower().endswith(".exe"):
                return [exe]
    raise FileNotFoundError("no encuentro cursor-agent (versions/<v>/node.exe + index.js)")


_relevo_lock = threading.Lock()
_relevo_mod: Any = None


def load_relevo_module() -> Any:
    """Carga `relevo.py` opcional si fue configurado en `legacy_paths.bridge_dir`."""
    global _relevo_mod
    leg_dir = CFG.legacy_path("bridge_dir")
    ruta = (leg_dir / "relevo.py") if leg_dir else None
    if not ruta or not ruta.is_file():
        return None
    with _relevo_lock:
        if _relevo_mod is not None:
            return _relevo_mod
        try:
            spec = importlib.util.spec_from_file_location("relevo", ruta)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                sys.modules["relevo"] = mod
                spec.loader.exec_module(mod)
                _relevo_mod = mod
                return mod
        except Exception as exc:
            logger.debug("relevo.py no disponible: %s", exc)
    return None


# =============================================================================
# 2. GOBERNADOR ELÁSTICO DE CARRILES + BACKPRESSURE QUEUE (Mejora #14)
# =============================================================================
def get_host_commit_metrics() -> tuple[float, float, float]:
    """Devuelve `(commit_used_gb, ram_total_gb, commit_pct_of_ram)` leyendo GetPerformanceInfo de Windows."""
    vm = psutil.virtual_memory()
    ram_gb = vm.total / (1024 ** 3)
    commit_bytes = vm.used
    if os.name == "nt":
        try:
            class _PERF_INFO(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("CommitTotal", ctypes.c_size_t),
                    ("CommitLimit", ctypes.c_size_t),
                    ("CommitPeak", ctypes.c_size_t),
                    ("PhysicalTotal", ctypes.c_size_t),
                    ("PhysicalAvailable", ctypes.c_size_t),
                    ("SystemCache", ctypes.c_size_t),
                    ("KernelTotal", ctypes.c_size_t),
                    ("KernelPaged", ctypes.c_size_t),
                    ("KernelNonpaged", ctypes.c_size_t),
                    ("PageSize", ctypes.c_size_t),
                    ("HandleCount", wintypes.DWORD),
                    ("ProcessCount", wintypes.DWORD),
                    ("ThreadCount", wintypes.DWORD),
                ]
            pi = _PERF_INFO()
            pi.cb = ctypes.sizeof(_PERF_INFO)
            k32 = ctypes.windll.kernel32
            psapi = ctypes.windll.psapi
            fn = getattr(psapi, "GetPerformanceInfo", None) or getattr(k32, "K32GetPerformanceInfo", None)
            if fn and fn(ctypes.byref(pi), pi.cb):
                commit_bytes = int(pi.CommitTotal) * int(pi.PageSize)
        except Exception:
            pass
    commit_gb = commit_bytes / (1024 ** 3)
    pct = (commit_gb / max(1.0, ram_gb)) * 100.0
    return round(commit_gb, 2), round(ram_gb, 2), round(pct, 1)


class _LanePermit:
    def __init__(self, gov: "ElasticLaneGovernor", lane: str, acquired: bool, active: int, limit: int):
        self._gov = gov
        self.lane = lane
        self.acquired = acquired
        self.active = active
        self.limit = limit
        self._released = not acquired
        self._transferred = False
        self._lock = threading.Lock()

    def release(self) -> None:
        with self._lock:
            if self._released:
                return
            self._released = True
        self._gov.release_slot(self.lane)

    def transfer(self) -> Callable[[], None]:
        self._transferred = True
        return self.release

    def rejection_json(self) -> str:
        return json.dumps(
            {
                "estado": "OCUPADO",
                "error": "CUPO_LLENO_TRAS_BACKPRESSURE",
                "carril": self.lane,
                "activos": self.active,
                "maximo_elastico": self.limit,
                "mensaje": f"[Guardián] Carril '{self.lane}' saturado ({self.active}/{self.limit}) tras agotar cola de backpressure.",
            },
            ensure_ascii=False,
        )

    def __enter__(self) -> "_LanePermit":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if not self._transferred:
            self.release()
        return False


class ElasticLaneGovernor:
    """Semáforo elástico unificado en el daemon: escala capacidad según RAM/Commit real de los 128 GB
    y encola con prioridad (backpressure) en lugar de rechazar llamadas."""

    def __init__(self) -> None:
        self._cond = threading.Condition(threading.Lock())
        self._active: dict[str, int] = {}
        self._waiting: dict[str, int] = {}
        self._session_locks: dict[tuple[str, str], threading.Lock] = {}
        self._session_owners: dict[tuple[str, str], dict[str, Any]] = {}
        self._session_guard = threading.Lock()
        self._metrics_cache: tuple[float, tuple[float, float, float]] = (0.0, (24.0, 128.0, 18.7))

    def _cached_commit(self) -> tuple[float, float, float]:
        now = time.monotonic()
        if (now - self._metrics_cache[0]) > 3.0:
            self._metrics_cache = (now, get_host_commit_metrics())
        return self._metrics_cache[1]

    def effective_limit(self, lane: str) -> int:
        env_override = CFG.env_val(f"GUARDIAN_MAX_{lane.upper()}") or CFG.env_val(f"PUENTE_MAX_{lane.upper()}")
        cfg_conc = CFG.get().get("concurrency", {})
        base_map = cfg_conc.get("base_lanes", {})
        max_map = cfg_conc.get("max_lanes", {})
        base_lim = int(base_map.get(lane, 6))
        max_lim = int(max_map.get(lane, 16))

        if env_override:
            with contextlib.suppress(ValueError):
                base_lim = max(base_lim, min(int(env_override), 64))

        if not cfg_conc.get("elastic", True):
            return base_lim

        commit_gb, ram_gb, commit_pct = self._cached_commit()
        ceiling_pct = float(cfg_conc.get("commit_ceiling_pct", 78.0))
        free_gb = max(0.0, ram_gb - commit_gb)

        if commit_pct >= 88.0 or free_gb < 10.0:
            # Presión alta de memoria: contraer suavemente sin bajar de 2
            return max(2, base_lim // 2)
        if commit_pct < ceiling_pct and free_gb >= float(cfg_conc.get("min_free_commit_gb", 16.0)):
            # Holgura amplia en Workstation 128 GB: escalar proporcionalmente hasta max_lim
            headroom_ratio = min(1.0, (ceiling_pct - commit_pct) / max(10.0, ceiling_pct))
            scaled = base_lim + int(round((max_lim - base_lim) * headroom_ratio))
            return max(base_lim, min(scaled, max_lim))
        return base_lim

    def acquire_slot(self, lane: str, wait_s: float | None = None) -> _LanePermit:
        if wait_s is None:
            wait_s = float(CFG.get().get("concurrency", {}).get("backpressure_wait_s", 45.0))
        deadline = time.monotonic() + max(0.0, float(wait_s))
        with self._cond:
            self._waiting[lane] = self._waiting.get(lane, 0) + 1
            try:
                while True:
                    lim = self.effective_limit(lane)
                    curr = self._active.get(lane, 0)
                    if curr < lim:
                        self._active[lane] = curr + 1
                        return _LanePermit(self, lane, True, curr + 1, lim)
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return _LanePermit(self, lane, False, curr, lim)
                    self._cond.wait(timeout=min(rem, 1.0))
            finally:
                self._waiting[lane] = max(0, self._waiting.get(lane, 1) - 1)

    def release_slot(self, lane: str) -> None:
        with self._cond:
            curr = self._active.get(lane, 0)
            self._active[lane] = max(0, curr - 1)
            self._cond.notify_all()

    def acquire_session_lock(
        self,
        platform: str,
        session_id: str | None,
        timeout_s: float,
        owner: str | None = None,
    ) -> tuple[bool, Callable[[], None], dict[str, Any]]:
        if not session_id or str(session_id).strip().lower() in ("", "new", "nuevo", "none"):
            return True, (lambda: None), {}
        key = (platform.lower(), str(session_id).strip().casefold())
        with self._session_guard:
            lk = self._session_locks.setdefault(key, threading.Lock())
        ok = lk.acquire(timeout=max(0.05, float(timeout_s)))
        if not ok:
            with self._session_guard:
                who = dict(self._session_owners.get(key) or {})
            return False, (lambda: None), who

        with self._session_guard:
            self._session_owners[key] = {"por": owner or "guardian", "desde": utc_now_iso()}

        released = False
        rel_guard = threading.Lock()

        def _release() -> None:
            nonlocal released
            with rel_guard:
                if released:
                    return
                released = True
            with self._session_guard:
                self._session_owners.pop(key, None)
            with contextlib.suppress(RuntimeError):
                lk.release()
            # Al liberarse una sesión, drenar siguiente mensaje encolado si existe (Mejora #15)
            _schedule_session_queue_drain(platform, str(session_id).strip())

        return True, _release, {}

    def snapshot(self) -> dict[str, Any]:
        commit_gb, ram_gb, commit_pct = self._cached_commit()
        with self._cond:
            act = dict(self._active)
            wait = dict(self._waiting)
        lanes = {}
        for name in ("codex", "claude", "antigravity", "cursor", "grok"):
            lim = self.effective_limit(name)
            a = act.get(name, 0)
            lanes[name] = {
                "activos": a,
                "en_cola_backpressure": wait.get(name, 0),
                "maximo": lim,
                "disponibles": max(0, lim - a),
            }
        return {
            "host_memory": {"commit_gb": commit_gb, "ram_gb": ram_gb, "commit_pct": commit_pct},
            "carriles": lanes,
        }


GOVERNOR = ElasticLaneGovernor()


# =============================================================================
# 3. EJECUTOR STREAMING ZERO-TEMPFILE CON JOB OBJECT (Mejoras #12, #23)
# =============================================================================
def run_cli_streaming(
    argv: list[str],
    *,
    platform: str,
    stdin_text: str | None = None,
    cwd: str | None = None,
    timeout_s: float = TIMEOUT_RAPIDO,
    target_session_id: str | None = None,
    incoming_trace: str | None = None,
    origin_node: str | None = None,
    memory_limit_gb: float = 28.0,
) -> tuple[int, str, str]:
    """Ejecuta un CLI alimentando STDIN por pipe en memoria (cero carpetas temporales en disco)
    dentro de su propio Windows Job Object con trazado acíclico GUARDIAN_TRACE."""
    trace_dec = validate_and_extend_trace(
        target_platform=platform,
        target_session_id=target_session_id,
        incoming_trace=incoming_trace,
        origin_node=origin_node,
    )
    if not trace_dec.allowed:
        return 99, "", f"[Guardián] bloqueado anti-ciclo: {trace_dec.reason}"

    plazo = _validate_timeout(timeout_s, default=TIMEOUT_RAPIDO)
    child_env = CFG.build_child_env(platform, trace_chain=trace_dec.new_trace, hop_count=trace_dec.depth)

    cmd_argv = list(argv)
    if os.name == "nt" and cmd_argv[0].lower().endswith((".cmd", ".bat")):
        cmd_argv = ["cmd.exe", "/d", "/c"] + cmd_argv

    stdin_bytes = stdin_text.encode("utf-8") if stdin_text is not None else None
    task_tag = f"{platform}_{uuid.uuid4().hex[:8]}"
    job: ManagedJobHandle | None = None
    proc: subprocess.Popen[bytes] | None = None

    try:
        proc = subprocess.Popen(
            cmd_argv,
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=child_env,
            creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
        )
        ident = get_process_identity(proc.pid)
        job = ManagedJobHandle.create(task_id=task_tag, memory_limit_gb=memory_limit_gb)
        if job is not None:
            job.assign_pid(proc.pid)
        DB.register_managed_process(
            pid=proc.pid,
            create_time_100ns=ident.create_time_100ns,
            job_name=job.job_name if job else "",
            image_path=ident.image_path,
            task_id=task_tag,
            platform=platform,
            session_id=str(target_session_id or ""),
            cwd=str(cwd or ""),
            timeout_s=plazo,
        )
        try:
            out_b, err_b = proc.communicate(input=stdin_bytes, timeout=plazo)
            code = proc.returncode if proc.returncode is not None else 0
            DB.mark_process_exited(proc.pid, ident.create_time_100ns, code, "EXITED")
        except subprocess.TimeoutExpired:
            if job is not None:
                job.terminate(exit_code=9)
            terminate_verified_process(proc.pid, ident.create_time_100ns, kill_tree=True)
            out_b, err_b = proc.communicate(timeout=10)
            DB.mark_process_exited(proc.pid, ident.create_time_100ns, -9, "TIMEOUT")
            out_s = (out_b or b"").decode("utf-8", errors="replace").strip()
            err_s = (err_b or b"").decode("utf-8", errors="replace").strip()
            err_s = f"{err_s}\n[timeout de {plazo:g} s: Job Object y árbol PID={proc.pid} terminado]".strip()
            return -9, out_s, err_s

        return (
            code,
            (out_b or b"").decode("utf-8", errors="replace").strip(),
            (err_b or b"").decode("utf-8", errors="replace").strip(),
        )
    finally:
        if proc is not None and proc.poll() is None:
            if job is not None:
                job.terminate(exit_code=9)
            with contextlib.suppress(Exception):
                proc.kill()
        if job is not None:
            job.terminate()
            job.close_handle_only()


# =============================================================================
# 4. CATÁLOGO INCREMENTAL MULTI-PLATAFORMA (< 0.5 ms CACHE + OFFSET) (Mejora #11)
# =============================================================================
_RUNTIME_CACHES: dict[str, Any] = {
    "codex_ts": 0.0,
    "codex_items": [],
    "agy_ts": 0.0,
    "agy_summaries": {},
    "agy_live_daemon": None,
    "cursor_meta": {},
}
_CACHE_LOCK = threading.RLock()


def _eff_limit(limit: int | None, default: int = 200) -> int:
    if limit is None:
        return default
    val = int(limit)
    if val < 0:
        return 100_000
    return val


def _latest_codex_db() -> Path | None:
    codex_dir = Path.home() / ".codex"
    if not codex_dir.is_dir():
        return None
    dbs = sorted(codex_dir.glob("state_*.sqlite"), key=lambda p: p.stat().st_mtime, reverse=True)
    return dbs[0] if dbs else None


def listar_chats_codex(filtro: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    eff = _eff_limit(limit, 200)
    db = _latest_codex_db()
    needle = _norm(filtro)
    if not db or not db.is_file():
        return []

    astra_map = DB.list_all_astras()
    items: list[dict[str, Any]] = []
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=3.0)
        rows = con.execute(
            "SELECT id, title, cwd, updated_at FROM threads "
            "WHERE archived=0 AND title != 'Guardian review' "
            "ORDER BY updated_at DESC LIMIT 400"
        ).fetchall()
        con.close()
        for tid, title, cwd, updated in rows:
            clean_cwd = str(cwd or "").replace("\\\\?\\", "")
            clean_title = " ".join(str(title or "").split())[:95]
            ast = astra_map.get(str(tid))
            custom_name = (ast or {}).get("chat") or None
            is_ast = bool(ast) or "astra" in _norm(clean_title)
            item: dict[str, Any] = {
                "id": str(tid),
                "name": custom_name or clean_title[:50] or str(tid),
                "custom_name": custom_name,
                "kind": "astra" if is_ast else "codex_thread",
                "title_preview": clean_title,
                "cwd": clean_cwd,
                "astra_status": (ast or {}).get("estado", "LIBRE") if is_ast else "LIBRE",
                "active_ticket": (ast or {}).get("ticket") if (ast and ast.get("estado") in EN_VUELO_ASTRA) else None,
                "updated_at": _ts_iso(updated),
            }
            if needle and needle not in _norm(f"{tid} {custom_name or ''} {clean_title} {clean_cwd}"):
                continue
            items.append(item)
            if len(items) >= eff:
                break
    except Exception:
        pass
    return items


def resolver_chat_codex(chat_ref: str | None) -> str | None:
    if not chat_ref or _norm(chat_ref) in ("new", "nuevo", "none"):
        return None
    needle = _norm(chat_ref)
    astra_cfg = CFG.get().get("default_astra") or {}
    astra_aliases = {_norm(a) for a in (astra_cfg.get("aliases") or ["astra", "principal"])}
    if astra_cfg.get("thread_id") and needle in astra_aliases:
        return str(astra_cfg["thread_id"])
    if _ID_OK.fullmatch(str(chat_ref).strip()) and "-" in str(chat_ref) and len(str(chat_ref).strip()) >= 32:
        return _valid_id(chat_ref, "codex_thread_id")
    chats = listar_chats_codex(limit=-1)
    if needle in ("latest", "ultimo", "reciente") and chats:
        return _valid_id(chats[0]["id"], "codex_thread_id")
    for c in chats:
        if needle in (_norm(c.get("custom_name")), _norm(c.get("name")), _norm(c["id"])):
            return _valid_id(c["id"], "codex_thread_id")
    if len(needle) >= 8 and re.fullmatch(r"[0-9a-f-]+", needle):
        for c in chats:
            if _norm(c["id"]).startswith(needle):
                return _valid_id(c["id"], "codex_thread_id")
    for c in chats:
        if needle in _norm(f"{c.get('custom_name') or ''} {c.get('title_preview') or ''} {c.get('cwd') or ''}"):
            return _valid_id(c["id"], "codex_thread_id")
    return _valid_id(chat_ref, "codex_thread_id")


def listar_chats_claude(filtro: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    """Lector incremental por byte_offset sobre ~/.claude/history.jsonl + projects + subagentes."""
    eff = _eff_limit(limit, 200)
    needle = _norm(filtro)
    hist = Path.home() / ".claude" / "history.jsonl"
    seen: dict[str, dict[str, Any]] = {}

    if hist.is_file():
        try:
            st = hist.stat()
            prev_mtime, prev_offset, cached_list = DB.get_source_offset("claude_history_jsonl")
            for it in cached_list:
                if isinstance(it, dict) and it.get("id"):
                    seen[it["id"]] = it

            if st.st_mtime_ns != prev_mtime or st.st_size != prev_offset:
                start_pos = prev_offset if st.st_size >= prev_offset else 0
                if start_pos == 0:
                    seen.clear()
                with open(hist, "rb") as f:
                    f.seek(start_pos)
                    chunk = f.read().decode("utf-8", errors="replace")
                    end_pos = f.tell()
                for line in chunk.splitlines():
                    s = line.strip()
                    if not s:
                        continue
                    with contextlib.suppress(ValueError):
                        obj = json.loads(s)
                        sid = obj.get("sessionId")
                        disp = " ".join(str(obj.get("display") or "").split())
                        if sid and not disp.startswith("/"):
                            seen[sid] = {
                                "id": sid,
                                "name": Path(obj.get("project") or "").name or sid[:12],
                                "kind": "cli_session",
                                "project": obj.get("project") or "",
                                "last_prompt": disp[:100],
                                "timestamp": obj.get("timestamp") or 0,
                                "updated_at": _ts_iso(obj.get("timestamp")),
                            }
                DB.set_source_offset("claude_history_jsonl", st.st_mtime_ns, end_pos, list(seen.values())[-500:])
        except Exception:
            pass

    def_cwd = CFG.get().get("default_cwd")
    ag_roots = [Path.home() / ".claude" / "agents"]
    if def_cwd:
        ag_roots.append(Path(str(def_cwd)) / ".claude" / "agents")
    for ag_root in ag_roots:
        if ag_root.is_dir():
            with contextlib.suppress(OSError):
                for md in sorted(ag_root.glob("*.md")):
                    aid = f"claude-agent:{md.stem}"
                    if aid not in seen:
                        mt = md.stat().st_mtime
                        seen[aid] = {
                            "id": aid,
                            "name": md.stem,
                            "kind": "subagent",
                            "project": str(ag_root),
                            "last_prompt": f"Subagente Claude ({md.name})",
                            "timestamp": mt * 1000.0,
                            "updated_at": _ts_iso(mt),
                        }

    ordered = sorted(seen.values(), key=lambda x: float(x.get("timestamp") or 0.0), reverse=True)
    out: list[dict[str, Any]] = []
    for item in ordered:
        clean = {k: v for k, v in item.items() if k != "timestamp"}
        if needle and needle not in _norm(f"{clean['id']} {clean.get('name','')} {clean.get('project','')} {clean.get('last_prompt','')}"):
            continue
        out.append(clean)
        if len(out) >= eff:
            break
    return out


def resolver_chat_claude(chat_ref: str | None) -> tuple[str | None, str | None]:
    if DB.is_web_coordinator(chat_ref):
        raise ValueError("Coordinador web: usar buzón, nunca Claude CLI")
    if not chat_ref or _norm(chat_ref) in ("new", "nuevo", "none"):
        return None, None
    # Verificar primero si está registrado como CLI en guardian.db
    reg = DB.resolve_registered_agent(chat_ref)
    if reg and reg["kind"] == "cli":
        return _valid_id(reg["uuid"], "claude_session_id"), reg.get("cwd")

    needle = _norm(chat_ref)
    todos = listar_chats_claude(limit=-1)
    chats = [c for c in todos if c.get("kind") != "subagent"]
    if needle in ("latest", "ultimo", "reciente") and chats:
        c = chats[0]
        return _valid_id(c["id"], "claude_session_id"), (c["project"] if os.path.isdir(c["project"]) else None)
    for c in chats:
        if _norm(c["id"]) == needle or _norm(c.get("name")) == needle:
            return _valid_id(c["id"], "claude_session_id"), (c["project"] if os.path.isdir(c["project"]) else None)
    if len(needle) >= 8 and re.fullmatch(r"[0-9a-f-]+", needle):
        proj_root = Path.home() / ".claude" / "projects"
        if proj_root.is_dir():
            matches = list(proj_root.glob(f"*/{needle}*.jsonl"))
            if matches:
                cid = matches[0].stem
                cwd_found = None
                with contextlib.suppress(Exception):
                    for ln in matches[0].read_bytes()[:8192].decode("utf-8", errors="replace").splitlines()[:15]:
                        if ln.strip().startswith("{"):
                            o = json.loads(ln)
                            if isinstance(o.get("cwd"), str) and os.path.isdir(o["cwd"]):
                                cwd_found = o["cwd"]
                                break
                return _valid_id(cid, "claude_session_id"), cwd_found
        for c in chats:
            if _norm(c["id"]).startswith(needle):
                return _valid_id(c["id"], "claude_session_id"), (c["project"] if os.path.isdir(c["project"]) else None)
    for c in chats:
        if needle in _norm(f"{c.get('name','')} {c.get('project','')} {c.get('last_prompt','')}"):
            return _valid_id(c["id"], "claude_session_id"), (c["project"] if os.path.isdir(c["project"]) else None)
    return _valid_id(chat_ref, "claude_session_id"), None


def _load_agy_summaries_cached() -> dict[str, dict[str, Any]]:
    now = time.time()
    with _CACHE_LOCK:
        if _RUNTIME_CACHES["agy_summaries"] and (now - _RUNTIME_CACHES["agy_ts"]) < 30.0:
            return dict(_RUNTIME_CACHES["agy_summaries"])

    index: dict[str, dict[str, Any]] = {}
    gemini_dir = Path.home() / ".gemini"
    for sub in ("antigravity-cli", "antigravity"):
        db_file = gemini_dir / sub / "conversation_summaries.db"
        if db_file.is_file():
            try:
                con = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True, timeout=1.5)
                con.row_factory = sqlite3.Row
                for r in con.execute(
                    "SELECT conversation_id, title, preview, step_count, workspace_uris, status FROM conversation_summaries"
                ).fetchall():
                    cid = str(r["conversation_id"] or "").strip()
                    if not cid:
                        continue
                    ws_cwd = ""
                    m_uri = re.search(r"file:///([^\"'\],\s]+)", str(r["workspace_uris"] or ""))
                    if m_uri:
                        cand = urllib.parse.unquote(m_uri.group(1)).replace("/", "\\")
                        if os.path.isdir(cand):
                            ws_cwd = cand
                    index[cid] = {
                        "title": str(r["title"] or "").strip(),
                        "preview": str(r["preview"] or "").strip(),
                        "step_count": int(r["step_count"] or 0),
                        "cwd": ws_cwd,
                        "status": str(r["status"] or ""),
                        "store": sub,
                    }
                con.close()
            except Exception:
                pass
    with _CACHE_LOCK:
        _RUNTIME_CACHES["agy_ts"] = now
        _RUNTIME_CACHES["agy_summaries"] = index
    return index


def listar_chats_antigravity(filtro: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    eff = _eff_limit(limit, 200)
    needle = _norm(filtro)
    out: list[dict[str, Any]] = []

    for sa in _AGY_BUILTIN_SUBAGENTS:
        item = {
            "id": sa["id"],
            "name": sa["name"],
            "title_preview": sa["description"],
            "kind": "subagent",
            "cwd": "",
            "updated_at": None,
        }
        if not needle or needle in _norm(f"{item['id']} {item['name']} {item['title_preview']}"):
            out.append(item)
            if len(out) >= eff:
                return out

    summaries = _load_agy_summaries_cached()
    brain_root = Path.home() / ".gemini" / "antigravity" / "brain"
    conv_root = Path.home() / ".gemini" / "antigravity" / "conversations"
    candidates: list[tuple[float, str, Path | None]] = []
    seen: set[str] = set()

    if brain_root.is_dir():
        with contextlib.suppress(OSError):
            for d in brain_root.iterdir():
                if d.is_dir() and _UUID_DIR_RE.fullmatch(d.name):
                    db_f = conv_root / f"{d.name}.db"
                    mt = max(d.stat().st_mtime, db_f.stat().st_mtime if db_f.is_file() else 0.0)
                    candidates.append((mt, d.name, d))
                    seen.add(d.name)

    if conv_root.is_dir():
        with contextlib.suppress(OSError):
            for f in conv_root.glob("*.db"):
                if f.stem not in seen and _UUID_DIR_RE.fullmatch(f.stem):
                    candidates.append((f.stat().st_mtime, f.stem, None))
                    seen.add(f.stem)

    candidates.sort(key=lambda x: x[0], reverse=True)
    for mtime, cid, d_brain in candidates:
        info = summaries.get(cid) or {}
        title = info.get("title") or info.get("preview", "")[:80]
        cwd_det = info.get("cwd") or ""
        if (not title or not cwd_det) and d_brain is not None:
            tr = d_brain / ".system_generated" / "logs" / "transcript.jsonl"
            if tr.is_file():
                with contextlib.suppress(Exception):
                    with open(tr, "rb") as ft:
                        head = ft.read(12288).decode("utf-8", errors="replace")
                    if not cwd_det:
                        mc = re.search(r"Command Working Directory:\s*([^\r\n<\"']+)", head)
                        if mc:
                            cwd_det = mc.group(1).strip().replace("\\\\", "\\")
                    if not title:
                        mr = re.search(r"<USER_REQUEST>(?:\\r|\\n|\s|#)*([^\r\n<\\]{3,100})", head)
                        if mr:
                            title = " ".join(mr.group(1).split())[:85]
        best_title = title or f"Antigravity {cid[:8]}"
        item = {
            "id": cid,
            "name": best_title,
            "title_preview": info.get("preview", "")[:120] or best_title,
            "kind": "conversation",
            "store": info.get("store") or "antigravity",
            "cwd": cwd_det,
            "status": info.get("status") or "CASCADE_RUN_STATUS_IDLE",
            "step_count": info.get("step_count", 0),
            "updated_at": _ts_iso(mtime),
        }
        if needle and needle not in _norm(f"{cid} {best_title} {item['title_preview']} {cwd_det}"):
            continue
        out.append(item)
        if len(out) >= eff:
            break
    return out


def resolver_chat_antigravity(conv_ref: str | None) -> tuple[str | None, str | None]:
    if not conv_ref or _norm(conv_ref) in ("new", "nuevo", "none"):
        return None, None
    needle = _norm(conv_ref)
    if needle.startswith("subagent:"):
        return f"subagent:{_valid_id(needle.split(':', 1)[1], 'subagent')}", None
    for sa in _AGY_BUILTIN_SUBAGENTS:
        if needle in (_norm(sa["name"]), _norm(sa["id"])):
            return sa["id"], None
    if len(needle) >= 8 and re.fullmatch(r"[0-9a-f-]+", needle):
        brain_root = Path.home() / ".gemini" / "antigravity" / "brain"
        if brain_root.is_dir():
            for d in brain_root.glob(f"{needle}*"):
                if d.is_dir() and _UUID_DIR_RE.fullmatch(d.name):
                    return _valid_id(d.name, "conversation"), None
        for sub in ("antigravity", "antigravity-cli"):
            c_root = Path.home() / ".gemini" / sub / "conversations"
            if c_root.is_dir():
                for f in c_root.glob(f"{needle}*.db"):
                    if _UUID_DIR_RE.fullmatch(f.stem):
                        return _valid_id(f.stem, "conversation"), None

    convs = [c for c in listar_chats_antigravity(limit=-1) if c.get("kind") == "conversation"]
    if needle in ("latest", "ultimo", "reciente") and convs:
        c = convs[0]
        return _valid_id(c["id"], "conversation"), (c["cwd"] if os.path.isdir(c.get("cwd") or "") else None)
    for c in convs:
        if needle in (_norm(c["id"]), _norm(c.get("name"))):
            return _valid_id(c["id"], "conversation"), (c["cwd"] if os.path.isdir(c.get("cwd") or "") else None)
    for c in convs:
        if needle in _norm(f"{c.get('name','')} {c.get('title_preview','')} {c.get('cwd','')}"):
            return _valid_id(c["id"], "conversation"), (c["cwd"] if os.path.isdir(c.get("cwd") or "") else None)
    return _valid_id(conv_ref, "conversation"), None


def listar_chats_cursor(filtro: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    eff = _eff_limit(limit, 200)
    chats_root = Path.home() / ".cursor" / "chats"
    needle = _norm(filtro)
    raw_items: list[dict[str, Any]] = []
    if chats_root.is_dir():
        for ws_dir in chats_root.iterdir():
            if not ws_dir.is_dir():
                continue
            for chat_dir in ws_dir.iterdir():
                mf = chat_dir / "meta.json"
                if not mf.is_file():
                    continue
                with contextlib.suppress(Exception):
                    meta = json.loads(mf.read_text(encoding="utf-8", errors="replace"))
                    upd = meta.get("updatedAtMs") or meta.get("createdAtMs") or 0
                    has_c = bool(meta.get("hasConversation"))
                    raw_items.append({
                        "id": chat_dir.name,
                        "cwd": meta.get("cwd") or "",
                        "has_conversation": has_c,
                        "updated_at": _ts_iso(upd),
                        "_dir": chat_dir,
                        "_key": (1 if has_c else 0, upd),
                    })
    raw_items.sort(key=lambda x: x["_key"], reverse=True)
    out: list[dict[str, Any]] = []
    with _CACHE_LOCK:
        meta_cache = _RUNTIME_CACHES["cursor_meta"]

    for item in raw_items[: max(eff * 2, 60)]:
        cid = item["id"]
        cached = meta_cache.get(cid)
        if cached:
            name, mode = cached
        else:
            name, mode = "Chat Cursor", "default"
            sdb = item["_dir"] / "store.db"
            if sdb.is_file():
                with contextlib.suppress(Exception):
                    con = sqlite3.connect(f"file:{sdb}?mode=ro", uri=True)
                    row = con.execute("SELECT value FROM meta WHERE key='0'").fetchone()
                    con.close()
                    if row and row[0]:
                        dec = json.loads(bytes.fromhex(row[0]).decode("utf-8", errors="replace"))
                        name = dec.get("name") or name
                        mode = dec.get("mode") or mode
            with _CACHE_LOCK:
                meta_cache[cid] = (name, mode)

        clean = {
            "id": cid,
            "name": name,
            "kind": "cursor_chat",
            "cwd": item["cwd"],
            "mode": mode,
            "has_conversation": item["has_conversation"],
            "updated_at": item["updated_at"],
        }
        if needle and needle not in _norm(f"{cid} {name} {item['cwd']}"):
            continue
        out.append(clean)
        if len(out) >= eff:
            break
    return out


def resolver_chat_cursor(chat_ref: str | None) -> tuple[str | None, str | None]:
    if not chat_ref or _norm(chat_ref) in ("new", "nuevo", "none"):
        return None, None
    needle = _norm(chat_ref)
    todos = listar_chats_cursor(limit=-1)
    if needle in ("latest", "ultimo", "reciente") and todos:
        c = todos[0]
        return _valid_id(c["id"], "cursor_chat_id"), (c["cwd"] if os.path.isdir(c["cwd"]) else None)
    for c in todos:
        if _norm(c["id"]) == needle or (len(needle) >= 8 and _norm(c["id"]).startswith(needle)):
            return _valid_id(c["id"], "cursor_chat_id"), (c["cwd"] if os.path.isdir(c["cwd"]) else None)
    for c in todos:
        if needle in _norm(f"{c.get('name','')} {c.get('cwd','')}"):
            return _valid_id(c["id"], "cursor_chat_id"), (c["cwd"] if os.path.isdir(c["cwd"]) else None)
    return _valid_id(chat_ref, "cursor_chat_id"), None


def listar_chats_grok(filtro: str | None = None, limit: int = 250, refresh: bool = False) -> list[dict[str, Any]]:
    eff = _eff_limit(limit, 250)
    needle = _norm(filtro)
    catalog = GROK_WORKER.unified_catalog(refresh=refresh)
    out = []
    for b in catalog:
        if needle:
            hay = _norm(
                f"{b.get('id') or ''} {b.get('numeric_id') or ''} {b.get('agent_uuid') or ''} "
                f"{b.get('name') or ''} {' '.join(str(a) for a in b.get('aliases', []))}"
            )
            if needle not in hay:
                continue
        out.append(b)
        if len(out) >= eff:
            break
    return out


def listar_chats(plataforma: str = "all", filtro: str | None = None, limit: int = 200) -> str:
    eff = _eff_limit(limit, 200)
    ask_n = eff if eff in (0, 100_000) else eff + 1
    truncado: dict[str, bool] = {}

    def _slice(key: str, arr: list[dict[str, Any]]) -> list[dict[str, Any]]:
        truncado[key] = len(arr) > eff
        if eff == 0 and key != "claude":
            return arr
        return arr[:eff]

    p = _norm(plataforma or "all")
    res: dict[str, Any] = {}
    if p in ("all", "todos", "codex", "gpt", "chatgpt", "astra"):
        res["codex_gpt"] = _slice("codex_gpt", listar_chats_codex(filtro=filtro, limit=ask_n))
    if p in ("all", "todos", "claude"):
        coords = [
            {
                "id": c["uuid"],
                "name": c["nombre"],
                "aliases": [c["nombre"]] + [a for a in c["alias"] if a != c["nombre"].casefold()],
                "transport": "guardian_mailbox" if c["tipo"] == "web" else "claude_cli",
                "estado": "BUZON_DURADERO" if c["tipo"] == "web" else "SESION_CLI",
                "tipo": c["tipo"],
                "proyecto": c["proyecto"],
            }
            for c in DB.list_registered_agents(platform="claude")
        ]
        cands = [c for c in coords if not filtro or _norm(filtro) in _norm(json.dumps(c, ensure_ascii=False))]
        cands.extend(listar_chats_claude(filtro=filtro, limit=ask_n))
        res["claude"] = _slice("claude", cands)
    if p in ("all", "todos", "grok", "grokbot", "capataz"):
        res["grok_bot"] = _slice("grok_bot", listar_chats_grok(filtro=filtro, limit=ask_n))
    if p in ("all", "todos", "antigravity", "agy", "gemini"):
        res["antigravity"] = _slice("antigravity", listar_chats_antigravity(filtro=filtro, limit=ask_n))
    if p in ("all", "todos", "cursor"):
        res["cursor"] = _slice("cursor", listar_chats_cursor(filtro=filtro, limit=ask_n))
    if not res:
        return f"[Error listar_chats] plataforma desconocida: {plataforma!r}. Usa: all, codex, claude, grok, antigravity, cursor."

    gov_snap = GOVERNOR.snapshot()
    if p in ("all", "todos"):
        res["summary"] = {
            "codex_gpt_count": len(res.get("codex_gpt", [])),
            "claude_count": len(res.get("claude", [])),
            "grok_bot_count": len(res.get("grok_bot", [])),
            "antigravity_count": len(res.get("antigravity", [])),
            "cursor_count": len(res.get("cursor", [])),
            "total_mapped": sum(len(res.get(k, [])) for k in ("codex_gpt", "claude", "grok_bot", "antigravity", "cursor")),
            "truncado": truncado,
            "grok_en_vivo": GROK_WORKER.live_status_info(),
            "carriles": gov_snap["carriles"],
            "host_memory": gov_snap["host_memory"],
        }
    return json.dumps(res, indent=2, ensure_ascii=False)


def mapear_todos_los_agentes(filtro: str | None = None, refresh_grok: bool = True, include_quotas: bool = True) -> str:
    codex_list = listar_chats_codex(filtro=filtro, limit=-1)
    grok_list = listar_chats_grok(filtro=filtro, limit=-1, refresh=refresh_grok)
    agy_list = listar_chats_antigravity(filtro=filtro, limit=-1)
    cursor_list = listar_chats_cursor(filtro=filtro, limit=-1)
    claude_cli_list = listar_chats_claude(filtro=filtro, limit=-1)
    coords = DB.list_registered_agents()
    if filtro:
        coords = [c for c in coords if _norm(filtro) in _norm(json.dumps(c, ensure_ascii=False))]

    roster: list[dict[str, Any]] = []
    for c in grok_list:
        roster.append({
            "platform": "grok_bot",
            "kind": "bot",
            "id": c["id"],
            "numeric_id": c.get("numeric_id"),
            "name": c["name"],
            "aliases": c.get("aliases", []),
            "cwd": "",
            "status": c.get("status", "active"),
            "source": c.get("source", "catalog"),
            "mcp_tool_to_call": f'ask_grok(target="{c["name"]}", prompt="...")',
        })
    for c in codex_list:
        is_a = c.get("kind") == "astra"
        roster.append({
            "platform": "codex_gpt",
            "kind": c.get("kind", "codex_thread"),
            "id": c["id"],
            "name": c["name"],
            "aliases": [x for x in (c.get("custom_name"), c.get("name")) if x],
            "cwd": c.get("cwd", ""),
            "status": c.get("astra_status", "LIBRE"),
            "active_ticket": c.get("active_ticket"),
            "updated_at": c.get("updated_at"),
            "mcp_tool_to_call": f'ask_astra(chat="{c["name"]}", prompt="...")' if is_a else f'ask_chatgpt(resume_session_id="{c["id"]}", prompt="...")',
        })
    for c in coords:
        roster.append({
            "platform": c["plataforma"],
            "kind": f"registered_{c['tipo']}",
            "id": c["uuid"],
            "name": c["nombre"],
            "aliases": c["alias"],
            "cwd": c.get("cwd") or c.get("proyecto") or "",
            "status": "REGISTRADO_GUARDIAN",
            "mcp_tool_to_call": f'guardian_send(recipient="{c["uuid"]}", text="...")',
        })
    for c in claude_cli_list:
        roster.append({
            "platform": "claude",
            "kind": c.get("kind", "cli_session"),
            "id": c["id"],
            "name": c.get("name") or c["id"][:12],
            "aliases": [],
            "cwd": c.get("project", ""),
            "status": "IDLE",
            "updated_at": c.get("updated_at"),
            "mcp_tool_to_call": f'ask_claude(resume_session_id="{c["id"]}", prompt="...")',
        })
    for c in agy_list:
        roster.append({
            "platform": "antigravity",
            "kind": c.get("kind", "conversation"),
            "id": c["id"],
            "name": c["name"],
            "aliases": [],
            "cwd": c.get("cwd", ""),
            "status": c.get("status", "AVAILABLE"),
            "updated_at": c.get("updated_at"),
            "mcp_tool_to_call": f'ask_antigravity(conversation_id="{c["id"]}", prompt="...")',
        })
    for c in cursor_list:
        roster.append({
            "platform": "cursor",
            "kind": c.get("kind", "cursor_chat"),
            "id": c["id"],
            "name": c["name"],
            "aliases": [],
            "cwd": c.get("cwd", ""),
            "status": c.get("mode", "default"),
            "updated_at": c.get("updated_at"),
            "mcp_tool_to_call": f'ask_cursor(resume_chat_id="{c["id"]}", prompt="...")',
        })

    quotas_order = None
    if include_quotas:
        with contextlib.suppress(Exception):
            q_obj = json.loads(consultar_cuotas(refresh=False, formato="json"))
            if q_obj.get("ok"):
                quotas_order = q_obj.get("recommended_order")

    gov_snap = GOVERNOR.snapshot()
    return json.dumps(
        {
            "ok": True,
            "engine": "guardian_v1",
            "summary": {
                "grok_bot_count": len(grok_list),
                "codex_gpt_count": len(codex_list),
                "registered_agents_count": len(coords),
                "claude_cli_count": len(claude_cli_list),
                "antigravity_count": len(agy_list),
                "cursor_count": len(cursor_list),
                "total_mapped": len(roster),
                "grok_en_vivo": GROK_WORKER.live_status_info(),
                "carriles": gov_snap["carriles"],
                "host_memory": gov_snap["host_memory"],
                "quotas_recommended_order": quotas_order,
            },
            "agents": roster,
        },
        indent=2,
        ensure_ascii=False,
    )


def detectar_plataforma_chat(target: str | None, platform: str = "auto") -> dict[str, Any] | None:
    if not target or not str(target).strip():
        return None
    raw = str(target).strip()
    plat = _norm(platform or "auto")
    if ":" in raw and plat in ("auto", ""):
        pref, rest = raw.split(":", 1)
        if _norm(pref) in ("antigravity", "agy", "gemini", "codex", "gpt", "astra", "claude", "grok", "grokbot", "cursor"):
            plat = _norm(pref)
            raw = rest.strip()
    needle = _norm(raw)
    if not needle:
        return None

    # 1. Agentes registrados en guardian.db
    if plat in ("auto", "", "claude"):
        reg = DB.resolve_registered_agent(raw)
        if reg:
            return {
                "platform": reg["plataforma"],
                "id": reg["uuid"],
                "name": reg["nombre"],
                "kind": f"coordinator_{reg['tipo']}",
                "cwd": reg.get("cwd") or reg.get("proyecto") or "",
            }

    order = (
        ["antigravity"] if plat in ("antigravity", "agy", "gemini")
        else ["codex"] if plat in ("codex", "gpt", "chatgpt", "astra")
        else ["claude"] if plat == "claude"
        else ["grok"] if plat in ("grok", "grokbot", "capataz")
        else ["cursor"] if plat == "cursor"
        else ["codex", "grok", "antigravity", "claude", "cursor"]
    )

    best: tuple[int, dict[str, Any]] | None = None

    def _score(cid: str, cname: str, aliases: list[str], extra: str = "") -> int:
        cn, nm = _norm(cid), _norm(cname)
        als = {_norm(a) for a in aliases if a}
        if needle in (cn, nm) or needle in als:
            return 3
        if len(needle) >= 8 and re.fullmatch(r"[0-9a-f-]+", needle) and cn.startswith(needle):
            return 2
        if len(needle) >= 4 and (needle in nm or any(needle in a for a in als) or (extra and needle in _norm(extra))):
            return 1
        return 0

    for p_cand in order:
        if p_cand == "codex":
            for c in listar_chats_codex(limit=-1):
                sc = _score(c["id"], c["name"], [c.get("custom_name") or ""], c.get("title_preview", ""))
                cand = {"platform": "codex", "id": c["id"], "name": c["name"], "kind": c.get("kind", "codex_thread"), "cwd": c.get("cwd", "")}
                if sc == 3:
                    return cand
                if sc > 0 and (best is None or sc > best[0]):
                    best = (sc, cand)
        elif p_cand == "grok":
            for c in listar_chats_grok(limit=-1, refresh=False):
                als = list(c.get("aliases") or []) + [str(x) for x in (c.get("numeric_id"), c.get("agent_uuid")) if x]
                sc = _score(c["id"], c["name"], als)
                cand = {"platform": "grok", "id": c["id"], "name": c["name"], "kind": "bot", "cwd": ""}
                if sc == 3:
                    return cand
                if sc > 0 and (best is None or sc > best[0]):
                    best = (sc, cand)
        elif p_cand == "antigravity":
            for c in listar_chats_antigravity(limit=-1):
                sc = _score(c["id"], c["name"], [], c.get("title_preview", ""))
                cand = {"platform": "antigravity", "id": c["id"], "name": c["name"], "kind": c.get("kind", "conversation"), "cwd": c.get("cwd", "")}
                if sc == 3:
                    return cand
                if sc > 0 and (best is None or sc > best[0]):
                    best = (sc, cand)
        elif p_cand == "claude":
            for c in listar_chats_claude(limit=-1):
                sc = _score(c["id"], c.get("name", ""), [], f"{c.get('project','')} {c.get('last_prompt','')}")
                cand = {"platform": "claude", "id": c["id"], "name": c.get("name") or c["id"], "kind": c.get("kind", "cli_session"), "cwd": c.get("project", "")}
                if sc == 3:
                    return cand
                if sc > 0 and (best is None or sc > best[0]):
                    best = (sc, cand)
        elif p_cand == "cursor":
            for c in listar_chats_cursor(limit=-1):
                sc = _score(c["id"], c["name"], [], c.get("cwd", ""))
                cand = {"platform": "cursor", "id": c["id"], "name": c["name"], "kind": "cursor_chat", "cwd": c.get("cwd", "")}
                if sc == 3:
                    return cand
                if sc > 0 and (best is None or sc > best[0]):
                    best = (sc, cand)

    return best[1] if best else None


def resolver_origen_rapido(origin_ref: str | None) -> dict[str, Any] | None:
    if not origin_ref or not str(origin_ref).strip():
        return None
    det = detectar_plataforma_chat(origin_ref, platform="auto")
    if det:
        return {"uuid": det["id"], "id": det["id"], "nombre": det["name"], "name": det["name"], "tipo": det["platform"], "plataforma": det["platform"], "cwd": det.get("cwd", "")}
    return None


# =============================================================================
# 5. CONECTOR ANTIGRAVITY DAEMON RPC + LOS 5 RIELES DE EJECUCIÓN
# =============================================================================
def discover_antigravity_daemons() -> list[tuple[str, str]]:
    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()
    with _CACHE_LOCK:
        cached = _RUNTIME_CACHES.get("agy_live_daemon")
    if isinstance(cached, tuple) and len(cached) == 2 and cached[0] and cached[1]:
        candidates.append(cached)
        seen.add(cached[0])

    gemini_dir = Path.home() / ".gemini"
    hubs: list[tuple[float, Path]] = []
    for sub in ("antigravity", "antigravity-cli"):
        d_dir = gemini_dir / sub / "daemon"
        if d_dir.is_dir():
            for p in d_dir.glob("hub_*.json"):
                with contextlib.suppress(OSError):
                    hubs.append((p.stat().st_mtime, p))
    hubs.sort(key=lambda x: x[0], reverse=True)
    for _, hp in hubs[:10]:
        with contextlib.suppress(Exception):
            obj = json.loads(hp.read_text(encoding="utf-8", errors="replace"))
            port = obj.get("httpPort")
            tok = str(obj.get("csrfToken") or "").strip()
            if port and tok:
                url = f"http://127.0.0.1:{int(port)}"
                if url not in seen:
                    candidates.append((url, tok))
                    seen.add(url)
    return candidates


def _agy_daemon_rpc(base_url: str, token: str, path: str, payload: dict[str, Any], timeout_s: float = 8.0) -> dict[str, Any]:
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "x-antigravity-csrf-token": token,
            "x-codeium-csrf-token": token,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=max(1.5, timeout_s)) as resp:
        raw = resp.read().decode("utf-8", errors="replace").strip()
        return json.loads(raw) if raw else {}


def _extract_agy_steps_response(steps: list[dict[str, Any]]) -> tuple[str, bool]:
    texts: list[str] = []
    ready = False
    for st in steps or []:
        if not isinstance(st, dict):
            continue
        pr = st.get("plannerResponse")
        if isinstance(pr, dict):
            txt = str(pr.get("modifiedResponse") or pr.get("response") or "").strip()
            has_tools = bool(pr.get("toolCalls"))
            done = str(st.get("status") or "") == "CORTEX_STEP_STATUS_DONE"
            if txt:
                texts.append(txt)
                ready = done and not has_tools
            elif has_tools:
                ready = False
    return (texts[-1] if texts else ""), ready


def _send_via_agy_daemon(conv_id: str, prompt_clean: str, timeout_s: float) -> tuple[bool, str]:
    gemini_dir = Path.home() / ".gemini"
    ag_db = gemini_dir / "antigravity" / "conversations" / f"{conv_id}.db"
    cli_db = gemini_dir / "antigravity-cli" / "conversations" / f"{conv_id}.db"
    if not ag_db.is_file() and cli_db.is_file():
        return False, "cli_only_conversation"

    for base_url, token in discover_antigravity_daemons():
        try:
            _agy_daemon_rpc(base_url, token, "/exa.language_server_pb.LanguageServerService/LoadTrajectory", {"cascadeId": conv_id}, 3.0)
            meta = _agy_daemon_rpc(base_url, token, "/exa.language_server_pb.LanguageServerService/GetConversationMetadata", {"conversationId": conv_id}, 3.0)
            steps_before = int(meta.get("numSteps") or 0)
            with _CACHE_LOCK:
                _RUNTIME_CACHES["agy_live_daemon"] = (base_url, token)
            _agy_daemon_rpc(
                base_url,
                token,
                "/exa.language_server_pb.LanguageServerService/SendUserCascadeMessage",
                {"cascadeId": conv_id, "items": [{"text": prompt_clean}]},
                12.0,
            )
        except Exception:
            continue

        deadline = time.monotonic() + max(5.0, timeout_s)
        t0 = time.monotonic()
        saw_running = False
        final_txt = ""
        while time.monotonic() < deadline:
            time.sleep(0.4)
            ready = False
            with contextlib.suppress(Exception):
                s_res = _agy_daemon_rpc(
                    base_url,
                    token,
                    "/exa.language_server_pb.LanguageServerService/GetCascadeTrajectorySteps",
                    {"cascadeId": conv_id, "stepOffset": steps_before},
                    6.0,
                )
                final_txt, ready = _extract_agy_steps_response(s_res.get("steps") or [])
            running = False
            with contextlib.suppress(Exception):
                cst = _agy_daemon_rpc(base_url, token, "/product.v1.ConversationService/GetConversation", {"conversationId": conv_id}, 4.0)
                running = str(((cst.get("state") or {}).get("runState")) or "") == "RUN_STATE_RUNNING"
                if running:
                    saw_running = True
            if not running and final_txt and ready:
                return True, final_txt
            if saw_running and not running and (time.monotonic() - t0) >= 1.2:
                if final_txt:
                    return True, final_txt
                return True, f"[Antigravity {conv_id[:8]}] Turno completado."
        return True, (final_txt or f"[Error Antigravity Daemon] timeout tras {timeout_s:g} s")
    return False, "no_live_daemon"


def _extract_agy_ndjson(code: int, out: str, err: str) -> tuple[bool, str]:
    last_res = None
    errs: list[str] = []
    json_lines = 0
    for line in (out or "").splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            with contextlib.suppress(ValueError):
                ev = json.loads(s)
                json_lines += 1
                if ev.get("event") == "result" and isinstance(ev.get("result"), dict):
                    last_res = ev["result"]
                elif ev.get("event") == "error" or ev.get("error"):
                    errs.append(str(ev.get("error") or ev.get("message") or s))
    if last_res is not None:
        st = str(last_res.get("status") or "").upper()
        resp = str(last_res.get("response") or "").strip()
        if code == 0 and st in ("SUCCESS", "OK", "") and resp:
            return True, resp
        det = " | ".join(p for p in (st, str(last_res.get("error") or ""), "\n".join(errs), err[-600:]) if p)
        return False, f"[Error Antigravity CLI exit={code}] {det[-900:]}"
    if code == 0 and out and json_lines == 0:
        return True, out.strip()
    return False, f"[Error Antigravity CLI exit={code}] {(err or out or 'sin salida')[-900:]}"


def consultar_claude(
    prompt: str,
    *,
    session_id: str | None = None,
    resume: str | None = None,
    cwd: str | None = None,
    message_id: str | None = None,
    timeout_s: float | None = None,
    incoming_trace: str | None = None,
) -> str:
    if DB.is_web_coordinator(resume) or DB.is_web_coordinator(session_id):
        res_pub = DB.publish_message(prompt, str(resume or session_id), message_id=message_id, require_registered_web=True)
        return json.dumps(res_pub, ensure_ascii=False)

    directives, clean_prompt = parse_directives(prompt)
    clean_prompt = DB.expand_context_refs(clean_prompt)
    plazo = _validate_timeout(
        timeout_s if timeout_s is not None else (float(directives["timeout"]) if isinstance(directives.get("timeout"), str) else None),
        default=TIMEOUT_TRABAJO,
    )

    argv = [resolve_cli_exe("claude"), "-p"]
    if session_id:
        argv += ["--session-id", _valid_id(session_id, "session_id")]
    res_id, res_cwd = resolver_chat_claude(resume)
    if DB.is_web_coordinator(res_id):
        raise ValueError("La resolución produjo un chat web; usar buzón")
    if res_id:
        argv += ["-r", res_id]

    work_dir = cwd if (cwd and os.path.isdir(cwd)) else (str(directives["cwd"]) if isinstance(directives.get("cwd"), str) and os.path.isdir(str(directives["cwd"])) else res_cwd)
    if work_dir:
        settings_f = Path(work_dir).resolve() / ".claude" / "settings.json"
        if settings_f.is_file():
            argv += ["--settings", str(settings_f)]

    if isinstance(directives.get("modelo"), str):
        argv += ["--model", _valid_id(directives["modelo"], "modelo")]
    if isinstance(directives.get("esfuerzo"), str):
        lvl = directives["esfuerzo"].lower()
        if lvl not in ("low", "medium", "high", "xhigh", "max"):
            raise ValueError("esfuerzo inválido")
        argv += ["--effort", lvl]
    if isinstance(directives.get("sesion"), str):
        if session_id or res_id:
            raise ValueError("sesion= solo se admite en sesión nueva")
        argv += ["--session-id", str(uuid.UUID(directives["sesion"]))]

    ses_key = res_id or session_id
    ok_s, rel_s, who = GOVERNOR.acquire_session_lock("claude", ses_key, plazo)
    if not ok_s:
        return json.dumps({"estado": "OCUPADO", "error": "SESION_OCUPADA", "carril": "claude", "por": who.get("por")}, ensure_ascii=False)

    transferred = False
    try:
        with GOVERNOR.acquire_slot("claude") as permit:
            if not permit.acquired:
                return permit.rejection_json()

            if directives.get("desacoplado"):
                trace_dec = validate_and_extend_trace(target_platform="claude", target_session_id=ses_key, incoming_trace=incoming_trace)
                if not trace_dec.allowed:
                    return f"[Guardián] bloqueado: {trace_dec.reason}"
                if not work_dir or not os.path.isdir(work_dir):
                    return "[Error Guardián] modo desacoplado exige un cwd válido"
                rel_lane = permit.transfer()
                transferred = True
                task_id = f"claude_{uuid.uuid4().hex[:10]}"
                child_env = CFG.build_child_env("claude", trace_chain=trace_dec.new_trace, hop_count=trace_dec.depth)

                launched_box: dict[str, Any] = {}

                def _on_exit(rc: int, timed_out: bool, out_p: Path, err_p: Path) -> None:
                    try:
                        if "res" in launched_box:
                            r_obj = launched_box["res"]
                            DB.mark_process_exited(r_obj.pid, r_obj.create_time_100ns, rc, "TIMEOUT" if timed_out else "EXITED")
                    finally:
                        try:
                            rel_lane()
                        finally:
                            rel_s()

                launched = launch_detached_monitored(
                    argv=argv,
                    prompt_for_order_file=clean_prompt,
                    cwd=work_dir,
                    env=child_env,
                    task_id=task_id,
                    timeout_s=plazo,
                    on_exit=_on_exit,
                )
                launched_box["res"] = launched
                DB.register_managed_process(
                    pid=launched.pid,
                    create_time_100ns=launched.create_time_100ns,
                    job_name=launched.job_name,
                    image_path=launched.image_path,
                    task_id=task_id,
                    platform="claude",
                    session_id=str(ses_key or ""),
                    cwd=work_dir,
                    timeout_s=plazo,
                )
                return json.dumps(
                    {
                        "estado": "LANZADO",
                        "pid": launched.pid,
                        "job": launched.job_name,
                        "orden": launched.order_file,
                        "salida": launched.stdout_file,
                        "errores": launched.stderr_file,
                    },
                    ensure_ascii=False,
                )

            code, out, err = run_cli_streaming(
                argv,
                platform="claude",
                stdin_text=clean_prompt,
                cwd=work_dir,
                timeout_s=plazo,
                target_session_id=ses_key,
                incoming_trace=incoming_trace,
            )
            lines = [ln for ln in out.splitlines() if not ln.startswith("Warning: no stdin")]
            clean_out = "\n".join(lines).strip()
            return clean_out if (code == 0 and clean_out) else f"[Error Claude CLI exit={code}] {redact_secrets(err, 800)}"
    finally:
        if not transferred:
            rel_s()


def _extract_codex_text(out: str) -> str:
    if "codex\n" in out:
        return out.split("codex\n", 1)[1].split("\ntokens used")[0].strip()
    return out.strip()


def sesion_astra(chat: str | None = None) -> tuple[str | None, str | None]:
    eff_chat = chat or str((CFG.get().get("default_astra") or {}).get("name") or "Astra")
    relevo = load_relevo_module()
    sid = resolver_chat_codex(eff_chat) or (getattr(relevo, "SESSION_ID", None) if relevo else None)
    log_p = relevo.get_session_log(sid) if (relevo and sid and hasattr(relevo, "get_session_log")) else None
    if not log_p and sid:
        db = _latest_codex_db()
        if db and db.is_file():
            with contextlib.suppress(Exception):
                con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
                row = con.execute("SELECT rollout_path FROM threads WHERE id=?", (sid,)).fetchone()
                con.close()
                if row and row[0] and os.path.isfile(row[0]):
                    log_p = str(row[0])
    return sid, log_p


def codex_turn_in_progress(session_log: str | None, max_bytes: int = 500_000) -> bool | None:
    p = Path(session_log) if session_log else None
    if not p or not p.is_file():
        return None
    try:
        with p.open("rb") as f:
            f.seek(0, os.SEEK_END)
            sz = f.tell()
            f.seek(max(0, sz - max_bytes))
            raw = f.read().decode("utf-8", errors="replace")
    except OSError:
        return None
    last_start = last_end = -1
    for idx, ln in enumerate(raw.splitlines()):
        if not ln.strip().startswith("{"):
            continue
        with contextlib.suppress(ValueError):
            ev = json.loads(ln)
            pl = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
            t = ev.get("type")
            item = pl.get("item") if isinstance(pl.get("item"), dict) else {}
            if (t == "event_msg" and pl.get("type") == "task_started") or item.get("type") == "UserMessage" or (t == "response_item" and pl.get("role") == "user"):
                last_start = idx
            elif t == "event_msg" and pl.get("type") in ("task_complete", "turn_aborted"):
                last_end = idx
    return False if last_start < 0 else (last_start > last_end)


def consultar_gpt(
    prompt: str,
    *,
    resume: str | None = None,
    mode: str = "auto",
    cwd: str | None = None,
    timeout_s: float | None = None,
    incoming_trace: str | None = None,
) -> str:
    ring0_block = evaluate_prompt_ring0(prompt)
    if ring0_block:
        return ring0_block

    directives, clean_prompt = parse_directives(prompt)
    clean_prompt = DB.expand_context_refs(clean_prompt)
    is_detached = bool(directives.get("desacoplado"))
    plazo = _validate_timeout(
        timeout_s if timeout_s is not None else (float(directives["timeout"]) if isinstance(directives.get("timeout"), str) else None),
        default=TIMEOUT_TRABAJO,
    )
    sid = resolver_chat_codex(resume) if resume else None

    if not is_detached and sid and mode in ("auto", "queue"):
        relevo = load_relevo_module()
        if relevo is not None and (mode == "queue" or sid == getattr(relevo, "SESSION_ID", None) or relevo.is_thread_locked_by_app(sid)):
            return relevo.entregar_via_queue(clean_prompt, session_id=sid)

    exp_cwd = cwd or (str(directives["cwd"]) if isinstance(directives.get("cwd"), str) else None)
    if exp_cwd and not os.path.isdir(exp_cwd):
        return f"[Error Guardián] cwd no existe: {exp_cwd}"

    run_cwd = exp_cwd
    if not run_cwd and sid:
        for c in listar_chats_codex(limit=200):
            if c["id"] == sid and c.get("cwd") and os.path.isdir(c["cwd"]):
                run_cwd = c["cwd"]
                break
    run_cwd = run_cwd or (str(RUNS_DIR) if is_detached else tempfile.gettempdir())

    ok_s, rel_s, who = GOVERNOR.acquire_session_lock("codex", sid, plazo)
    if not ok_s:
        return json.dumps({"estado": "OCUPADO", "error": "SESION_OCUPADA", "carril": "codex", "session_id": sid, "por": who.get("por")}, ensure_ascii=False)

    transferred = False
    try:
        with GOVERNOR.acquire_slot("codex") as permit:
            if not permit.acquired:
                return permit.rejection_json()
            codex_exe = resolve_cli_exe("codex")
            sbx = CFG.env_val("GUARDIAN_SANDBOX") or CFG.env_val("PUENTE_SANDBOX") or "danger-full-access"
            ro = ["-c", f'sandbox_mode="{sbx}"', "-c", 'approval_policy="never"']
            extras: list[str] = []
            if isinstance(directives.get("modelo"), str):
                extras += ["-m", _valid_id(directives["modelo"], "modelo")]
            if isinstance(directives.get("esfuerzo"), str):
                lvl = directives["esfuerzo"].lower()
                if lvl not in ("low", "medium", "high", "xhigh"):
                    raise ValueError("esfuerzo Codex inválido")
                extras += ["-c", f'model_reasoning_effort="{lvl}"']

            if sid:
                rid = _valid_id(sid, "resume")
                variants = [
                    [codex_exe, "exec", "resume", rid, "--skip-git-repo-check"] + ro + extras + ["-"],
                    [codex_exe, "exec", "--skip-git-repo-check"] + ro + extras + ["resume", rid, "-"],
                ]
            else:
                variants = [[codex_exe, "exec", "--skip-git-repo-check", "--sandbox", sbx] + extras + ["-"]]

            if is_detached:
                trace_dec = validate_and_extend_trace(target_platform="codex", target_session_id=sid, incoming_trace=incoming_trace)
                if not trace_dec.allowed:
                    return f"[Guardián] bloqueado: {trace_dec.reason}"
                rel_lane = permit.transfer()
                transferred = True
                task_id = f"codex_{uuid.uuid4().hex[:10]}"
                child_env = CFG.build_child_env("codex", trace_chain=trace_dec.new_trace, hop_count=trace_dec.depth)
                launched_box: dict[str, Any] = {}

                def _on_codex_exit(rc: int, timed_out: bool, out_p: Path, err_p: Path) -> None:
                    try:
                        t_out = out_p.read_bytes().decode("utf-8", errors="replace") if out_p.is_file() else ""
                        t_err = err_p.read_bytes().decode("utf-8", errors="replace") if err_p.is_file() else ""
                        if f"sandbox: {sbx}" not in (t_out + "\n" + t_err):
                            msg = f"[Error Codex] fail-closed: banner no confirma 'sandbox: {sbx}' (exit={rc})"
                            out_p.write_text(msg + "\n\n" + t_out, encoding="utf-8")
                        else:
                            body = _extract_codex_text(t_out) if (rc == 0 and t_out.strip()) else t_out.rstrip()
                            out_p.write_text(body + f"\n\n<!-- [GUARDIÁN fail-closed OK: sandbox={sbx} exit={rc}] -->\n", encoding="utf-8")
                        if "res" in launched_box:
                            r_obj = launched_box["res"]
                            DB.mark_process_exited(r_obj.pid, r_obj.create_time_100ns, rc, "TIMEOUT" if timed_out else "EXITED")
                    finally:
                        try:
                            rel_lane()
                        finally:
                            rel_s()

                launched = launch_detached_monitored(
                    argv=variants[0],
                    prompt_for_order_file=clean_prompt,
                    cwd=run_cwd,
                    env=child_env,
                    task_id=task_id,
                    timeout_s=plazo,
                    on_exit=_on_codex_exit,
                )
                launched_box["res"] = launched
                DB.register_managed_process(
                    pid=launched.pid,
                    create_time_100ns=launched.create_time_100ns,
                    job_name=launched.job_name,
                    image_path=launched.image_path,
                    task_id=task_id,
                    platform="codex",
                    session_id=str(sid or ""),
                    cwd=run_cwd,
                    timeout_s=plazo,
                )
                return json.dumps(
                    {
                        "estado": "LANZADO",
                        "pid": launched.pid,
                        "job": launched.job_name,
                        "orden": launched.order_file,
                        "salida": launched.stdout_file,
                        "errores": launched.stderr_file,
                    },
                    ensure_ascii=False,
                )

            last_err = ""
            for argv in variants:
                code, out, err = run_cli_streaming(
                    argv,
                    platform="codex",
                    stdin_text=clean_prompt,
                    cwd=run_cwd,
                    timeout_s=plazo,
                    target_session_id=sid,
                    incoming_trace=incoming_trace,
                )
                if code == 2 and "unexpected argument" in err:
                    last_err = err[-400:]
                    continue
                if f"sandbox: {sbx}" not in (out + "\n" + err):
                    return f"[Error Codex] fail-closed: banner no confirma 'sandbox: {sbx}' (exit={code}) {redact_secrets(err, 400)}"
                txt = _extract_codex_text(out) or _extract_codex_text(err)
                return txt if (code == 0 and txt) else f"[Error Codex CLI exit={code}] {redact_secrets(err, 800)}"
            return f"[Error Codex] ninguna variante aceptada: {last_err}"
    finally:
        if not transferred:
            rel_s()


def consultar_astra(prompt: str, chat: str | None = None, on_turn_detected: Callable[[Any], None] | None = None) -> str:
    eff_chat = chat or str((CFG.get().get("default_astra") or {}).get("name") or "Astra")
    ring0_block = evaluate_prompt_ring0(prompt)
    if ring0_block:
        return ring0_block
    clean_prompt = DB.expand_context_refs(prompt)
    relevo = load_relevo_module()
    sid = resolver_chat_codex(eff_chat) or (getattr(relevo, "SESSION_ID", None) if relevo else None)
    if relevo is not None and sid and (sid == getattr(relevo, "SESSION_ID", None) or relevo.is_thread_locked_by_app(sid)):
        return relevo.entregar_via_queue(clean_prompt, session_id=sid, on_turn_detected=on_turn_detected)
    return consultar_gpt(clean_prompt, resume=sid, mode="exec")


def consultar_antigravity(
    prompt: str,
    *,
    conversation: str | None = None,
    cwd: str | None = None,
    timeout_s: float | None = None,
    incoming_trace: str | None = None,
) -> str:
    directives, clean_prompt = parse_directives(prompt)
    clean_prompt = DB.expand_context_refs(clean_prompt)
    is_detached = bool(directives.get("desacoplado"))
    plazo = _validate_timeout(
        timeout_s if timeout_s is not None else (float(directives["timeout"]) if isinstance(directives.get("timeout"), str) else None),
        default=TIMEOUT_TRABAJO,
    )

    exp_cwd = cwd or (str(directives["cwd"]) if isinstance(directives.get("cwd"), str) else None)
    if exp_cwd and not os.path.isdir(exp_cwd):
        return f"[Error Guardián] cwd no existe: {exp_cwd}"

    agy_exe = resolve_cli_exe("agy")
    argv = [agy_exe, "--input-format", "stream-json", "--output-format", "stream-json", "--print="]
    conv_id, resolved_cwd = resolver_chat_antigravity(conversation)
    work_dir = exp_cwd or (resolved_cwd if resolved_cwd and os.path.isdir(resolved_cwd) else (str(RUNS_DIR) if is_detached else None))

    if conv_id and conv_id.startswith("subagent:"):
        argv += ["--agent", _valid_id(conv_id.split(":", 1)[1], "agent")]
        conv_id = None
    elif conv_id:
        argv += ["--conversation", conv_id]

    if work_dir:
        ag_set = Path(work_dir).resolve() / ".agy" / "settings.json"
        if ag_set.is_file():
            argv += ["--settings", str(ag_set)]
    if str(CFG.env_val("PUENTE_AGY_SKIP_PERMISSIONS") or "").lower() in ("1", "true", "yes", "si"):
        argv += ["--dangerously-skip-permissions"]
    if isinstance(directives.get("modelo"), str):
        argv += ["--model", _valid_id(directives["modelo"], "modelo")]
    if isinstance(directives.get("esfuerzo"), str):
        argv += ["--effort", directives["esfuerzo"].lower()]
    if isinstance(directives.get("modo"), str) and directives["modo"].lower() in ("accept-edits", "auto", "plan"):
        argv += ["--mode", directives["modo"].lower()]

    ndjson_payload = json.dumps({"event": "user", "message": {"content": clean_prompt}}, ensure_ascii=False) + "\n"
    ok_s, rel_s, who = GOVERNOR.acquire_session_lock("antigravity", conv_id, plazo)
    if not ok_s:
        return json.dumps({"estado": "OCUPADO", "error": "SESION_OCUPADA", "carril": "antigravity", "por": who.get("por")}, ensure_ascii=False)

    transferred = False
    try:
        with GOVERNOR.acquire_slot("antigravity") as permit:
            if not permit.acquired:
                return permit.rejection_json()
            if conv_id and not is_detached:
                ok_d, resp_d = _send_via_agy_daemon(conv_id, clean_prompt, plazo)
                if ok_d:
                    return resp_d

            if is_detached:
                trace_dec = validate_and_extend_trace(target_platform="antigravity", target_session_id=conv_id, incoming_trace=incoming_trace)
                if not trace_dec.allowed:
                    return f"[Guardián] bloqueado: {trace_dec.reason}"
                rel_lane = permit.transfer()
                transferred = True
                task_id = f"agy_{uuid.uuid4().hex[:10]}"
                child_env = CFG.build_child_env("antigravity", trace_chain=trace_dec.new_trace, hop_count=trace_dec.depth)
                launched_box: dict[str, Any] = {}

                def _on_agy_exit(rc: int, timed_out: bool, out_p: Path, err_p: Path) -> None:
                    try:
                        r_out = out_p.read_bytes().decode("utf-8", errors="replace") if out_p.is_file() else ""
                        r_err = err_p.read_bytes().decode("utf-8", errors="replace") if err_p.is_file() else ""
                        ok_ex, txt_ex = _extract_agy_ndjson(rc, r_out, r_err)
                        out_p.write_text(txt_ex + "\n", encoding="utf-8")
                        if not ok_ex:
                            with err_p.open("a", encoding="utf-8") as fa:
                                fa.write("\n" + txt_ex + "\n")
                        if "res" in launched_box:
                            r_obj = launched_box["res"]
                            DB.mark_process_exited(r_obj.pid, r_obj.create_time_100ns, rc, "TIMEOUT" if timed_out else "EXITED")
                    finally:
                        try:
                            rel_lane()
                        finally:
                            rel_s()

                launched = launch_detached_monitored(
                    argv=argv,
                    prompt_for_order_file=clean_prompt,
                    stdin_bytes=ndjson_payload.encode("utf-8"),
                    cwd=work_dir or str(RUNS_DIR),
                    env=child_env,
                    task_id=task_id,
                    timeout_s=plazo,
                    on_exit=_on_agy_exit,
                )
                launched_box["res"] = launched
                DB.register_managed_process(
                    pid=launched.pid,
                    create_time_100ns=launched.create_time_100ns,
                    job_name=launched.job_name,
                    image_path=launched.image_path,
                    task_id=task_id,
                    platform="antigravity",
                    session_id=str(conv_id or ""),
                    cwd=work_dir or str(RUNS_DIR),
                    timeout_s=plazo,
                )
                return json.dumps(
                    {"estado": "LANZADO", "pid": launched.pid, "job": launched.job_name, "orden": launched.order_file, "salida": launched.stdout_file, "errores": launched.stderr_file},
                    ensure_ascii=False,
                )

            code, out, err = run_cli_streaming(
                argv,
                platform="antigravity",
                stdin_text=ndjson_payload,
                cwd=work_dir,
                timeout_s=plazo,
                target_session_id=conv_id,
                incoming_trace=incoming_trace,
            )
            _, txt = _extract_agy_ndjson(code, out, err)
            return txt
    finally:
        if not transferred:
            rel_s()


def consultar_cursor(
    prompt: str,
    *,
    model: str | None = None,
    resume: str | None = None,
    workspace: str | None = None,
    mode: str | None = None,
    timeout_s: float | None = None,
    incoming_trace: str | None = None,
) -> str:
    """Cursor CLI desbloqueado (Mejora #19):
    - Prompt enviado SIEMPRE por STDIN (elimina límite Win32 de 32 KB en argv).
    - Soporta `mode='ask'` (por defecto) y `mode='agent'` (vía parámetro o `[[GUARDIAN modo=agent]]`) + modo desacoplado."""
    directives, clean_prompt = parse_directives(prompt)
    clean_prompt = DB.expand_context_refs(clean_prompt)
    is_detached = bool(directives.get("desacoplado"))
    plazo = _validate_timeout(
        timeout_s if timeout_s is not None else (float(directives["timeout"]) if isinstance(directives.get("timeout"), str) else None),
        default=TIMEOUT_TRABAJO,
    )

    eff_mode = (mode or (str(directives["modo"]) if isinstance(directives.get("modo"), str) else "ask")).lower()
    if eff_mode not in ("ask", "agent"):
        eff_mode = "ask"
    eff_model = _valid_id(model or (str(directives["modelo"]) if isinstance(directives.get("modelo"), str) else CURSOR_MODELO_DEFAULT), "model")

    argv = resolve_cursor_argv() + ["-p", "--mode", eff_mode, "--output-format", "text", "--model", eff_model]
    if eff_mode == "agent":
        argv += ["--force"]  # Ejecución autónoma no-interactiva dentro de su worktree/workspace
    res_id, res_cwd = resolver_chat_cursor(resume)
    if res_id:
        argv += ["--resume", res_id]

    eff_ws = workspace or (str(directives["cwd"]) if isinstance(directives.get("cwd"), str) else None) or res_cwd
    if eff_ws and os.path.isdir(eff_ws):
        argv += ["--workspace", eff_ws, "--trust"]
    run_cwd = eff_ws if (eff_ws and os.path.isdir(eff_ws)) else tempfile.gettempdir()

    ok_s, rel_s, who = GOVERNOR.acquire_session_lock("cursor", res_id, plazo)
    if not ok_s:
        return json.dumps({"estado": "OCUPADO", "error": "SESION_OCUPADA", "carril": "cursor", "por": who.get("por")}, ensure_ascii=False)

    transferred = False
    try:
        with GOVERNOR.acquire_slot("cursor") as permit:
            if not permit.acquired:
                return permit.rejection_json()
            if is_detached:
                trace_dec = validate_and_extend_trace(target_platform="cursor", target_session_id=res_id, incoming_trace=incoming_trace)
                if not trace_dec.allowed:
                    return f"[Guardián] bloqueado: {trace_dec.reason}"
                rel_lane = permit.transfer()
                transferred = True
                task_id = f"cursor_{uuid.uuid4().hex[:10]}"
                child_env = CFG.build_child_env("cursor", trace_chain=trace_dec.new_trace, hop_count=trace_dec.depth)
                launched_box: dict[str, Any] = {}

                def _on_cur_exit(rc: int, timed_out: bool, out_p: Path, err_p: Path) -> None:
                    try:
                        if "res" in launched_box:
                            r_obj = launched_box["res"]
                            DB.mark_process_exited(r_obj.pid, r_obj.create_time_100ns, rc, "TIMEOUT" if timed_out else "EXITED")
                    finally:
                        try:
                            rel_lane()
                        finally:
                            rel_s()

                launched = launch_detached_monitored(
                    argv=argv,
                    prompt_for_order_file=clean_prompt,
                    cwd=run_cwd,
                    env=child_env,
                    task_id=task_id,
                    timeout_s=plazo,
                    on_exit=_on_cur_exit,
                )
                launched_box["res"] = launched
                DB.register_managed_process(
                    pid=launched.pid,
                    create_time_100ns=launched.create_time_100ns,
                    job_name=launched.job_name,
                    image_path=launched.image_path,
                    task_id=task_id,
                    platform="cursor",
                    session_id=str(res_id or ""),
                    cwd=run_cwd,
                    timeout_s=plazo,
                )
                return json.dumps(
                    {"estado": "LANZADO", "pid": launched.pid, "job": launched.job_name, "orden": launched.order_file, "salida": launched.stdout_file, "errores": launched.stderr_file},
                    ensure_ascii=False,
                )

            code, out, err = run_cli_streaming(
                argv,
                platform="cursor",
                stdin_text=clean_prompt,
                cwd=run_cwd,
                timeout_s=plazo,
                target_session_id=res_id,
                incoming_trace=incoming_trace,
            )
            return out if (code == 0 and out) else f"[Error Cursor CLI exit={code}] {redact_secrets(err, 800)}"
    finally:
        if not transferred:
            rel_s()


def consultar_grok(prompt: str, target: str = "Capataz") -> str:
    _, clean_prompt = parse_directives(prompt)
    clean_prompt = DB.expand_context_refs(clean_prompt)
    with GOVERNOR.acquire_slot("grok") as permit:
        if not permit.acquired:
            return permit.rejection_json()
        return GROK_WORKER.send_message(clean_prompt, target=target)


def leer_hilo_grok(target: str = "Capataz", limit: int = 10) -> str:
    return GROK_WORKER.read_thread(target=target, limit=limit)


# =============================================================================
# 6. LECTURA UNIVERSAL DE HILOS + COMUNICACIÓN BIDIRECCIONAL + COLA FIFO SESIÓN
# =============================================================================
def es_astra(info: dict[str, Any] | None) -> bool:
    if not info or info.get("platform") != "codex":
        return False
    if info.get("kind") == "astra":
        return True
    cid = _norm(info.get("id"))
    return any(_norm(c.get("id")) == cid and c.get("kind") == "astra" for c in listar_chats_codex(limit=-1))


def chat_en_turno(info: dict[str, Any] | None) -> tuple[bool, str]:
    if not info:
        return False, "no medible"
    plat, cid, kind = info.get("platform"), str(info.get("id") or ""), str(info.get("kind") or "")
    now = time.time()
    try:
        if plat == "claude" and not kind.startswith("coordinator") and cid:
            files = list((Path.home() / ".claude" / "projects").glob(f"*/{cid}.jsonl"))
            if files:
                f = max(files, key=lambda p: p.stat().st_mtime)
                age = now - f.stat().st_mtime
                if age <= 120.0:
                    with open(f, "rb") as fr:
                        fr.seek(max(0, f.stat().st_size - 262144))
                        lines = fr.read().decode("utf-8", errors="replace").splitlines()
                    for ln in reversed(lines):
                        if not ln.strip().startswith("{"):
                            continue
                        obj = json.loads(ln)
                        if obj.get("isSidechain"):
                            continue
                        msg = obj.get("message")
                        if isinstance(msg, dict) and msg.get("role") in ("user", "assistant"):
                            if msg["role"] == "user":
                                return True, f"turno abierto (user) hace {age:.0f}s"
                            sr = msg.get("stop_reason")
                            if sr and sr not in ("end_turn", "stop_sequence"):
                                return True, f"turno abierto ({sr}) hace {age:.0f}s"
                            return False, "turno cerrado"
        if plat == "codex" and cid and not es_astra(info):
            _, log_p = sesion_astra(cid)
            if log_p and os.path.isfile(log_p):
                age = now - os.stat(log_p).st_mtime
                if age <= 60.0 and codex_turn_in_progress(log_p):
                    return True, f"turno Codex activo hace {age:.0f}s"
    except Exception:
        pass
    return False, "libre"


def leer_hilo_chat(target: str, platform: str = "auto", limit: int = 10) -> str:
    lim = max(1, min(int(limit or 10), 100))
    info = detectar_plataforma_chat(target, platform=platform)
    if not info:
        return json.dumps({"ok": False, "error": f"Chat no encontrado: {target!r}"}, ensure_ascii=False)
    plat, cid = info["platform"], info["id"]

    if plat == "grok":
        return leer_hilo_grok(target=cid, limit=lim)

    if plat == "claude" and DB.is_web_coordinator(cid):
        return json.dumps(DB.read_inbox(cid, limit=lim), indent=2, ensure_ascii=False)

    messages: list[dict[str, Any]] = []
    if plat == "antigravity":
        for base_url, token in discover_antigravity_daemons():
            try:
                _agy_daemon_rpc(base_url, token, "/exa.language_server_pb.LanguageServerService/LoadTrajectory", {"cascadeId": cid}, 3.0)
                meta = _agy_daemon_rpc(base_url, token, "/exa.language_server_pb.LanguageServerService/GetConversationMetadata", {"conversationId": cid}, 3.0)
                tot = int(meta.get("numSteps") or 0)
                off = max(0, tot - max(lim * 4, 20))
                s_res = _agy_daemon_rpc(base_url, token, "/exa.language_server_pb.LanguageServerService/GetCascadeTrajectorySteps", {"cascadeId": cid, "stepOffset": off}, 6.0)
                for idx, st in enumerate(s_res.get("steps") or [], start=off):
                    ui = st.get("userInput")
                    if isinstance(ui, dict):
                        txt_u = " ".join(str(it.get("text") or "").strip() for it in (ui.get("items") or []) if isinstance(it, dict) and it.get("text")).strip() or str(ui.get("userResponse") or "").strip()
                        if txt_u:
                            messages.append({"step": idx, "role": "user", "text": txt_u[:2500]})
                    pr = st.get("plannerResponse")
                    if isinstance(pr, dict):
                        txt_a = str(pr.get("modifiedResponse") or pr.get("response") or "").strip()
                        if txt_a:
                            messages.append({"step": idx, "role": "assistant", "text": txt_a[:3000]})
                if messages:
                    break
            except Exception:
                continue
        if not messages:
            tr = Path.home() / ".gemini" / "antigravity" / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
            if tr.is_file():
                with contextlib.suppress(Exception):
                    for ln in tr.read_text(encoding="utf-8", errors="replace").splitlines()[-max(lim * 4, 30) :]:
                        if ln.strip().startswith("{"):
                            o = json.loads(ln)
                            txt = str(o.get("content") or o.get("text") or o.get("response") or "").strip()
                            if txt:
                                messages.append({"role": o.get("role") or o.get("type") or "event", "text": txt[:2500]})

    elif plat == "codex":
        _, log_p = sesion_astra(cid)
        if log_p and os.path.isfile(log_p):
            with contextlib.suppress(Exception):
                with open(log_p, "rb") as fr:
                    fr.seek(0, os.SEEK_END)
                    fr.seek(max(0, fr.tell() - 262144))
                    lines = fr.read().decode("utf-8", errors="replace").splitlines()
                for ln in lines:
                    if not ln.strip().startswith("{"):
                        continue
                    o = json.loads(ln)
                    pl = o.get("payload") if isinstance(o.get("payload"), dict) else o
                    role = pl.get("role") or o.get("type")
                    if role in ("user", "assistant"):
                        cont = pl.get("content")
                        txt = cont.strip() if isinstance(cont, str) else "\n".join(str(p.get("text") or p.get("input_text") or p.get("output_text") or "").strip() for p in (cont or []) if isinstance(p, dict)).strip()
                        if txt:
                            messages.append({"role": role, "text": txt[:2500], "timestamp": o.get("timestamp")})

    elif plat == "claude":
        files = list((Path.home() / ".claude" / "projects").glob(f"*/{cid}.jsonl"))
        if files:
            with contextlib.suppress(Exception):
                for ln in files[0].read_text(encoding="utf-8", errors="replace").splitlines():
                    if ln.strip().startswith("{"):
                        o = json.loads(ln)
                        msg = o.get("message")
                        if isinstance(msg, dict) and msg.get("role") in ("user", "assistant"):
                            cont = msg.get("content")
                            txt = cont.strip() if isinstance(cont, str) else "\n".join(str(p.get("text") or "").strip() for p in (cont or []) if isinstance(p, dict) and p.get("text")).strip()
                            if txt:
                                messages.append({"role": msg["role"], "text": txt[:2500], "timestamp": o.get("timestamp")})

    elif plat == "cursor":
        tr_matches = list((Path.home() / ".cursor" / "projects").glob(f"*/agent-transcripts/{cid}/{cid}.jsonl"))
        if tr_matches:
            with contextlib.suppress(Exception):
                for ln in tr_matches[0].read_text(encoding="utf-8", errors="replace").splitlines():
                    if ln.strip().startswith("{"):
                        o = json.loads(ln)
                        msg = o.get("message") if isinstance(o.get("message"), dict) else o
                        role = o.get("role") or msg.get("role")
                        if role in ("user", "assistant"):
                            cont = msg.get("content")
                            txt = cont.strip() if isinstance(cont, str) else "\n".join(str(p.get("text") or "").strip() for p in (cont or []) if isinstance(p, dict) and p.get("type") == "text").strip()
                            if txt and not txt.startswith("<user_info>"):
                                messages.append({"role": role, "text": txt[:2500]})
        if not messages:
            st_matches = list((Path.home() / ".cursor" / "chats").glob(f"*/{cid}/store.db"))
            if st_matches:
                with contextlib.suppress(Exception):
                    con = sqlite3.connect(f"file:{st_matches[0]}?mode=ro", uri=True)
                    for rowid, blob_id, data_b in con.execute("SELECT rowid, id, data FROM blobs ORDER BY rowid ASC").fetchall():
                        raw_b = data_b if isinstance(data_b, bytes) else str(data_b).encode("utf-8")
                        if raw_b.lstrip().startswith(b"{"):
                            o = json.loads(raw_b.decode("utf-8", errors="replace"))
                            if isinstance(o, dict) and o.get("role") in ("user", "assistant"):
                                cont = o.get("content")
                                txt = cont.strip() if isinstance(cont, str) else "\n".join(str(p.get("text") or "").strip() for p in (cont or []) if isinstance(p, dict) and p.get("type") == "text").strip()
                                if txt and not txt.startswith("<user_info>"):
                                    messages.append({"seq": rowid, "role": o["role"], "text": txt[:2500]})
                    con.close()

    sliced = messages[-lim:]
    return json.dumps(
        {"ok": True, "platform": plat, "id": cid, "name": info["name"], "count": len(sliced), "messages": sliced},
        indent=2,
        ensure_ascii=False,
    )


def format_astra_header(ticket: str, chat_name: str, origin: dict[str, Any] | None = None) -> str:
    """Cabecera compacta de bajo consumo de tokens (Mejora #22: Guardián detecta TOMADO/TERMINADO solo)."""
    t8 = ticket[:8]
    if origin:
        orig_line = f'ORIGEN: {origin.get("nombre")} · {origin.get("uuid")} ({origin.get("tipo")}) -> responder: reply_to_origin("{t8}", "<texto>")\n'
    else:
        orig_line = ""
    return f"[GUARDIÁN · ticket {t8} · {utc_now_iso()} · chat {chat_name}]\n{orig_line}\n"


def dispatch_async_ticket(
    fn: Callable[..., str],
    *args: Any,
    espera_s: float = 50.0,
    ticket: str | None = None,
    ticket_platform: str = "",
    target_id: str = "",
    origin: dict[str, Any] | None = None,
    on_complete: Callable[[bool, str], None] | None = None,
    **kwargs: Any,
) -> str:
    """Ejecuta `fn` en background registrando ticket en `guardian.db` y espera hasta `espera_s` (hasta 300 s permitidos)."""
    if not math.isfinite(espera_s) or not 0.0 <= espera_s <= 300.0:
        return json.dumps({"estado": "ERROR", "error": "espera_s debe estar entre 0 y 300"}, ensure_ascii=False)
    tid = DB.create_ticket(ticket, platform=ticket_platform, target_id=target_id, origin=origin)
    done_ev = threading.Event()
    box: dict[str, str | None] = {"resp": None, "err": None}

    def _run() -> None:
        try:
            res = fn(*args, **kwargs)
            txt = res if isinstance(res, str) else json.dumps(res, ensure_ascii=False)
            box["resp"] = txt
            is_err = txt.startswith(("[Error", "[Guardián] bloqueado", "[Bloqueado"))
            if is_err:
                DB.complete_ticket(tid, result_text=txt, error_text=txt[:500])
            else:
                DB.complete_ticket(tid, result_text=txt)
            if on_complete:
                with contextlib.suppress(Exception):
                    on_complete(not is_err, txt)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            box["err"] = err
            DB.complete_ticket(tid, error_text=err)
            if on_complete:
                with contextlib.suppress(Exception):
                    on_complete(False, err)
        finally:
            done_ev.set()

    threading.Thread(target=_run, name=f"guardian-t-{tid[:8]}", daemon=True).start()
    if done_ev.wait(timeout=espera_s):
        if box["err"]:
            return json.dumps({"estado": "ERROR", "ticket": tid, "error": box["err"]}, ensure_ascii=False)
        return box["resp"] or ""
    return json.dumps({"estado": "EN_CURSO", "ticket": tid}, ensure_ascii=False)


def dispatch_astra_managed(
    prompt: str,
    *,
    chat: str | None = None,
    espera_s: float = 50.0,
    reemplazar: bool = False,
    enqueue: bool = False,
    is_wakeup: bool = False,
    origin: dict[str, Any] | None = None,
) -> str:
    """Protocolo Astra en SQLite WAL: soporta tanto modo estricto 1-en-vuelo como cola FIFO `enqueue=True` (Mejora #15)."""
    chat = chat or str((CFG.get().get("default_astra") or {}).get("name") or "Astra")
    sid, log_p = sesion_astra(chat)
    if not sid:
        return json.dumps({"estado": "ERROR", "error": f"chat Astra no resuelto: {chat}"}, ensure_ascii=False)

    turn_open = codex_turn_in_progress(log_p) if log_p else None
    curr = DB.reconcile_astra(sid, turn_open=turn_open)
    anulado_prev = False

    if curr and curr.get("estado") in EN_VUELO_ASTRA:
        if reemplazar:
            DB.cancel_astra_in_flight(sid, "reemplazado por envío nuevo")
            anulado_prev = True
        elif enqueue:
            tid_q = uuid.uuid4().hex
            DB.create_ticket(tid_q, platform="codex", target_id=sid, origin=origin)
            q_id = DB.enqueue_session_message(
                "codex",
                sid,
                tid_q,
                prompt,
                priority=20 if is_wakeup else 10,
                is_wakeup=is_wakeup,
                options={"chat": chat, "origin": origin},
            )
            return json.dumps(
                {
                    "estado": "ENCOLADO_EN_SESION",
                    "ticket": tid_q,
                    "queue_id": q_id,
                    "chat": chat,
                    "cola_pendiente": DB.session_queue_depth("codex", sid),
                    "vigente_actual": curr.get("ticket"),
                },
                ensure_ascii=False,
            )
        else:
            return json.dumps(
                {
                    "estado": "ASTRA_OCUPADA",
                    "motivo": "mensaje en vuelo; pasa enqueue=True en guardian_dispatch para encolar en FIFO o reemplazar=True para anular",
                    "chat": chat,
                    "vigente": {k: curr.get(k) for k in ("ticket", "estado", "enviado", "actualizado", "resumen")},
                    "acuses": (curr.get("acuses") or [])[-3:],
                },
                ensure_ascii=False,
            )

    ticket = uuid.uuid4().hex
    DB.register_astra_send(sid, chat, ticket, prompt, origin=origin)
    full_text = format_astra_header(ticket, chat, origin) + prompt

    def _on_turn(turn_id: Any) -> None:
        DB.mark_astra_state(sid, ticket, "TOMADO", f"turno {turn_id}")

    def _on_done(ok: bool, out_txt: str) -> None:
        DB.mark_astra_state(sid, ticket, "TERMINADO" if ok else "ERROR", out_txt[:300])
        _schedule_session_queue_drain("codex", sid)

    resp = dispatch_async_ticket(
        consultar_astra,
        full_text,
        chat=chat,
        on_turn_detected=_on_turn,
        espera_s=espera_s,
        ticket=ticket,
        ticket_platform="codex",
        target_id=sid,
        origin=origin,
        on_complete=_on_done,
    )
    if anulado_prev:
        with contextlib.suppress(ValueError, TypeError):
            d = json.loads(resp)
            if isinstance(d, dict):
                d["anulado_anterior"] = True
                resp = json.dumps(d, ensure_ascii=False)
    return resp


def _schedule_session_queue_drain(platform: str, session_id: str) -> None:
    """Si quedó un mensaje en la cola FIFO de esa sesión, lo despacha inmediatamente al cerrarse el turno anterior."""
    def _drain() -> None:
        time.sleep(0.15)
        nxt = DB.pop_next_session_message(platform, session_id)
        if not nxt:
            return
        opts = nxt.get("options") or {}
        tid = nxt["ticket"]
        if platform == "codex":
            chat_name = opts.get("chat") or session_id
            orig = opts.get("origin")
            DB.register_astra_send(session_id, chat_name, tid, nxt["prompt"], origin=orig)
            full_text = format_astra_header(tid, chat_name, orig) + nxt["prompt"]
            try:
                res = consultar_astra(
                    full_text,
                    chat=chat_name,
                    on_turn_detected=lambda t_id: DB.mark_astra_state(session_id, tid, "TOMADO", f"turno {t_id}"),
                )
                ok = not res.startswith("[Error")
                DB.complete_ticket(tid, result_text=res, error_text=None if ok else res[:400])
                DB.mark_astra_state(session_id, tid, "TERMINADO" if ok else "ERROR", res[:300])
            except Exception as exc:
                err = f"{type(exc).__name__}: {exc}"
                DB.complete_ticket(tid, error_text=err)
                DB.mark_astra_state(session_id, tid, "ERROR", err)
            finally:
                _schedule_session_queue_drain(platform, session_id)

    threading.Thread(target=_drain, name=f"guardian-qdrain-{session_id[:8]}", daemon=True).start()


def hablar_con_chat(
    target: str,
    prompt: str,
    *,
    platform: str = "auto",
    cwd: str | None = None,
    timeout_s: float | None = None,
    origen_id: str | None = None,
    forzar: bool = False,
) -> str:
    info = detectar_plataforma_chat(target, platform=platform)
    if not info:
        return f"[Error talk_to_chat] No se encontró ningún chat o agente para {target!r} (platform={platform!r})."
    plat, cid = info["platform"], info["id"]
    if origen_id and _norm(origen_id) == _norm(cid):
        return json.dumps({"estado": "ERROR", "error": "AUTO_DESTINO", "como": "un chat no puede escribirse a sí mismo"}, ensure_ascii=False)
    if not es_astra(info) and not forzar:
        busy, ev = chat_en_turno(info)
        if busy:
            return json.dumps({"estado": "CHAT_EN_TURNO", "evidencia": ev, "como": "usa force=True o guardian_dispatch(enqueue=True)"}, ensure_ascii=False)

    eff_cwd = cwd or (info.get("cwd") if info.get("cwd") and os.path.isdir(info["cwd"]) else None)
    if plat == "antigravity":
        return consultar_antigravity(prompt, conversation=cid, cwd=eff_cwd, timeout_s=timeout_s)
    if plat == "codex":
        return consultar_gpt(prompt, resume=cid, cwd=eff_cwd, timeout_s=timeout_s)
    if plat == "claude":
        return consultar_claude(prompt, resume=cid, cwd=eff_cwd, timeout_s=timeout_s)
    if plat == "grok":
        return consultar_grok(prompt, target=cid)
    if plat == "cursor":
        return consultar_cursor(prompt, resume=cid, workspace=eff_cwd, timeout_s=timeout_s)
    return f"[Error talk_to_chat] Plataforma desconocida: {plat}"


# =============================================================================
# 7. CUOTAS EN VIVO, SMART ROUTER, GIT WORKTREES Y SWARM BATCH (Mejoras #16-#18)
# =============================================================================
def _http_json(url: str, method: str = "GET", timeout: float = 3.5) -> dict[str, Any] | None:
    req = urllib.request.Request(url, method=method, headers={"Accept": "application/json"})
    if method == "POST":
        req.data = b"{}"
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def consultar_cuotas(refresh: bool = False, formato: str = "markdown") -> str:
    payload = None
    fuente = "Watch Tower (:4317)"
    if refresh:
        _http_json(f"{COLLECTOR_BASE_URL}/api/refresh", method="POST", timeout=5.0)
        payload = _http_json(f"{WATCHTOWER_QUOTAS_URL}/refresh", method="POST", timeout=5.0)
    if not payload or not isinstance(payload.get("items"), list):
        payload = _http_json(WATCHTOWER_QUOTAS_URL, timeout=2.5)
    if not payload or not isinstance(payload.get("items"), list):
        fuente = "Collector Daemon (:7420)"
        payload = _http_json(f"{COLLECTOR_BASE_URL}/api/widgets", timeout=2.5)
        if (not payload or not isinstance(payload.get("items"), list)) and COLLECTOR_SCRIPT.is_file():
            with contextlib.suppress(Exception):
                subprocess.Popen(
                    [resolve_cli_exe("node"), str(COLLECTOR_SCRIPT)],
                    cwd=str(COLLECTOR_SCRIPT.parent.parent),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=CREATE_NO_WINDOW,
                )
                for _ in range(5):
                    time.sleep(0.4)
                    payload = _http_json(f"{COLLECTOR_BASE_URL}/api/widgets", timeout=2.0)
                    if payload and isinstance(payload.get("items"), list):
                        break

    if not payload or not isinstance(payload.get("items"), list):
        return json.dumps({"ok": False, "error": "No se pudo conectar con Watch Tower (:4317) ni Collector (:7420)."}, ensure_ascii=False)

    norm_items = []
    for it in payload["items"]:
        used = int(round(float(it.get("pct") or 0)))
        rem = max(0, 100 - used)
        w5 = int(round(float(it.get("window5hPct") or 0)))
        w7 = int(round(float(it.get("window7dPct") if it.get("window7dPct") is not None else used)))
        if it.get("id") == "grokbot":
            sem, score = "ACTIVO (FLOTA ILIMITADA)", 96
        elif used >= 95 or w5 >= 95:
            sem, score = "CUOTA CRITICA / AGOTADA", max(0, 100 - max(used, w5))
        elif used >= 70:
            sem, score = "USO ALTO", rem
        else:
            sem, score = "ALTA DISPONIBILIDAD", rem
        norm_items.append({
            "id": it.get("id", ""),
            "name": it.get("name", ""),
            "plan": it.get("planBadge", ""),
            "used_percent": used,
            "remaining_percent": rem,
            "window_7d_used_percent": w7,
            "window_7d_label": it.get("window7dLabel", ""),
            "window_5h_used_percent": w5,
            "window_5h_label": it.get("window5hLabel", ""),
            "status_label": it.get("pctLabel", ""),
            "today_tokens": it.get("todayTokens", "0"),
            "week_tokens": it.get("weekTokens", "0"),
            "top_model": it.get("topModel", ""),
            "semaforo": sem,
            "priority_score": score,
        })

    ranking = sorted(norm_items, key=lambda x: x["priority_score"], reverse=True)
    res = {
        "ok": True,
        "source": fuente,
        "updated_at": payload.get("updatedAt", utc_now_iso()),
        "recommended_order": [
            {"rank": i + 1, "id": r["id"], "name": r["name"], "remaining_percent": r["remaining_percent"], "semaforo": r["semaforo"]}
            for i, r in enumerate(ranking)
        ],
        "quotas": norm_items,
    }
    if (formato or "").lower() == "json":
        return json.dumps(res, ensure_ascii=False, indent=2)
    lines = [
        f"# CUOTAS EN TIEMPO REAL ({fuente} · {res['updated_at']})",
        *[f"{r['rank']}. **{r['name']}** (`{r['id']}`) — {r['semaforo']} ({r['remaining_percent']}% libre)" for r in res["recommended_order"]],
    ]
    return "\n".join(lines)


def pick_best_platform_by_quota(role_hint: str = "constructor") -> str:
    """Elige el motor óptimo combinando afinidad por rol y cuota 5h/7d disponible (Mejora #16)."""
    role_prefs = {
        "constructor": ["claude", "codex", "antigravity", "cursor"],
        "auditor": ["codex", "claude", "antigravity", "cursor"],
        "qa": ["grok", "codex", "claude"],
    }
    prefs = role_prefs.get(role_hint.lower(), ["claude", "codex", "antigravity", "grok"])
    scores: dict[str, int] = {"claude": 80, "codex": 80, "antigravity": 80, "cursor": 75, "grok": 90}
    with contextlib.suppress(Exception):
        q = json.loads(consultar_cuotas(refresh=False, formato="json"))
        if q.get("ok"):
            id_map = {"claude-code": "claude", "claude": "claude", "codex": "codex", "antigravity": "antigravity", "cursor": "cursor", "grokbot": "grok"}
            for item in q.get("quotas", []):
                mapped = id_map.get(str(item.get("id") or "").lower())
                if mapped:
                    scores[mapped] = int(item.get("priority_score", 50))
    available = [p for p in prefs if scores.get(p, 50) > 10]
    if not available:
        return prefs[0]
    return max(available, key=lambda p: scores.get(p, 50) + (15 if p == prefs[0] else 0))


class WorktreeManager:
    """Ciclo de vida automatizado y seguro de Git Worktrees efímeros + NTFS Junction de node_modules (Mejora #18)."""

    @classmethod
    def _wt_cfg(cls) -> dict[str, str]:
        return dict(CFG.get().get("worktrees") or {})

    @classmethod
    def create_ephemeral(cls, repo_root: str, tag: str) -> tuple[str, str]:
        wcfg = cls._wt_cfg()
        wt_root = Path(wcfg.get("root") or (RUNS_DIR / "worktrees"))
        wt_root.mkdir(parents=True, exist_ok=True)
        safe_tag = re.sub(r"[^A-Za-z0-9_-]", "-", tag)[:36]
        branch = f"guardian/{safe_tag}-{uuid.uuid4().hex[:6]}"
        wt_path = wt_root / f"g-{safe_tag}-{uuid.uuid4().hex[:6]}"
        subprocess.run(
            ["git", "-C", repo_root, "worktree", "add", "-b", branch, str(wt_path)],
            check=True,
            capture_output=True,
            creationflags=CREATE_NO_WINDOW,
            timeout=60,
        )
        master_nm = wcfg.get("master_node_modules")
        sub_rel = wcfg.get("subproject_rel") or ""
        if master_nm and Path(master_nm).is_dir():
            sub_dir = (wt_path / sub_rel) if sub_rel else wt_path
            if sub_dir.is_dir():
                nm_link = sub_dir / "node_modules"
                if not nm_link.exists():
                    subprocess.run(
                        ["cmd.exe", "/d", "/c", "mklink", "/J", str(nm_link), str(master_nm)],
                        check=False,
                        capture_output=True,
                        creationflags=CREATE_NO_WINDOW,
                        timeout=15,
                    )
        return str(wt_path), branch

    @classmethod
    def remove_ephemeral(cls, repo_root: str, wt_path: str, branch: str | None = None) -> None:
        wcfg = cls._wt_cfg()
        sub_rel = wcfg.get("subproject_rel") or ""
        p = Path(wt_path)
        # Paso A Crítico: Desacoplar NTFS Junctions de node_modules con `rmdir` (jamás borrado recursivo sobre el maestro)
        nm_targets = [p / "node_modules"]
        if sub_rel:
            nm_targets.append(p / sub_rel / "node_modules")
        for nm in nm_targets:
            if nm.exists():
                subprocess.run(
                    ["cmd.exe", "/d", "/c", "rmdir", str(nm)],
                    check=False,
                    capture_output=True,
                    creationflags=CREATE_NO_WINDOW,
                    timeout=15,
                )
        # Paso B: Borrar cachés locales
        cache_targets = [p / ".next"]
        if sub_rel:
            cache_targets.append(p / sub_rel / ".next")
        for cache_sub in cache_targets:
            if cache_sub.is_dir():
                shutil.rmtree(cache_sub, ignore_errors=True)
        # Paso C: Remover worktree y podar
        subprocess.run(["git", "-C", repo_root, "worktree", "remove", "--force", str(p)], check=False, capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=45)
        subprocess.run(["git", "-C", repo_root, "worktree", "prune"], check=False, capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=20)
        if branch:
            subprocess.run(["git", "-C", repo_root, "branch", "-D", branch], check=False, capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=15)


def swarm_dispatch(
    tasks: list[dict[str, Any]],
    *,
    max_concurrency: int = 8,
    timeout_s: float = 1800.0,
    repo_root: str | None = None,
) -> str:
    """Despacha un escuadrón paralelo multi-IA en una sola llamada (Mejora #17),
    con aislamiento opcional de worktrees y verificación determinista `criterio_entrega`."""
    if not tasks:
        return json.dumps({"ok": False, "error": "lista de tareas vacía"}, ensure_ascii=False)
    eff_repo = repo_root or str((CFG.get().get("worktrees") or {}).get("repo_root") or CFG.get().get("default_cwd") or Path.home())

    workers = max(1, min(int(max_concurrency), 24))
    t0 = time.monotonic()

    def _run_one(idx: int, spec: dict[str, Any]) -> dict[str, Any]:
        task_name = str(spec.get("name") or f"task-{idx + 1}")
        plat = str(spec.get("platform") or "auto").lower()
        role_hint = str(spec.get("role_hint") or "constructor")
        if plat == "auto":
            plat = pick_best_platform_by_quota(role_hint)
        prompt = str(spec.get("prompt") or "")
        target = spec.get("target")
        isolate = bool(spec.get("isolate_worktree", False))
        cleanup_wt = bool(spec.get("cleanup_worktree", False))
        cwd = spec.get("cwd")
        wt_created: tuple[str, str] | None = None
        start_ts = time.time()

        try:
            if isolate:
                wt_dir, br = WorktreeManager.create_ephemeral(eff_repo, task_name)
                wt_created = (wt_dir, br)
                cwd = wt_dir

            if plat == "claude":
                out = consultar_claude(prompt, resume=target, cwd=cwd, timeout_s=timeout_s)
            elif plat in ("codex", "gpt"):
                out = consultar_gpt(prompt, resume=target, cwd=cwd, timeout_s=timeout_s)
            elif plat == "antigravity":
                out = consultar_antigravity(prompt, conversation=target, cwd=cwd, timeout_s=timeout_s)
            elif plat == "cursor":
                out = consultar_cursor(prompt, resume=target, workspace=cwd, mode=spec.get("mode", "ask"), timeout_s=timeout_s)
            elif plat == "grok":
                out = consultar_grok(prompt, target=str(target or "Capataz"))
            else:
                out = f"[Error swarm] plataforma desconocida: {plat}"

            deliverable_check = None
            entregable = spec.get("deliverable")
            if isinstance(entregable, dict) and entregable.get("path"):
                falta = falla_entregable(
                    str(entregable["path"]),
                    min_bytes=int(entregable.get("min_bytes", 1)),
                    centinela=entregable.get("sentinel"),
                    inicio=start_ts - 1.0,
                )
                deliverable_check = {"ok": falta is None, "issue": falta}

            ok = not out.startswith(("[Error", "[Guardián] bloqueado")) and (deliverable_check is None or deliverable_check["ok"])
            res: dict[str, Any] = {
                "name": task_name,
                "platform": plat,
                "ok": ok,
                "duration_s": round(time.time() - start_ts, 2),
                "output": out,
            }
            if wt_created:
                res["worktree"] = wt_created[0]
                res["branch"] = wt_created[1]
            if deliverable_check is not None:
                res["deliverable"] = deliverable_check
            return res
        except Exception as exc:
            return {"name": task_name, "platform": plat, "ok": False, "error": f"{type(exc).__name__}: {exc}"}
        finally:
            if wt_created and cleanup_wt:
                with contextlib.suppress(Exception):
                    WorktreeManager.remove_ephemeral(eff_repo, wt_created[0], wt_created[1])

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="guardian-swarm") as pool:
        futs = [pool.submit(_run_one, i, sp) for i, sp in enumerate(tasks)]
        for f in futs:
            results.append(f.result())

    ok_count = sum(1 for r in results if r.get("ok"))
    return json.dumps(
        {
            "ok": ok_count == len(results),
            "total": len(results),
            "succeeded": ok_count,
            "failed": len(results) - ok_count,
            "elapsed_s": round(time.monotonic() - t0, 2),
            "results": results,
        },
        indent=2,
        ensure_ascii=False,
    )
