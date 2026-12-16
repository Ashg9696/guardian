"""Configuración unificada, recarga en caliente, higiene de entorno Least-Privilege,
canonización de rutas NTFS Junction / Symlink y redacción universal de secretos.

Implementa Mejoras #4, #6, #14, #29 y #30.
"""
from __future__ import annotations

import copy
import json
import os
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

GUARDIAN_ROOT = Path(__file__).resolve().parent.parent
STATE_DIR = Path(os.environ.get("GUARDIAN_STATE_DIR") or (GUARDIAN_ROOT / "state"))
LOGS_DIR = Path(os.environ.get("GUARDIAN_LOGS_DIR") or (GUARDIAN_ROOT / "logs"))
RUNS_DIR = Path(os.environ.get("GUARDIAN_RUNS_DIR") or (GUARDIAN_ROOT / "runs"))
CONFIG_PATH = Path(os.environ.get("GUARDIAN_CONFIG_PATH") or (GUARDIAN_ROOT / "guardian.json"))
ENV_PATH = GUARDIAN_ROOT / ".env"

PIPE_NAME = os.environ.get("GUARDIAN_PIPE_NAME") or r"\\.\pipe\guardian-bus"
SINGLETON_MUTEX_NAME = os.environ.get("GUARDIAN_MUTEX_NAME") or r"Local\GuardianDaemonSingleton_v1"

ROLES_VALIDOS = ("READONLY_AUDITOR", "WORKTREE_CONSTRUCTOR", "FULLSTACK_RELEASE", "HOST_ADMIN")


def _default_trusted_binaries() -> list[str]:
    home = Path.home()
    local = Path(os.environ.get("LOCALAPPDATA") or (home / "AppData" / "Local"))
    appdata = Path(os.environ.get("APPDATA") or (home / "AppData" / "Roaming"))
    return [
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\Windows\System32",
        r"C:\nvm4w",
        str(local / "agy"),
        str(local / "Programs" / "Antigravity"),
        str(local / "Programs" / "Python"),
        str(local / "cursor-agent"),
        str(appdata / "npm"),
        str(GUARDIAN_ROOT / ".venv"),
    ]


DEFAULT_CONFIG: dict[str, Any] = {
    "version": 1,
    "mode": "actuar",
    "pipe_name": PIPE_NAME,
    "max_trace_depth": 12,
    "default_role": "FULLSTACK_RELEASE",
    "default_cwd": str(Path.home()),
    "allowed_roots": [
        str(Path.home()),
        str(GUARDIAN_ROOT.parent),
    ],
    "trusted_binary_roots": _default_trusted_binaries(),
    "legacy_paths": {},
    "seeded_coordinators": [],
    "default_astra": {
        "name": "Astra",
        "thread_id": "",
        "aliases": ["astra", "principal"],
        "default_project": "default",
        "coordinator_inbox": "coordinator",
    },
    "default_grok_target": {
        "name": "default",
        "id": "",
    },
    "grok_bots_catalog": [],
    "worktrees": {
        "root": str(GUARDIAN_ROOT / "worktrees"),
        "repo_root": "",
        "master_node_modules": "",
        "subproject_rel": "",
    },
    "chronos": {
        "python": str(Path.home() / ".chronos-custody" / "host" / "python" / "python.exe"),
        "app": str(Path.home() / ".chronos-custody" / "host" / "app"),
    },
    "concurrency": {
        "elastic": True,
        "commit_ceiling_pct": 78.0,
        "min_free_commit_gb": 16.0,
        "backpressure_wait_s": 45.0,
        "base_lanes": {
            "codex": 6,
            "claude": 6,
            "antigravity": 6,
            "cursor": 4,
            "grok": 16,
        },
        "max_lanes": {
            "codex": 16,
            "claude": 16,
            "antigravity": 14,
            "cursor": 10,
            "grok": 32,
        },
    },
    "watchdog": {
        "enabled": True,
        "reconcile_interval_s": 60,
        "event_debounce_ms": 120,
        "fast_wakeup_post_exit_s": 10,
        "wakeup_backoff_s": [30, 180, 600],
        "wakeup_max": 3,
        "max_task_age_s": 86400,
        "cabal_threads": 6,
    },
    "shield": {
        "enabled": True,
        "fast_interval_s": 60,
        "deep_interval_s": 1800,
        "switches": {
            "kill_leaks": True,
            "kill_zombies": True,
            "reapply_power": False,
            "disable_broken_tasks": True,
        },
        "leaks": {
            "limits_gb": {
                "node.exe": 28.0,
                "chrome-headless-shell.exe": 10.0,
                "pytest.exe": 24.0,
                "python.exe": 28.0,
            },
            "commit_pct_ram": 90.0,
            "global_floor_gb": 6.0,
            "max_kills_in_window": 4,
            "kill_window_s": 600,
        },
        "zombies": [
            {"name": "rg.exe", "min_age_s": 240, "require_zero_delta": True},
            {"name": "chrome-headless-shell.exe", "min_age_s": 900, "require_zero_delta": True},
            {
                "name": "python.exe",
                "cmdline_contains": "fixture_server.py",
                "path_contains": "\\temp\\",
                "min_age_s": 1200,
                "require_zero_delta": True,
            },
        ],
        "protected_ports": [8791, 4317, 7420],
        "protected_tasks": ["Guardian-Daemon"],
    },
    "gc": {
        "ticket_ttl_hours": 72,
        "blob_ttl_hours": 48,
        "log_rotate_mb": 50,
        "interval_s": 1800,
    },
    "projects": {},
}

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{24,})\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\b(sbp_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{16,})\b"), "[REDACTED_JWT_OR_SBP]"),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9_\-\.=+/]{20,}"), r"\1[REDACTED_BEARER]"),
    (re.compile(r"(?i)((?:api[_-]?key|access[_-]?token|secret|password|gateway[_-]?token)\s*[:=]\s*[\"']?)([^\"'\s,;]{12,})"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(postgres(?:ql)?://[^:\s/]+:)([^@\s]+)(@)"), r"\1[REDACTED]\3"),
)

_BASE_ENV_ALLOWLIST = frozenset({
    "ALLUSERSPROFILE", "APPDATA", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)",
    "COMMONPROGRAMW6432", "COMPUTERNAME", "COMSPEC", "DRIVERDATA", "HOMEDRIVE",
    "HOMEPATH", "LOCALAPPDATA", "LOGONSERVER", "NUMBER_OF_PROCESSORS", "OS",
    "PATH", "PATHEXT", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL", "PROCESSOR_REVISION", "PROGRAMDATA", "PROGRAMFILES",
    "PROGRAMFILES(X86)", "PROGRAMW6432", "PSMODULEPATH", "PUBLIC", "SYSTEMDRIVE",
    "SYSTEMROOT", "TEMP", "TMP", "USERDOMAIN", "USERDOMAIN_ROAMINGPROFILE",
    "USERNAME", "USERPROFILE", "WINDIR", "WT_SESSION", "TERM", "COLORTERM",
    "LANG", "LC_ALL", "PYTHONIOENCODING", "PYTHONUTF8",
})

_PLATFORM_ENV_PREFIXES: dict[str, tuple[str, ...]] = {
    "claude": ("ANTHROPIC_", "CLAUDE_", "MCP_", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "NODE_"),
    "codex": ("OPENAI_", "CODEX_", "RUST_", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "NODE_"),
    "antigravity": ("ANTIGRAVITY_", "GEMINI_", "GOOGLE_", "AGY_", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"),
    "cursor": ("CURSOR_", "NODE_", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"),
    "grok": ("CURSOR_ACCESS_TOKEN", "GROK_BOT_", "AGENT_BUNDLE_", "NODE_", "HTTP_PROXY", "HTTPS_PROXY"),
    "powershell": ("GIT_", "NPM_", "NODE_", "VERCEL_", "SUPABASE_", "NEXT_", "PLAYWRIGHT_", "CI"),
}


def redact_secrets(text: str | None, max_len: int | None = None) -> str:
    """Oculta credenciales, JWTs, tokens Bearer y DSNs antes de persistir en logs o respuestas."""
    if not text:
        return ""
    out = str(text)
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    if max_len is not None and len(out) > max_len:
        out = out[: max_len - 24] + " ...[TRUNCATED]"
    return out


def canonical_path(path_value: str | Path) -> str:
    """Resuelve NTFS Junctions, symlinks, variables de entorno y '..' hacia la ruta física real."""
    expanded = os.path.expandvars(os.path.expanduser(str(path_value).strip().strip('"')))
    try:
        real = os.path.realpath(expanded)
    except OSError:
        real = os.path.abspath(expanded)
    if real.startswith("\\\\?\\"):
        real = real[4:]
    return os.path.normpath(real)


def is_path_within(target: str | Path, roots: list[str] | tuple[str, ...]) -> bool:
    """Verifica con rutas físicas reales (anti-bypass de Junctions y '..') si target cae dentro de roots."""
    c_target = os.path.normcase(canonical_path(target)).rstrip("\\/")
    for r in roots:
        if not r:
            continue
        c_root = os.path.normcase(canonical_path(r)).rstrip("\\/")
        if c_target == c_root or c_target.startswith(c_root + os.sep):
            return True
    return False


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _parse_dotenv(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    result: dict[str, str] = {}
    try:
        for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            key, sep, val = line.partition("=")
            key = key.strip()
            if not sep or not key:
                continue
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            elif " #" in val:
                val = val.split(" #", 1)[0].rstrip()
            if val:
                result[key] = val
    except OSError:
        return {}
    return result


@dataclass
class ConfigManager:
    """Gestor transaccional de configuración con hot-reload atómico por mtime_ns."""

    config_path: Path = CONFIG_PATH
    env_path: Path = ENV_PATH
    _lock: threading.RLock = field(default_factory=threading.RLock)
    _cfg_mtime_ns: int | None = None
    _env_mtime_ns: int | None = None
    _legacy_env_mtime_ns: int | None = None
    _data: dict[str, Any] = field(default_factory=lambda: copy.deepcopy(DEFAULT_CONFIG))
    _env: dict[str, str] = field(default_factory=dict)
    _reload_count: int = 0
    _last_error: str | None = None

    def ensure_initialized(self) -> dict[str, Any]:
        for d in (STATE_DIR, LOGS_DIR, RUNS_DIR):
            d.mkdir(parents=True, exist_ok=True)
        with self._lock:
            if not self.config_path.is_file():
                tmp = self.config_path.with_suffix(".json.tmp")
                tmp.write_text(json.dumps(DEFAULT_CONFIG, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                os.replace(tmp, self.config_path)
            return self.get()

    def get(self) -> dict[str, Any]:
        try:
            st = self.config_path.stat().st_mtime_ns
        except OSError:
            st = None
        with self._lock:
            if st is not None and st != self._cfg_mtime_ns:
                try:
                    loaded = json.loads(self.config_path.read_text(encoding="utf-8-sig"))
                    if not isinstance(loaded, dict):
                        raise ValueError("guardian.json debe ser un objeto JSON")
                    role = loaded.get("default_role", "FULLSTACK_RELEASE")
                    if role not in ROLES_VALIDOS:
                        raise ValueError(f"default_role inválido: {role}")
                    self._data = _deep_merge(DEFAULT_CONFIG, loaded)
                    self._cfg_mtime_ns = st
                    self._reload_count += 1
                    self._last_error = None
                except Exception as exc:
                    self._last_error = f"{type(exc).__name__}: {exc}"
                    self._cfg_mtime_ns = st
            return copy.deepcopy(self._data)

    def legacy_path(self, key: str) -> Path | None:
        raw = (self.get().get("legacy_paths") or {}).get(key)
        return Path(raw) if isinstance(raw, str) and raw.strip() else None

    def get_env(self) -> dict[str, str]:
        leg_bridge = self.legacy_path("bridge_dir")
        legacy_env_file = (leg_bridge / ".env") if leg_bridge else None
        try:
            m_local = self.env_path.stat().st_mtime_ns if self.env_path.is_file() else None
        except OSError:
            m_local = None
        try:
            m_leg = legacy_env_file.stat().st_mtime_ns if (legacy_env_file and legacy_env_file.is_file()) else None
        except OSError:
            m_leg = None

        with self._lock:
            if m_local != self._env_mtime_ns or m_leg != self._legacy_env_mtime_ns:
                merged: dict[str, str] = {}
                if m_leg is not None and legacy_env_file is not None:
                    merged.update(_parse_dotenv(legacy_env_file))
                if m_local is not None:
                    merged.update(_parse_dotenv(self.env_path))
                self._env = merged
                self._env_mtime_ns = m_local
                self._legacy_env_mtime_ns = m_leg
            return dict(self._env)

    def env_val(self, key: str, default: str | None = None) -> str | None:
        env_map = self.get_env()
        if key in env_map and env_map[key].strip():
            return env_map[key].strip()
        os_val = os.environ.get(key)
        if os_val is not None and os_val.strip():
            return os_val.strip()
        return default

    def build_child_env(
        self,
        platform: str,
        trace_chain: str = "",
        hop_count: int = 0,
        non_interactive: bool = True,
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        plat = platform.lower().strip()
        prefixes = _PLATFORM_ENV_PREFIXES.get(plat, ())
        source_env = dict(os.environ)
        source_env.update(self.get_env())

        clean_env: dict[str, str] = {}
        for k, v in source_env.items():
            if not v:
                continue
            k_up = k.upper()
            if k_up in _BASE_ENV_ALLOWLIST or any(k_up.startswith(pref) for pref in prefixes):
                clean_env[k] = str(v)

        if non_interactive:
            clean_env.setdefault("CI", "1")
            clean_env.setdefault("GIT_TERMINAL_PROMPT", "0")
            clean_env.setdefault("NPM_CONFIG_YES", "true")
            clean_env.setdefault("PYTHONUNBUFFERED", "1")
            clean_env.setdefault("PYTHONIOENCODING", "utf-8")

        if trace_chain:
            clean_env["GUARDIAN_TRACE"] = trace_chain
        clean_env["PUENTE_HOP"] = str(hop_count)

        if extra:
            for ek, ev in extra.items():
                if ev is not None:
                    clean_env[str(ek)] = str(ev)
        return clean_env

    def health_meta(self) -> dict[str, Any]:
        with self._lock:
            return {
                "config_path": str(self.config_path),
                "reloads": self._reload_count,
                "last_error": self._last_error,
                "mode": self._data.get("mode", "actuar"),
            }


CFG = ConfigManager()
