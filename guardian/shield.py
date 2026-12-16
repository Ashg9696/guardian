"""Escudo de Host Windows 2.0 Integrado en GUARDIÁN (`guardian.shield`).

Mejoras clave frente al escudo heredado:
  - Inmunidad verificada en Kernel: consulta `(PID, CreationTime_100ns)` en `guardian.db` y rutas físicas
    reales del binario vía `QueryFullProcessImageNameW` (JAMÁS subcadenas falsificables en `cmdline`).
  - Detección real de zombis/deadlocks por deltas de ventana (`Δcpu_100ns == 0` y `Δio_bytes == 0`).
  - Terminación segura anti-reciclaje de PID (`terminate_verified_process`).
  - Guardia profunda de tareas programadas rotas (`0x8007010B`) y eventos críticos del sistema.

Implementa Mejoras #24, #25 y #28.
"""
from __future__ import annotations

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

import psutil

from .config import CFG, LOGS_DIR, is_path_within, redact_secrets
from .db import DB
from .router import get_host_commit_metrics
from .win32_kernel import CREATE_NO_WINDOW, get_process_identity, terminate_verified_process

logger = logging.getLogger("guardian.shield")
GB = 1024 ** 3

_SYSTEM_FAST_SKIP = frozenset({
    "system idle process", "system", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe",
    "svchost.exe", "fontdrvhost.exe", "wudfhost.exe", "dwm.exe", "memcompression",
    "spoolsv.exe", "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe",
    "wmiprvse.exe", "explorer.exe",
})

_CORE_IDE_EXES = frozenset({
    "claude.exe", "codex.exe", "agy.exe", "cursor.exe", "code.exe", "vmmem", "vmmemwsl",
})


@dataclass
class ShieldFinding:
    code: str
    action: str  # "KILL" | "ALERT" | "DISABLE_TASK"
    pid: int | None
    create_time_100ns: int
    name: str
    private_gb: float
    age_s: float
    image_path: str
    cmdline_redacted: str
    reason: str
    executed: bool = False
    outcome: str = ""


class HostShield:
    """Motor determinista de protección de memoria, procesos zombis y salud del host Windows."""

    def __init__(self) -> None:
        self._stop_ev = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.RLock()
        # Mapa (pid, create_time_100ns) -> (cpu_100ns, io_transfer_bytes, ts_monotonic)
        self._prev_counters: dict[tuple[int, int], tuple[int, int, float]] = {}
        self._recent_kills: list[float] = []
        self._high_commit_streak: int = 0
        self._last_deep_run: float = 0.0
        self._last_summary: dict[str, Any] = {
            "enabled": True,
            "last_run_utc": None,
            "commit_gb": 0.0,
            "ram_gb": 128.0,
            "commit_pct": 0.0,
            "process_count": 0,
            "findings_count": 0,
            "recent_kills": 0,
        }

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_ev.clear()
        self._thread = threading.Thread(target=self._loop, name="guardian-shield", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_ev.set()
        if self._thread is not None:
            self._thread.join(timeout=4.0)
            self._thread = None

    def status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._last_summary)

    def _is_protected_process(
        self,
        *,
        pid: int,
        name_low: str,
        create_time_100ns: int,
        image_path: str,
        ports: set[int],
        trusted_roots: list[str],
        protected_ports: set[int],
    ) -> tuple[bool, str]:
        """Inmunidad estricta en Kernel (Mejora #28): jamás confía en subcadenas libres de cmdline."""
        if pid <= 4 or pid == os.getpid() or name_low in _SYSTEM_FAST_SKIP:
            return True, "system_or_guardian_self"
        if ports & protected_ports:
            return True, f"protected_port:{sorted(ports & protected_ports)[0]}"
        if create_time_100ns and DB.is_kernel_protected_process(pid, create_time_100ns):
            return True, "guardian_managed_agent"
        if name_low in _CORE_IDE_EXES and image_path and is_path_within(image_path, trusted_roots):
            return True, "verified_ide_binary"
        return False, ""

    def run_cycle(self, dry_run: bool = False) -> dict[str, Any]:
        """Ejecuta una pasada completa de inspección (y remediación si no es dry_run y mode=='actuar')."""
        full_cfg = CFG.get()
        sh_cfg = full_cfg.get("shield", {})
        act_allowed = (not dry_run) and (full_cfg.get("mode", "actuar") == "actuar") and bool(sh_cfg.get("enabled", True))
        switches = sh_cfg.get("switches", {})
        leaks_cfg = sh_cfg.get("leaks", {})
        limits_gb = {str(k).lower(): float(v) for k, v in (leaks_cfg.get("limits_gb") or {}).items()}
        zombie_rules = sh_cfg.get("zombies") or []
        zombie_names = {str(z.get("name", "")).lower() for z in zombie_rules if z.get("name")}
        trusted_roots = full_cfg.get("trusted_binary_roots", [])
        protected_ports = {int(p) for p in (sh_cfg.get("protected_ports") or [])}

        now_wall = time.time()
        now_mono = time.monotonic()
        commit_gb, ram_gb, commit_pct = get_host_commit_metrics()
        floor_bytes = int(float(leaks_cfg.get("global_floor_gb", 6.0)) * GB)

        # Limpiar ventana de muertes recientes
        kill_win_s = float(leaks_cfg.get("kill_window_s", 600))
        max_kills = int(leaks_cfg.get("max_kills_in_window", 4))
        with self._lock:
            self._recent_kills = [ts for ts in self._recent_kills if (now_mono - ts) <= kill_win_s]

        findings: list[ShieldFinding] = []
        next_counters: dict[tuple[int, int], tuple[int, int, float]] = {}
        proc_count = 0
        top_unprotected_candidate: tuple[float, ShieldFinding] | None = None

        for p in psutil.process_iter(["pid", "name"]):
            try:
                pid = int(p.info.get("pid") or 0)
                name = str(p.info.get("name") or "")
                name_low = name.lower()
                if pid <= 0:
                    continue
                proc_count += 1
                if not name_low or name_low in _SYSTEM_FAST_SKIP:
                    continue

                with p.oneshot():
                    mem = p.memory_info()
                    priv_bytes = int(getattr(mem, "private", None) or getattr(mem, "vms", 0) or 0)

                is_interesting = (priv_bytes >= floor_bytes) or (name_low in limits_gb) or (name_low in zombie_names)
                if not is_interesting:
                    continue

                ident = get_process_identity(pid)
                if not ident.alive:
                    continue
                key = (pid, ident.create_time_100ns)
                next_counters[key] = (ident.cpu_100ns, ident.io_transfer_bytes, now_mono)

                prev_c = self._prev_counters.get(key)
                delta_cpu = (ident.cpu_100ns - prev_c[0]) if prev_c else -1
                delta_io = (ident.io_transfer_bytes - prev_c[1]) if prev_c else -1

                age_s = max(0.0, now_wall - ident.create_epoch_s) if ident.create_epoch_s else 0.0
                priv_gb = round(priv_bytes / GB, 3)

                ports: set[int] = set()
                if priv_bytes >= floor_bytes:
                    with contextlib.suppress(Exception):
                        ports = {int(c.laddr.port) for c in p.net_connections(kind="inet") if c.laddr and getattr(c.laddr, "port", None)}

                protected, _ = self._is_protected_process(
                    pid=pid,
                    name_low=name_low,
                    create_time_100ns=ident.create_time_100ns,
                    image_path=ident.image_path,
                    ports=ports,
                    trusted_roots=trusted_roots,
                    protected_ports=protected_ports,
                )
                if protected:
                    continue

                cmdline_str = ""
                with contextlib.suppress(Exception):
                    cmdline_str = " ".join(p.cmdline() or [])
                cmd_red = redact_secrets(cmdline_str, 400)

                # Regla A: Fuga individual por límite de GB
                indiv_lim = limits_gb.get(name_low)
                if indiv_lim and priv_gb >= indiv_lim:
                    findings.append(
                        ShieldFinding(
                            code="FUGA_MEMORIA",
                            action="KILL",
                            pid=pid,
                            create_time_100ns=ident.create_time_100ns,
                            name=name,
                            private_gb=priv_gb,
                            age_s=round(age_s, 1),
                            image_path=ident.image_path,
                            cmdline_redacted=cmd_red,
                            reason=f"{name} (PID {pid}) consume {priv_gb:.2f} GB >= límite {indiv_lim:g} GB",
                        )
                    )
                    continue

                # Candidato para presión global sostenida de commit
                if priv_bytes >= floor_bytes:
                    cand_f = ShieldFinding(
                        code="FUGA_MEMORIA",
                        action="KILL",
                        pid=pid,
                        create_time_100ns=ident.create_time_100ns,
                        name=name,
                        private_gb=priv_gb,
                        age_s=round(age_s, 1),
                        image_path=ident.image_path,
                        cmdline_redacted=cmd_red,
                        reason=f"Mayor consumidor no protegido ({priv_gb:.2f} GB) bajo commit global crítico ({commit_pct:.1f}%)",
                    )
                    if top_unprotected_candidate is None or priv_gb > top_unprotected_candidate[0]:
                        top_unprotected_candidate = (priv_gb, cand_f)

                # Regla B: Zombis huérfanos estancados (ΔCPU == 0 y ΔIO == 0 entre muestras)
                for z_rule in zombie_rules:
                    if str(z_rule.get("name", "")).lower() != name_low:
                        continue
                    min_age = float(z_rule.get("min_age_s", 300))
                    if age_s < min_age:
                        continue
                    req_cmd = str(z_rule.get("cmdline_contains") or "").lower()
                    if req_cmd and req_cmd not in cmdline_str.lower():
                        continue
                    req_path = str(z_rule.get("path_contains") or "").lower()
                    if req_path and req_path not in (ident.image_path + " " + cmdline_str).lower():
                        continue
                    if z_rule.get("require_zero_delta", True):
                        # Exige al menos una lectura previa para confirmar estancamiento real Δ==0
                        if prev_c is None or delta_cpu > 0 or delta_io > 0:
                            continue
                    # Verificar además que su padre original murió (proceso huérfano real)
                    ppid_alive = False
                    with contextlib.suppress(Exception):
                        ppid = p.ppid()
                        if ppid > 4:
                            ppid_alive = get_process_identity(ppid).alive
                    if ppid_alive and name_low != "rg.exe":
                        continue
                    findings.append(
                        ShieldFinding(
                            code="ZOMBI",
                            action="KILL",
                            pid=pid,
                            create_time_100ns=ident.create_time_100ns,
                            name=name,
                            private_gb=priv_gb,
                            age_s=round(age_s, 1),
                            image_path=ident.image_path,
                            cmdline_redacted=cmd_red,
                            reason=f"Proceso huérfano estancado ({int(age_s)}s, ΔCPU=0, ΔIO=0)",
                        )
                    )
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            except Exception:
                continue

        with self._lock:
            self._prev_counters = next_counters

        # Evaluar commit global sostenido (2 lecturas seguidas >= commit_pct_ram)
        commit_thresh = float(leaks_cfg.get("commit_pct_ram", 90.0))
        if commit_pct >= commit_thresh:
            self._high_commit_streak += 1
            if self._high_commit_streak >= 2:
                if top_unprotected_candidate and not any(f.code == "FUGA_MEMORIA" for f in findings):
                    findings.append(top_unprotected_candidate[1])
                else:
                    findings.append(
                        ShieldFinding(
                            code="COMMIT_ALTO",
                            action="ALERT",
                            pid=None,
                            create_time_100ns=0,
                            name="host",
                            private_gb=commit_gb,
                            age_s=0.0,
                            image_path="",
                            cmdline_redacted="",
                            reason=f"Commit global {commit_gb:.1f}/{ram_gb:.1f} GB ({commit_pct:.1f}%) sostenido sin candidato matable",
                        )
                    )
        else:
            self._high_commit_streak = 0
            DB.resolve_alert("host", "escudo-host", "COMMIT_ALTO", f"commit bajó a {commit_pct:.1f}%")

        # Ejecutar acciones permitidas respetando freno de muertes por ventana
        for f in findings:
            if f.action == "KILL" and f.pid:
                want_kill = (
                    (f.code == "FUGA_MEMORIA" and switches.get("kill_leaks", False))
                    or (f.code == "ZOMBI" and switches.get("kill_zombies", False))
                )
                if act_allowed and want_kill:
                    with self._lock:
                        can_kill = len(self._recent_kills) < max_kills
                    if not can_kill:
                        f.outcome = "shield_throttled_max_kills"
                        DB.open_alert("host", "escudo-host", "ESCUDO_FRENADO", f"Tope de {max_kills} muertes alcanzado en {int(kill_win_s)}s")
                    else:
                        ok_k, why_k = terminate_verified_process(f.pid, f.create_time_100ns, kill_tree=True)
                        f.executed = ok_k
                        f.outcome = why_k
                        if ok_k:
                            with self._lock:
                                self._recent_kills.append(now_mono)
                        DB.append_audit("shield", f"kill:{f.code}", f"{f.name}:{f.pid}", f"{why_k} | {f.reason}")
                else:
                    f.outcome = "observe_only"
            DB.open_alert("host", f"pid:{f.pid}" if f.pid else "escudo-host", f.code, f.reason)

        # Guardia profunda periódica (tareas programadas rotas 0x8007010B)
        deep_s = float(sh_cfg.get("deep_interval_s", 1800))
        if not dry_run and (now_mono - self._last_deep_run) >= deep_s:
            self._last_deep_run = now_mono
            self._run_deep_task_check(sh_cfg, act_allowed and bool(switches.get("disable_broken_tasks", False)))

        # Persistir evidencia forense si hubo hallazgos
        if findings and not dry_run:
            LOGS_DIR.mkdir(parents=True, exist_ok=True)
            forensic_file = LOGS_DIR / "shield-forensic.jsonl"
            with contextlib.suppress(OSError):
                with forensic_file.open("a", encoding="utf-8") as ff:
                    for f in findings:
                        ff.write(
                            json.dumps(
                                {
                                    "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                    "code": f.code,
                                    "pid": f.pid,
                                    "name": f.name,
                                    "private_gb": f.private_gb,
                                    "age_s": f.age_s,
                                    "image": f.image_path,
                                    "cmdline": f.cmdline_redacted,
                                    "executed": f.executed,
                                    "outcome": f.outcome,
                                    "reason": f.reason,
                                },
                                ensure_ascii=False,
                            )
                            + "\n"
                        )

        summary = {
            "enabled": bool(sh_cfg.get("enabled", True)),
            "last_run_utc": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat(),
            "commit_gb": commit_gb,
            "ram_gb": ram_gb,
            "commit_pct": commit_pct,
            "process_count": proc_count,
            "findings_count": len(findings),
            "recent_kills": len(self._recent_kills),
            "findings": [
                {
                    "code": f.code,
                    "pid": f.pid,
                    "name": f.name,
                    "private_gb": f.private_gb,
                    "executed": f.executed,
                    "outcome": f.outcome,
                    "reason": f.reason,
                }
                for f in findings
            ],
        }
        if not dry_run:
            with self._lock:
                self._last_summary = {k: v for k, v in summary.items() if k != "findings"}
        return summary

    def _run_deep_task_check(self, sh_cfg: dict[str, Any], auto_disable: bool) -> None:
        """Detecta tareas programadas con error 0x8007010B (directorio/ruta inexistente) respetando protected_tasks."""
        protected = {str(t).lower() for t in (sh_cfg.get("protected_tasks") or [])}
        ps_check = (
            "Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -eq '\\' } | "
            "ForEach-Object { $i = Get-ScheduledTaskInfo -TaskName $_.TaskName -ErrorAction SilentlyContinue; "
            "if ($i -and $i.LastTaskResult -eq 2147942667) { $_.TaskName } }"
        )
        try:
            proc = subprocess.run(
                [r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_check],
                capture_output=True,
                text=True,
                timeout=20,
                creationflags=CREATE_NO_WINDOW,
            )
            for raw_name in (proc.stdout or "").splitlines():
                tname = raw_name.strip()
                if not tname or tname.lower() in protected:
                    continue
                if auto_disable:
                    subprocess.run(
                        ["schtasks.exe", "/Change", "/TN", tname, "/Disable"],
                        capture_output=True,
                        timeout=10,
                        creationflags=CREATE_NO_WINDOW,
                    )
                    DB.append_audit("shield", "disable_broken_task", tname, "LastTaskResult=0x8007010B")
                DB.open_alert("host", f"task:{tname}", "TAREA_ROTA", f"Tarea '{tname}' reportó ruta inexistente (0x8007010B)")
        except Exception:
            pass

    def _loop(self) -> None:
        while not self._stop_ev.is_set():
            interval = 60.0
            try:
                cfg = CFG.get().get("shield", {})
                interval = max(10.0, float(cfg.get("fast_interval_s", 60)))
                if cfg.get("enabled", True):
                    self.run_cycle(dry_run=False)
            except Exception as exc:
                logger.warning("Ciclo de escudo falló: %s", exc)
            self._stop_ev.wait(timeout=interval)


SHIELD = HostShield()
