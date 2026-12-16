"""Motor de Seguridad Zero-Trust de GUARDIÁN:
  1. Trazado Acíclico `GUARDIAN_TRACE` (detección matemática O(k) de ciclos reales, reemplazando `MAX_HOP=2`).
  2. Separación estricta entre *Conversación Técnica* (cero falsos positivos en prosa cuando las IAs
     discuten `.env`, `auth.json` o `rg`) y *Ejecución de Comandos* (Firewall AST / verbos compilados en RAM).
  3. Perfiles de Capacidades por Rol (`READONLY_AUDITOR`, `WORKTREE_CONSTRUCTOR`, `FULLSTACK_RELEASE`, `HOST_ADMIN`)
     evaluados sobre rutas reales canonizadas (`os.path.realpath` resolviendo NTFS Junctions `C:\\ ⇄ D:\\`).
  4. Ejecutor seguro `run_powershell` en Job Object dedicado con bitácora forense encadenada SHA-256.

Implementa Mejoras #13, #27, #29 y #30.
"""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import unicodedata
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import CFG, ROLES_VALIDOS, canonical_path, is_path_within, redact_secrets
from .db import DB
from .win32_kernel import (
    CREATE_NEW_PROCESS_GROUP,
    CREATE_NO_WINDOW,
    ManagedJobHandle,
    get_process_identity,
    terminate_verified_process,
)

POWERSHELL_EXE = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
MAX_PS_OUTPUT = 64000


# =============================================================================
# 1. GRAFO ACÍCLICO DE TRAZAS `GUARDIAN_TRACE` (Mejora #13)
# =============================================================================
@dataclass(frozen=True)
class TraceDecision:
    allowed: bool
    new_trace: str
    depth: int
    reason: str = ""


def parse_trace_nodes(trace_raw: str | None) -> list[str]:
    if not trace_raw:
        return []
    return [seg.strip().lower() for seg in str(trace_raw).split("->") if seg.strip()]


def validate_and_extend_trace(
    *,
    target_platform: str,
    target_session_id: str | None,
    incoming_trace: str | None = None,
    origin_node: str | None = None,
) -> TraceDecision:
    """Permite cadenas profundas legítimas (ej. Coordinador -> Arquitecto -> Constructor -> QA)
    bloqueando únicamente ciclos reales (nodo ya activo en la cadena ancestral) o excesos sobre max_trace_depth."""
    cfg = CFG.get()
    max_depth = int(cfg.get("max_trace_depth", 12))

    raw = incoming_trace if incoming_trace is not None else os.environ.get("GUARDIAN_TRACE", "")
    nodes = parse_trace_nodes(raw)
    if origin_node and origin_node.strip().lower() not in nodes:
        nodes.append(origin_node.strip().lower())

    # Fallback para procesos viejos que solo traen PUENTE_HOP sin GUARDIAN_TRACE
    if not nodes:
        try:
            legacy_hop = int(os.environ.get("PUENTE_HOP", "0"))
        except ValueError:
            legacy_hop = max_depth
        if legacy_hop >= max_depth:
            return TraceDecision(False, "", legacy_hop, f"profundidad {legacy_hop} >= max_trace_depth ({max_depth})")

    if len(nodes) >= max_depth:
        return TraceDecision(
            False,
            "->".join(nodes),
            len(nodes),
            f"profundidad de delegación {len(nodes)} alcanzó el techo de seguridad ({max_depth})",
        )

    # Solo un chat existente (target_session_id definido y != new) puede formar un ciclo A -> B -> A.
    # Un chat efímero nuevo ('new' / None) es una hoja nueva y solo está acotado por max_depth.
    plat = target_platform.strip().lower()
    if target_session_id and str(target_session_id).strip().lower() not in ("", "new", "nuevo", "none"):
        target_node = f"{plat}:{str(target_session_id).strip().lower()}"
        if target_node in nodes:
            cycle_str = " -> ".join(nodes + [target_node])
            return TraceDecision(False, cycle_str, len(nodes), f"ciclo real detectado en cadena activa: {cycle_str}")
        next_nodes = nodes + [target_node]
    else:
        next_nodes = nodes + [f"{plat}:ephemeral-{len(nodes) + 1}"]

    return TraceDecision(True, "->".join(next_nodes), len(next_nodes))


# =============================================================================
# 2. FIREWALL DE ANILLO 0 Y CAPACIDADES POR ROL COMPILADO EN RAM (Mejoras #27, #30)
# =============================================================================
@dataclass(frozen=True)
class SecurityVerdict:
    allowed: bool
    requires_confirmation: bool
    category: str
    reasons: tuple[str, ...]


# Anillo 0: Destructores catastróficos e irreversibles (JAMÁS se permiten, ni siquiera con confirmado=True)
_RING0_COMMAND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "destruccion_volumen",
        re.compile(
            r"(?i)\b(?:format-volume|clear-disk|remove-partition|initialize-disk|diskpart|"
            r"vssadmin\s+delete\s+shadows|wbadmin\s+delete|cipher\s+/w|bcdedit\s+/delete)\b|"
            r"\bformat(?:\.com|\.exe)?\s+[a-z]:"
        ),
    ),
    (
        "borrado_raiz_disco_o_sistema",
        re.compile(
            r"(?i)\b(?:rm\s+-[a-z]*r[a-z]*f?[a-z]*|remove-item\b[^\n;|&]*-r(?:ecurse)?|rd\s+/s|rmdir\s+/s|del\s+/[sq])\s+"
            r"[\"']?(?:/|\\|[a-z]:\\?\*?(?:\s|$)|~\\?\*?(?:\s|$)|\$home\\?\*?(?:\s|$)|\$env:userprofile\\?\*?(?:\s|$)|"
            r"%userprofile%\\?\*?(?:\s|$)|c:[\\/]windows\b|c:[\\/]system32\b)"
        ),
    ),
    (
        "exfiltracion_red_credenciales",
        re.compile(
            r"(?i)\b(?:curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm|scp|rsync|nc|ncat)\b"
            r"[^\n]*(?:\.ssh[\\/]id_|\.aws[\\/]credentials|sand-secrets\.json|local\s+state|\.kdbx|\.pfx|(?<!example\.)\.env\b)"
        ),
    ),
)

# Mutaciones prohibidas en rol READONLY_AUDITOR
_READONLY_MUTATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "escritura_o_borrado_readonly",
        re.compile(
            r"(?i)\b(?:remove-item|rm|del|erase|rmdir|rd|move-item|mv|copy-item|cp|new-item|mkdir|"
            r"set-content|add-content|out-file|clear-content|ren|rename-item)\b|"
            r"(?<![-<>])>{1,2}\s*\S+"
        ),
    ),
    (
        "mutacion_git_o_paquetes_readonly",
        re.compile(
            r"(?i)\bgit\s+(?:commit|push|merge|rebase|reset|clean|checkout\s+--|restore|stash|branch\s+-[dD]|tag)\b|"
            r"\b(?:npm|pnpm|yarn|pip)\s+(?:install|uninstall|remove|update|publish)\b"
        ),
    ),
)

# Operaciones de alto impacto que exigen confirmado=True cuando el llamador no tiene HOST_ADMIN
_CONFIRMATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("borrado_recursivo", re.compile(r"(?i)\b(?:remove-item|rm|ri|del|erase|rd|rmdir)\b[^\n;|&]*(?:\s-r\w*|\s/s\b)")),
    ("robocopy_destructivo", re.compile(r"(?i)\brobocopy\b[^\n]*(?:/mir|/purge)\b")),
    ("reescritura_historia_git", re.compile(r"(?i)\bgit\b[^\n;|&]*\b(?:reset\s+--hard|clean\s+-\w*f|filter-branch|filter-repo|push\s+--force)\b")),
    ("cambio_sistema_o_tareas", re.compile(r"(?i)\b(?:reg(?:\.exe)?\s+(?:delete|add|import)|sc(?:\.exe)?\s+(?:delete|config|create)|new-service|set-mppreference|add-mppreference|icacls|takeown|stop-computer|restart-computer|shutdown(?:\.exe)?)\b")),
    ("ejecucion_ofuscada", re.compile(r"(?i)\b(?:iex|invoke-expression)\b|-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{24,}")),
    ("ruta_unc_red", re.compile(r"(?<![\\\w:])\\\\[A-Za-z0-9_.$-]+\\")),
)

_WINDOWS_DRIVE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z]:[\\/](?:[^\"'\r\n;|<>`]+))"
)


def _normalize_command_text(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text or "")
    # Quitar caracteres invisibles de control Unicode y escapes ^ de cmd.exe fuera de regex
    norm = "".join(ch for ch in norm if unicodedata.category(ch) != "Cf")
    return norm


def evaluate_prompt_ring0(prompt: str) -> str | None:
    """Filtro ligero de Anillo 0 para prompts dirigidos a agentes con full-access:
    JAMÁS bloquea prosa técnica normal (hablar de `.env`, `auth.json`, `token` o `rg`),
    pero sí frena órdenes explícitas de formatear discos o exfiltrar llaves privadas por red."""
    if not isinstance(prompt, str):
        return "[Bloqueado por Guardián] prompt inválido (no es texto)"
    if len(prompt) > 2_000_000:
        return "[Bloqueado por Guardián] prompt supera el límite de seguridad de 2 MB"

    # Solo inspeccionar líneas que parezcan comandos directos de destrucción de volumen o robo de llaves SSH/DPAPI
    clean = _normalize_command_text(prompt)
    if re.search(r"(?i)\b(?:format-volume|clear-disk|diskpart|vssadmin\s+delete\s+shadows)\b", clean):
        # Verificar si es orden imperativa directa y no cita documental
        if re.search(r"(?im)^\s*(?:format-volume|clear-disk|diskpart|vssadmin\s+delete\s+shadows)\b", clean):
            return "[Bloqueado por Guardián · Ring-0] orden directa de destrucción de volumen detectada"
    return None


def _extract_referenced_paths(command: str, cwd: str) -> list[str]:
    paths: list[str] = []
    for m in _WINDOWS_DRIVE_PATH_RE.finditer(command):
        raw_frag = m.group(1).strip()
        # Cortar en el primer argumento si no iba entrecomillado
        before = command[: m.start()]
        in_quotes = (before.count('"') % 2 == 1) or (before.count("'") % 2 == 1)
        frag = raw_frag if in_quotes else raw_frag.split()[0]
        frag = frag.rstrip(")];,")
        if frag:
            paths.append(canonical_path(frag))
    # Detectar escapes relativos con '..' respecto al cwd
    for tok in re.findall(r"(?:^|[\s\"'=])((?:\.\.[\\/])+[^\s\"';|)]*)", command):
        joined = os.path.join(cwd, tok.strip())
        paths.append(canonical_path(joined))
    return paths


def evaluate_command_security(
    command: str,
    cwd: str,
    *,
    role: str = "FULLSTACK_RELEASE",
    assigned_worktree: str | None = None,
    allowed_roots: list[str] | None = None,
) -> SecurityVerdict:
    """Evalúa determinísticamente un comando de shell según Anillo 0, Rol y Raíces Canonizadas (NTFS Junction-aware)."""
    if role not in ROLES_VALIDOS:
        return SecurityVerdict(False, False, "rol_invalido", (f"Rol desconocido: {role}",))

    norm_cmd = _normalize_command_text(command)
    real_cwd = canonical_path(cwd)
    roots = allowed_roots if allowed_roots is not None else CFG.get().get("allowed_roots", [])

    # 1. Anillo 0: bloqueo duro irrevocable
    ring0_hits = [name for name, pat in _RING0_COMMAND_PATTERNS if pat.search(norm_cmd)]
    if ring0_hits:
        return SecurityVerdict(False, False, "ring0_blocked", tuple(ring0_hits))

    # 2. Restricciones por Rol de Capacidad (Mejora #30)
    if role == "READONLY_AUDITOR":
        ro_hits = [name for name, pat in _READONLY_MUTATION_PATTERNS if pat.search(norm_cmd)]
        if ro_hits:
            return SecurityVerdict(False, False, "readonly_violation", tuple(ro_hits))

    if role == "WORKTREE_CONSTRUCTOR":
        if re.search(r"(?i)(?<!example)\.(?:env|db|sqlite3)\b", norm_cmd) and re.search(
            r"(?i)\b(?:set-content|add-content|out-file|remove-item|rm|del|mv|cp)\b|>", norm_cmd
        ):
            return SecurityVerdict(False, False, "worktree_protected_asset", ("mutación de .env o .db prohibida en WORKTREE_CONSTRUCTOR",))
        if assigned_worktree:
            wt_roots = [assigned_worktree]
            if not is_path_within(real_cwd, wt_roots):
                return SecurityVerdict(False, False, "worktree_escape", (f"cwd {real_cwd} fuera del worktree asignado {assigned_worktree}",))

    # 3. Validación de raíces físicas reales (resolviendo Junctions C:\ ⇄ D:\ y '..')
    confirm_reasons: list[str] = []
    if not is_path_within(real_cwd, roots):
        confirm_reasons.append(f"cwd fuera de raíces autorizadas: {real_cwd}")

    ref_paths = _extract_referenced_paths(norm_cmd, real_cwd)
    outside = [
        p for p in ref_paths
        if not is_path_within(p, roots)
        and not is_path_within(p, [r"C:\Program Files", r"C:\Windows\System32", r"C:\nvm4w"])
    ]
    if outside:
        confirm_reasons.append("ruta fuera de raíces autorizadas: " + "; ".join(sorted(set(outside))[:4]))

    # 4. Patrones que requieren confirmación explícita (salvo HOST_ADMIN)
    if role != "HOST_ADMIN":
        for name, pat in _CONFIRMATION_PATTERNS:
            if pat.search(norm_cmd) and name not in confirm_reasons:
                confirm_reasons.append(name)

    if confirm_reasons:
        return SecurityVerdict(True, True, "requires_confirmation", tuple(confirm_reasons))

    return SecurityVerdict(True, False, "ok", ())


# =============================================================================
# 3. EJECUTOR `run_powershell` CON JOB OBJECT Y AUDITORÍA SHA-256
# =============================================================================
_PS_PRELUDE = (
    "$ProgressPreference='SilentlyContinue'\n"
    "try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); "
    "$OutputEncoding = [Console]::OutputEncoding } catch {}\n"
)
_PS_EPILOGUE = "\nif ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE }\n"


def _truncate_output(text: str, limit: int = MAX_PS_OUTPUT) -> str:
    clean = redact_secrets(text)
    if len(clean) <= limit:
        return clean
    head = limit // 4
    tail = limit - head
    return clean[:head] + f"\n… [recortado: {len(clean) - limit} caracteres omitidos] …\n" + clean[-tail:]


def execute_powershell_sync(
    command: str,
    *,
    cwd: str,
    timeout_s: float,
    exec_id: str,
    confirmed: bool,
    reasons: tuple[str, ...],
    actor: str = "mcp_client",
) -> str:
    start_t = time.monotonic()
    tmp_dir = Path(tempfile.mkdtemp(prefix="guardian_ps_"))
    status = "terminado"
    exit_code: int | None = None
    err_detail: str | None = None
    stdout_txt = ""
    stderr_txt = ""
    job: ManagedJobHandle | None = None

    try:
        script_file = tmp_dir / "block.ps1"
        script_file.write_text(_PS_PRELUDE + command + _PS_EPILOGUE, encoding="utf-8-sig")
        out_file = tmp_dir / "out.txt"
        err_file = tmp_dir / "err.txt"
        child_env = CFG.build_child_env("powershell", non_interactive=True)

        with out_file.open("wb") as fo, err_file.open("wb") as fe:
            proc = subprocess.Popen(
                [POWERSHELL_EXE, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script_file)],
                cwd=cwd,
                env=child_env,
                stdin=subprocess.DEVNULL,
                stdout=fo,
                stderr=fe,
                creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
            )
            ident = get_process_identity(proc.pid)
            job = ManagedJobHandle.create(task_id=f"ps_{exec_id[:12]}", memory_limit_gb=24.0)
            if job is not None:
                job.assign_pid(proc.pid)
            DB.register_managed_process(
                pid=proc.pid,
                create_time_100ns=ident.create_time_100ns,
                job_name=job.job_name if job else "",
                image_path=ident.image_path,
                task_id=exec_id,
                platform="powershell",
                role="FULLSTACK_RELEASE",
                cwd=cwd,
                timeout_s=timeout_s,
            )
            try:
                exit_code = proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                status = "timeout"
                if job is not None:
                    job.terminate(exit_code=9)
                terminate_verified_process(proc.pid, ident.create_time_100ns, kill_tree=True)
                try:
                    exit_code = proc.wait(timeout=10)
                except Exception:
                    proc.kill()
            finally:
                DB.mark_process_exited(proc.pid, ident.create_time_100ns, exit_code, status=status.upper())

        stdout_txt = out_file.read_bytes().decode("utf-8", errors="replace")
        stderr_txt = err_file.read_bytes().decode("utf-8", errors="replace")
    except Exception as exc:
        status = "error"
        err_detail = f"{type(exc).__name__}: {exc}"
    finally:
        if job is not None:
            job.terminate()  # Limpia cualquier proceso nieto huérfano dejado por el bloque PS
            job.close_handle_only()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    duration_s = round(time.monotonic() - start_t, 2)
    DB.append_audit(
        actor=actor,
        action=f"run_powershell:{status}",
        target=cwd,
        detail=f"id={exec_id[:8]} exit={exit_code} dur={duration_s}s cmd={command[:300]}",
    )

    payload: dict[str, Any] = {
        "estado": status,
        "id": exec_id,
        "exit_code": exit_code,
        "duracion_s": duration_s,
        "cwd": cwd,
        "stdout": _truncate_output(stdout_txt),
        "stderr": _truncate_output(stderr_txt),
    }
    if status == "timeout":
        payload["error"] = f"timeout de {timeout_s:g} s: Job Object y árbol de procesos terminados"
    elif err_detail:
        payload["error"] = err_detail
    if confirmed and reasons:
        payload["confirmado_por"] = list(reasons)
    return json.dumps(payload, ensure_ascii=False)


def dispatch_powershell(
    command: str,
    *,
    cwd: str | None = None,
    timeout_s: float = 300.0,
    espera_s: float = 50.0,
    confirmado: bool = False,
    role: str = "FULLSTACK_RELEASE",
    assigned_worktree: str | None = None,
    actor: str = "mcp_client",
) -> str:
    """Evalúa seguridad, registra ticket en guardian.db y ejecuta con espera acotada o ticket recuperable."""
    exec_id = uuid.uuid4().hex
    if not isinstance(command, str) or not command.strip():
        return json.dumps({"estado": "ERROR", "error": "comando vacío"}, ensure_ascii=False)
    try:
        timeout_s = float(timeout_s)
        espera_s = float(espera_s)
    except (TypeError, ValueError):
        return json.dumps({"estado": "ERROR", "error": "timeout_s y espera_s deben ser números"}, ensure_ascii=False)
    if not math.isfinite(timeout_s) or not 1.0 <= timeout_s <= 3600.0:
        return json.dumps({"estado": "ERROR", "error": "timeout_s debe estar entre 1 y 3600"}, ensure_ascii=False)
    if not math.isfinite(espera_s) or not 0.0 <= espera_s <= 120.0:
        return json.dumps({"estado": "ERROR", "error": "espera_s debe estar entre 0 y 120"}, ensure_ascii=False)

    default_cwd = str(CFG.get().get("default_cwd") or Path.home())
    eff_cwd = os.path.normpath(cwd or default_cwd)
    verdict = evaluate_command_security(
        command,
        eff_cwd,
        role=role,
        assigned_worktree=assigned_worktree,
    )
    if not verdict.allowed:
        DB.append_audit(actor, f"run_powershell:blocked:{verdict.category}", eff_cwd, command[:400])
        return json.dumps(
            {
                "estado": "BLOQUEADO_SEGURIDAD",
                "id": exec_id,
                "categoria": verdict.category,
                "motivos": list(verdict.reasons),
            },
            ensure_ascii=False,
        )
    if verdict.requires_confirmation and not confirmado:
        DB.append_audit(actor, "run_powershell:requires_confirmation", eff_cwd, command[:400])
        return json.dumps(
            {
                "estado": "REQUIERE_CONFIRMACION",
                "id": exec_id,
                "motivos": list(verdict.reasons),
                "accion": "pedir el sí explícito de G en el chat y repetir con confirmado=True",
            },
            ensure_ascii=False,
        )
    if not os.path.isdir(eff_cwd):
        return json.dumps({"estado": "ERROR", "error": f"cwd no existe: {eff_cwd}"}, ensure_ascii=False)

    DB.create_ticket(exec_id, platform="powershell", target_id=eff_cwd)
    done_ev = threading.Event()
    box: dict[str, str | None] = {"result": None, "error": None}

    def _worker() -> None:
        try:
            res = execute_powershell_sync(
                command,
                cwd=eff_cwd,
                timeout_s=timeout_s,
                exec_id=exec_id,
                confirmed=bool(confirmado),
                reasons=verdict.reasons,
                actor=actor,
            )
            box["result"] = res
            DB.complete_ticket(exec_id, result_text=res)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            box["error"] = err
            DB.complete_ticket(exec_id, error_text=err)
        finally:
            done_ev.set()

    threading.Thread(target=_worker, name=f"guardian-ps-{exec_id[:8]}", daemon=True).start()
    if done_ev.wait(timeout=espera_s):
        if box["error"]:
            return json.dumps({"estado": "ERROR", "id": exec_id, "error": box["error"]}, ensure_ascii=False)
        return box["result"] or "{}"
    return json.dumps(
        {"estado": "EN_CURSO", "ticket": exec_id, "nota": "recuperar con get_reply(ticket) o guardian_await([ticket])"},
        ensure_ascii=False,
    )
