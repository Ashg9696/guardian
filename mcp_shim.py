"""Thin-Proxy MCP de GUARDIÁN (`mcp_shim.py`, latencia IPC < 1.5 ms sobre Windows Named Pipe).

Se registra en Claude Desktop, Claude Code, Cursor, Codex y Antigravity:
  - Cero Split-Brain: NO mantiene candados ni estado propio; reenvía todas las llamadas al
    daemon único residente (`guardiand`) por `\\\\.\\pipe\\guardian-bus` con firma HMAC.
  - Auto-Start Fail-Safe: si `guardiand` aún no está arriba, lo lanza en background desacoplado
    (`pythonw.exe -m guardian.daemon`) y conecta de inmediato.
  - Expone las 30 herramientas originales de `multiagent_bridge` (100 % retrocompatibles)
    más las 10 nuevas primitivas de alta potencia `guardian_*`.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

GUARDIAN_ROOT = Path(__file__).resolve().parent
if str(GUARDIAN_ROOT) not in sys.path:
    sys.path.insert(0, str(GUARDIAN_ROOT))

try:
    from mcp.server.mcpserver import MCPServer as _MCPServerClass
except ImportError:
    from mcp.server.fastmcp import FastMCP as _MCPServerClass

from guardian.config import PIPE_NAME
from guardian.win32_kernel import CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, pipe_rpc_call

mcp = _MCPServerClass("Guardian")
_CLIENT_ID = f"mcp-shim-{os.getpid()}"


def _ensure_daemon_and_call(method: str, params: dict[str, Any] | None = None) -> str:
    try:
        res = pipe_rpc_call(method, params, pipe_name=PIPE_NAME, client_id=_CLIENT_ID, connect_timeout_s=1.2)
        return res if isinstance(res, str) else json.dumps(res, ensure_ascii=False)
    except ConnectionError:
        # Auto-arranque resiliente del daemon residente si aún no estaba corriendo
        venv_pyw = GUARDIAN_ROOT / ".venv" / "Scripts" / "pythonw.exe"
        exe = str(venv_pyw if venv_pyw.is_file() else sys.executable)
        flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        try:
            subprocess.Popen(
                [exe, "-B", "-m", "guardian.daemon"],
                cwd=str(GUARDIAN_ROOT),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags | CREATE_BREAKAWAY_FROM_JOB,
            )
        except OSError:
            subprocess.Popen(
                [exe, "-B", "-m", "guardian.daemon"],
                cwd=str(GUARDIAN_ROOT),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
            )
        time.sleep(0.35)
        res = pipe_rpc_call(method, params, pipe_name=PIPE_NAME, client_id=_CLIENT_ID, connect_timeout_s=6.0)
        return res if isinstance(res, str) else json.dumps(res, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"estado": "ERROR", "error": f"[Guardián IPC] {type(exc).__name__}: {exc}"}, ensure_ascii=False)


# =============================================================================
# 1. LAS 30 HERRAMIENTAS RETROCOMPATIBLES DE `multiagent_bridge`
# =============================================================================
@mcp.tool()
def register_claude_chat(
    name: str,
    chat_uuid: str | None = None,
    project: str | None = None,
    aliases: list[str] | None = None,
    kind: str = "web",
    cwd: str | None = None,
) -> str:
    """Registra idempotentemente un chat/agente en Guardián para firmar envíos y recibir respuestas por buzón o CLI."""
    return _ensure_daemon_and_call(
        "register_claude_chat",
        {"name": name, "chat_uuid": chat_uuid, "project": project, "aliases": aliases, "kind": kind, "cwd": cwd},
    )


@mcp.tool()
def reply_to_origin(ticket: str, text: str, message_id: str | None = None) -> str:
    """Responde automáticamente al chat o agente (de cualquier plataforma) que originó ese ticket."""
    return _ensure_daemon_and_call("reply_to_origin", {"ticket": ticket, "text": text, "message_id": message_id})


@mcp.tool()
def reply_to_claude(chat_uuid: str, text: str, message_id: str | None = None) -> str:
    """Responde directo por UUID a un chat registrado en el buzón o sesión CLI."""
    return _ensure_daemon_and_call("reply_to_claude", {"chat_uuid": chat_uuid, "text": text, "message_id": message_id})


@mcp.tool()
def get_reply(ticket: str, inbox_recipient: str | None = None) -> str:
    """Recupera el resultado o progreso de un ticket en vuelo."""
    return _ensure_daemon_and_call("get_reply", {"ticket": ticket, "inbox_recipient": inbox_recipient})


@mcp.tool()
def list_chats(platform: str = "all", filter_query: str | None = None, limit: int = 200) -> str:
    """Lista chats, sesiones, bots y subagentes de codex, claude, grok, antigravity, cursor o todos ('all')."""
    return _ensure_daemon_and_call("list_chats", {"platform": platform, "filter_query": filter_query, "limit": limit})


@mcp.tool()
def map_all_agents(filter_query: str | None = None, refresh_grok: bool = True, include_quotas: bool = True) -> str:
    """Mapea el inventario universal en vivo de todos los agentes, Astras, coordinadores, bots y cuotas."""
    return _ensure_daemon_and_call(
        "map_all_agents",
        {"filter_query": filter_query, "refresh_grok": refresh_grok, "include_quotas": include_quotas},
    )


@mcp.tool()
def ask_claude(
    prompt: str,
    resume_session_id: str | None = None,
    cwd: str | None = None,
    espera_s: float = 50,
    message_id: str | None = None,
    origin: str | None = None,
    timeout_s: float = 3600,
) -> str:
    """Envía un mensaje a Claude (coordinador web en buzón o sesión Claude Code CLI con soporte [[GUARDIAN desacoplado]])."""
    return _ensure_daemon_and_call(
        "ask_claude",
        {
            "prompt": prompt,
            "resume_session_id": resume_session_id,
            "cwd": cwd,
            "espera_s": espera_s,
            "message_id": message_id,
            "origin": origin,
            "timeout_s": timeout_s,
        },
    )


@mcp.tool()
def read_claude_inbox(recipient: str, limit: int = 20) -> str:
    """Lee mensajes pendientes en el buzón duradero del destinatario."""
    return _ensure_daemon_and_call("read_claude_inbox", {"recipient": recipient, "limit": limit})


@mcp.tool()
def ack_claude_message(recipient: str, message_id: str, ack_token: str, confirmation: str) -> str:
    """Registra acuse explícito de lectura sobre un mensaje entregado del buzón."""
    return _ensure_daemon_and_call(
        "ack_claude_message",
        {"recipient": recipient, "message_id": message_id, "ack_token": ack_token, "confirmation": confirmation},
    )


@mcp.tool()
def ask_chatgpt(
    prompt: str,
    resume_session_id: str | None = None,
    origin: str | None = None,
    cwd: str | None = None,
    espera_s: float = 50,
    timeout_s: float = 3600,
) -> str:
    """Habla con cualquier hilo de Codex/ChatGPT con soporte [[GUARDIAN desacoplado]] y referencias [[REF ...]]."""
    return _ensure_daemon_and_call(
        "ask_chatgpt",
        {
            "prompt": prompt,
            "resume_session_id": resume_session_id,
            "origin": origin,
            "cwd": cwd,
            "espera_s": espera_s,
            "timeout_s": timeout_s,
        },
    )


@mcp.tool()
def ask_astra(
    prompt: str,
    chat: str | None = None,
    espera_s: float = 50,
    inbox_recipient: str | None = None,
    reemplazar: bool = False,
    origin: str | None = None,
    enqueue: bool = False,
) -> str:
    """Consulta en tiempo real a una Astra de Codex (soporta cola FIFO pasando enqueue=True para evitar ASTRA_OCUPADA)."""
    return _ensure_daemon_and_call(
        "ask_astra",
        {
            "prompt": prompt,
            "chat": chat,
            "espera_s": espera_s,
            "inbox_recipient": inbox_recipient,
            "reemplazar": reemplazar,
            "origin": origin,
            "enqueue": enqueue,
        },
    )


@mcp.tool()
def estado_astra(chat: str | None = None) -> str:
    """Devuelve estado vivo, turno abierto, ticket vigente y profundidad de cola FIFO de esa Astra."""
    return _ensure_daemon_and_call("estado_astra", {"chat": chat})


@mcp.tool()
def anular_pendientes(chat: str, motivo: str = "anulado por el coordinador") -> str:
    """Anula el mensaje en vuelo de esa Astra en Guardián."""
    return _ensure_daemon_and_call("anular_pendientes", {"chat": chat, "motivo": motivo})


@mcp.tool()
def astra_acuse(chat: str, ticket: str, estado: str, detalle: str = "") -> str:
    """Registra acuse explícito (RECIBIDO, EN_CURSO, ENTREGO, BLOQUEO) de una Astra."""
    return _ensure_daemon_and_call("astra_acuse", {"chat": chat, "ticket": ticket, "estado": estado, "detalle": detalle})


@mcp.tool()
def ask_cursor(
    prompt: str,
    model: str | None = None,
    resume_chat_id: str | None = None,
    workspace: str | None = None,
    espera_s: float = 50,
    origin: str | None = None,
    mode: str = "ask",
) -> str:
    """Habla con Cursor CLI enviando el prompt por STDIN sin límite de tamaño (mode='ask' o 'agent')."""
    return _ensure_daemon_and_call(
        "ask_cursor",
        {
            "prompt": prompt,
            "model": model,
            "resume_chat_id": resume_chat_id,
            "workspace": workspace,
            "espera_s": espera_s,
            "origin": origin,
            "mode": mode,
        },
    )


@mcp.tool()
def ask_antigravity(
    prompt: str,
    conversation_id: str | None = None,
    origin: str | None = None,
    cwd: str | None = None,
    espera_s: float = 50,
    timeout_s: float = 3600,
) -> str:
    """Habla con Antigravity (vía LanguageServer en vivo o CLI stream-json por STDIN + [[GUARDIAN desacoplado]])."""
    return _ensure_daemon_and_call(
        "ask_antigravity",
        {
            "prompt": prompt,
            "conversation_id": conversation_id,
            "origin": origin,
            "cwd": cwd,
            "espera_s": espera_s,
            "timeout_s": timeout_s,
        },
    )


@mcp.tool()
def ask_grok(prompt: str, target: str = "Capataz", espera_s: float = 50, origin: str | None = None) -> str:
    """Envía un mensaje o tarea a cualquier agente de Grok Bot sobre el worker Keep-Alive de baja latencia."""
    return _ensure_daemon_and_call("ask_grok", {"prompt": prompt, "target": target, "espera_s": espera_s, "origin": origin})


@mcp.tool()
def read_grok_thread(target: str = "Capataz", limit: int = 10) -> str:
    """Lee los últimos mensajes de cualquier agente de Grok Bot en milisegundos."""
    return _ensure_daemon_and_call("read_grok_thread", {"target": target, "limit": limit})


@mcp.tool()
def talk_to_chat(
    target: str,
    prompt: str,
    platform: str = "auto",
    origin: str | None = None,
    cwd: str | None = None,
    espera_s: float = 50,
    timeout_s: float = 3600,
    force: bool = False,
    enqueue: bool = False,
) -> str:
    """Comunicación bidireccional universal con cualquier chat, Astra, bot o sesión de las 5 plataformas."""
    return _ensure_daemon_and_call(
        "talk_to_chat",
        {
            "target": target,
            "prompt": prompt,
            "platform": platform,
            "origin": origin,
            "cwd": cwd,
            "espera_s": espera_s,
            "timeout_s": timeout_s,
            "force": force,
            "enqueue": enqueue,
        },
    )


@mcp.tool()
def read_chat_thread(target: str, platform: str = "auto", limit: int = 10) -> str:
    """Lee los últimos mensajes de cualquier chat en cualquiera de las 5 plataformas."""
    return _ensure_daemon_and_call("read_chat_thread", {"target": target, "platform": platform, "limit": limit})


@mcp.tool()
def get_ai_quotas(refresh: bool = False, format: str = "markdown") -> str:
    """Consulta cuotas 5h/7d y ranking de disponibilidad en tiempo real de las 7 IAs."""
    return _ensure_daemon_and_call("get_ai_quotas", {"refresh": refresh, "format": format})


@mcp.tool()
def salud_puente() -> str:
    """Reporte integral de salud del daemon Guardián, rieles, memoria 128 GB, escudo y vigilante."""
    return _ensure_daemon_and_call("salud_puente", {})


@mcp.tool()
def chronos_doctor(fix: bool = True) -> str:
    return _ensure_daemon_and_call("chronos_doctor", {"fix": fix})


@mcp.tool()
def chronos_run(
    instruction: str,
    project: str = "default",
    provider: str = "auto",
    verify: str | None = None,
    mode: str = "workspace",
    max_attempts: int = 3,
    simulate_exec: bool = False,
    isolate_worktree: bool = True,
) -> str:
    return _ensure_daemon_and_call(
        "chronos_run",
        {
            "instruction": instruction,
            "project": project,
            "provider": provider,
            "verify": verify,
            "mode": mode,
            "max_attempts": max_attempts,
            "simulate_exec": simulate_exec,
            "isolate_worktree": isolate_worktree,
        },
    )


@mcp.tool()
def chronos_dag(
    mission: str,
    project: str = "default",
    provider: str = "auto",
    verify: str | None = None,
    mode: str = "workspace",
    max_attempts: int = 3,
    simulate_exec: bool = False,
    isolate_worktree: bool = True,
) -> str:
    return _ensure_daemon_and_call(
        "chronos_dag",
        {
            "mission": mission,
            "project": project,
            "provider": provider,
            "verify": verify,
            "mode": mode,
            "max_attempts": max_attempts,
            "simulate_exec": simulate_exec,
            "isolate_worktree": isolate_worktree,
        },
    )


@mcp.tool()
def chronos_status(task_id: str | None = None) -> str:
    return _ensure_daemon_and_call("chronos_status", {"task_id": task_id})


@mcp.tool()
def chronos_cancel(task_id: str, reason: str = "operator_cancel") -> str:
    return _ensure_daemon_and_call("chronos_cancel", {"task_id": task_id, "reason": reason})


@mcp.tool()
def chronos_lessons(project: str | None = None, category: str | None = None) -> str:
    return _ensure_daemon_and_call("chronos_lessons", {"project": project, "category": category})


@mcp.tool()
def chronos_recipes(query: str | None = None, project: str | None = None) -> str:
    return _ensure_daemon_and_call("chronos_recipes", {"query": query, "project": project})


@mcp.tool()
def run_powershell(
    command: str,
    cwd: str | None = None,
    timeout_s: float = 300,
    espera_s: float = 50,
    confirmado: bool = False,
    role: str = "FULLSTACK_RELEASE",
    assigned_worktree: str | None = None,
) -> str:
    """Ejecuta PowerShell gobernado por Job Object, Firewall Anillo 0, Rol de Capacidad y bitácora SHA-256."""
    return _ensure_daemon_and_call(
        "run_powershell",
        {
            "command": command,
            "cwd": cwd,
            "timeout_s": timeout_s,
            "espera_s": espera_s,
            "confirmado": confirmado,
            "role": role,
            "assigned_worktree": assigned_worktree,
        },
    )


# =============================================================================
# 2. LAS 10 NUEVAS PRIMITIVAS DE ALTA POTENCIA `guardian_*`
# =============================================================================
@mcp.tool()
def guardian_status() -> str:
    """Estado unificado en vivo del daemon Guardián: bus IPC, semáforos elásticos, RAM/Commit, Vigilante y Escudo."""
    return _ensure_daemon_and_call("guardian_status", {})


@mcp.tool()
def guardian_dispatch(
    prompt: str,
    platform: str = "auto",
    target: str | None = None,
    role_hint: str = "constructor",
    cwd: str | None = None,
    mode: str = "ask",
    enqueue: bool = True,
    reemplazar: bool = False,
    espera_s: float = 50,
    timeout_s: float = 3600,
    origin: str | None = None,
) -> str:
    """Smart Router de Guardián: elige automáticamente la mejor IA disponible por cuota/rol cuando platform='auto',
    soporta encolamiento FIFO sin rechazos (enqueue=True), referencias [[REF ...]] y ejecución desacoplada."""
    return _ensure_daemon_and_call(
        "guardian_dispatch",
        {
            "prompt": prompt,
            "platform": platform,
            "target": target,
            "role_hint": role_hint,
            "cwd": cwd,
            "mode": mode,
            "enqueue": enqueue,
            "reemplazar": reemplazar,
            "espera_s": espera_s,
            "timeout_s": timeout_s,
            "origin": origin,
        },
    )


@mcp.tool()
def guardian_await(tickets: list[str], mode: str = "all", timeout_s: float = 55.0) -> str:
    """Espera reactivamente (0 ms wakeup, sin bucles de polling) a que todos ('all') o el primero ('first') de los tickets terminen."""
    return _ensure_daemon_and_call("guardian_await", {"tickets": tickets, "mode": mode, "timeout_s": timeout_s})


@mcp.tool()
def guardian_swarm(
    tasks: list[dict[str, Any]],
    max_concurrency: int = 8,
    timeout_s: float = 1800.0,
    repo_root: str | None = None,
) -> str:
    """Despacha un escuadrón paralelo multi-IA en 1 llamada, con creación/limpieza opcional de Git Worktrees + NTFS Junctions y criterio_entrega."""
    return _ensure_daemon_and_call(
        "guardian_swarm",
        {"tasks": tasks, "max_concurrency": max_concurrency, "timeout_s": timeout_s, "repo_root": repo_root},
    )


@mcp.tool()
def guardian_send(
    recipient: str,
    text: str,
    topic: str | None = None,
    priority: int = 10,
    sender: str | None = None,
    message_id: str | None = None,
) -> str:
    """Publica un mensaje en el Buzón Universal P2P o canal Pub/Sub (topic) para cualquiera de las 7 IAs."""
    return _ensure_daemon_and_call(
        "guardian_send",
        {"recipient": recipient, "text": text, "topic": topic, "priority": priority, "sender": sender, "message_id": message_id},
    )


@mcp.tool()
def guardian_recv(
    recipient: str,
    limit: int = 20,
    topic: str | None = None,
    wait_s: float = 0.0,
    ack_message_id: str | None = None,
    ack_token: str | None = None,
    confirmation: str = "OK",
) -> str:
    """Recibe mensajes pendientes del buzón universal o tópico Pub/Sub con long-polling reactivo (wait_s) o acusa recibo."""
    return _ensure_daemon_and_call(
        "guardian_recv",
        {
            "recipient": recipient,
            "limit": limit,
            "topic": topic,
            "wait_s": wait_s,
            "ack_message_id": ack_message_id,
            "ack_token": ack_token,
            "confirmation": confirmation,
        },
    )


@mcp.tool()
def guardian_blob_put(content: str, label: str = "", ttl_hours: float = 48.0) -> str:
    """Deposita un bloque grande de código/diff/contexto en el Blob Store local y devuelve su etiqueta [[REF blob://<sha256>]]."""
    return _ensure_daemon_and_call("guardian_blob_put", {"content": content, "label": label, "ttl_hours": ttl_hours})


@mcp.tool()
def guardian_blob_get(sha256: str) -> str:
    """Recupera el contenido textual de un blob por su hash SHA-256."""
    return _ensure_daemon_and_call("guardian_blob_get", {"sha256": sha256})


@mcp.tool()
def guardian_watch_ctl(
    action: str = "status",
    task: dict[str, Any] | None = None,
    task_id: str | None = None,
    status: str = "ABIERTA",
) -> str:
    """Controla el Vigilante Event-Driven: action='status' | 'register' | 'remove' | 'run_now' | 'alerts'."""
    return _ensure_daemon_and_call("guardian_watch_ctl", {"action": action, "task": task, "task_id": task_id, "status": status})


@mcp.tool()
def guardian_shield_ctl(action: str = "status", limit: int = 500) -> str:
    """Controla el Escudo Kernel del Host: action='status' | 'diagnose' | 'run_now' | 'audit_verify' | 'gc'."""
    return _ensure_daemon_and_call("guardian_shield_ctl", {"action": action, "limit": limit})


if __name__ == "__main__":
    mcp.run()
