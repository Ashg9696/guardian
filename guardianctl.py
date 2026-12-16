#!/usr/bin/env python3
"""CLI Unificado `guardianctl` para operadores y agentes locales (compatible con `hablar.py`).

Comandos:
  guardianctl status
  guardianctl start | stop
  guardianctl list [all|codex|claude|grok|antigravity|cursor] [filtro]
  guardianctl map [filtro]
  guardianctl quotas [--refresh] [--json]
  guardianctl talk <target> "<mensaje>"
  guardianctl thread <target> [limit]
  guardianctl send <recipient> "<mensaje>"
  guardianctl recv <recipient> [wait_s]
  guardianctl shield [status|diagnose|run_now|gc|audit_verify]
  guardianctl watch [status|run_now|alerts]
  guardianctl acuse "<chat>" <ticket> <RECIBIDO|EN_CURSO|ENTREGO|BLOQUEO> "<detalle>"
  guardianctl responder <ticket> "<texto>"
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

GUARDIAN_ROOT = Path(__file__).resolve().parent
if str(GUARDIAN_ROOT) not in sys.path:
    sys.path.insert(0, str(GUARDIAN_ROOT))

from guardian.config import PIPE_NAME, STATE_DIR
from guardian.win32_kernel import (
    CREATE_BREAKAWAY_FROM_JOB,
    CREATE_NEW_PROCESS_GROUP,
    CREATE_NO_WINDOW,
    get_process_identity,
    pipe_rpc_call,
    terminate_verified_process,
)


def start_daemon_bg() -> dict:
    try:
        res = pipe_rpc_call("ping", {}, pipe_name=PIPE_NAME, client_id="guardianctl", connect_timeout_s=0.8)
        return {"ok": True, "already_running": True, "pid": res["guardian"]["pid"]}
    except Exception:
        pass

    pyw = GUARDIAN_ROOT / ".venv" / "Scripts" / "pythonw.exe"
    exe = str(pyw if pyw.is_file() else sys.executable)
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
    res = pipe_rpc_call("ping", {}, pipe_name=PIPE_NAME, client_id="guardianctl", connect_timeout_s=6.0)
    return {"ok": True, "already_running": False, "pid": res["guardian"]["pid"]}


def stop_daemon() -> dict:
    daemon_meta = STATE_DIR / "daemon.json"
    if not daemon_meta.is_file():
        return {"ok": False, "reason": "daemon.json no existe"}
    meta = json.loads(daemon_meta.read_text(encoding="utf-8"))
    pid = int(meta.get("pid") or 0)
    ident = get_process_identity(pid)
    if not ident.alive:
        return {"ok": True, "reason": "ya detenido"}
    # IMPORTANTE: kill_tree=False para JAMÁS matar agentes hijos si alguno existiera
    ok, why = terminate_verified_process(pid, ident.create_time_100ns, kill_tree=False)
    return {"ok": ok, "pid": pid, "outcome": why}


def call(method: str, params: dict | None = None) -> str:
    start_daemon_bg()
    out = pipe_rpc_call(method, params or {}, pipe_name=PIPE_NAME, client_id="guardianctl", connect_timeout_s=5.0)
    return out if isinstance(out, str) else json.dumps(out, indent=2, ensure_ascii=False)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return 0

    cmd = args[0].lower()
    if cmd == "start":
        print(json.dumps(start_daemon_bg(), indent=2))
        return 0
    if cmd == "stop":
        print(json.dumps(stop_daemon(), indent=2))
        return 0
    if cmd in ("status", "salud"):
        print(call("guardian_status"))
        return 0
    if cmd in ("list", "ls", "chats"):
        plat = args[1] if len(args) > 1 else "all"
        flt = args[2] if len(args) > 2 else None
        print(call("list_chats", {"platform": plat, "filter_query": flt, "limit": 100}))
        return 0
    if cmd == "map":
        flt = args[1] if len(args) > 1 else None
        print(call("map_all_agents", {"filter_query": flt}))
        return 0
    if cmd in ("quotas", "cuotas"):
        flags = {a.lower() for a in args[1:]}
        print(call("get_ai_quotas", {"refresh": "--refresh" in flags, "format": "json" if "--json" in flags else "markdown"}))
        return 0
    if cmd == "talk":
        if len(args) < 3:
            print("Uso: guardianctl talk <target> \"<mensaje>\"")
            return 2
        print(call("talk_to_chat", {"target": args[1], "prompt": " ".join(args[2:]), "enqueue": True}))
        return 0
    if cmd in ("thread", "grok-read"):
        if len(args) < 2:
            print("Uso: guardianctl thread <target> [limit]")
            return 2
        lim = int(args[2]) if len(args) > 2 else 10
        print(call("read_chat_thread", {"target": args[1], "limit": lim}))
        return 0
    if cmd == "send":
        if len(args) < 3:
            print("Uso: guardianctl send <recipient> \"<mensaje>\"")
            return 2
        print(call("guardian_send", {"recipient": args[1], "text": " ".join(args[2:])}))
        return 0
    if cmd == "recv":
        if len(args) < 2:
            print("Uso: guardianctl recv <recipient> [wait_s]")
            return 2
        ws = float(args[2]) if len(args) > 2 else 0.0
        print(call("guardian_recv", {"recipient": args[1], "wait_s": ws}))
        return 0
    if cmd == "shield":
        act = args[1] if len(args) > 1 else "status"
        print(call("guardian_shield_ctl", {"action": act}))
        return 0
    if cmd == "watch":
        act = args[1] if len(args) > 1 else "status"
        print(call("guardian_watch_ctl", {"action": act}))
        return 0
    if cmd in ("acuse", "ack"):
        if len(args) < 4:
            print("Uso: guardianctl acuse \"<chat>\" <ticket> <RECIBIDO|EN_CURSO|ENTREGO|BLOQUEO> \"<detalle>\"")
            return 2
        print(call("astra_acuse", {"chat": args[1], "ticket": args[2], "estado": args[3], "detalle": " ".join(args[4:])}))
        return 0
    if cmd in ("responder", "reply"):
        if len(args) < 3:
            print("Uso: guardianctl responder <ticket> \"<texto>\"")
            return 2
        print(call("reply_to_origin", {"ticket": args[1], "text": " ".join(args[2:])}))
        return 0
    if cmd in ("astra", "codex", "gpt", "chatgpt"):
        chat = args[1] if len(args) >= 3 else None
        pr = " ".join(args[2:]) if len(args) >= 3 else args[1]
        if cmd == "astra" or (chat and chat.lower().startswith("astra")):
            print(call("ask_astra", {"chat": chat, "prompt": pr, "enqueue": True}))
        else:
            print(call("ask_chatgpt", {"resume_session_id": chat, "prompt": pr}))
        return 0
    if cmd == "claude":
        chat = args[1] if len(args) >= 3 else None
        pr = " ".join(args[2:]) if len(args) >= 3 else args[1]
        print(call("ask_claude", {"resume_session_id": chat, "prompt": pr}))
        return 0
    if cmd == "cursor":
        chat = args[1] if len(args) >= 3 else None
        pr = " ".join(args[2:]) if len(args) >= 3 else args[1]
        print(call("ask_cursor", {"resume_chat_id": chat, "prompt": pr}))
        return 0
    if cmd in ("grok", "gbot"):
        tgt = args[1] if len(args) >= 3 else "Capataz"
        pr = " ".join(args[2:]) if len(args) >= 3 else args[1]
        print(call("ask_grok", {"target": tgt, "prompt": pr}))
        return 0

    print(f"Comando desconocido: {cmd}. Usa --help.")
    return 2


if __name__ == "__main__":
    sys.exit(main())
