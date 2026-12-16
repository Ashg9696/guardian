"""Daemon Residente Único de GUARDIÁN (`python -m guardian.daemon`).

Concentra en un solo proceso asíncrono sin Split-Brain:
  - Bus IPC Windows Named Pipe (`\\\\.\\pipe\\guardian-bus`) protegido por DACL SID + HMAC.
  - Router Multi-IA Elástico + Gobernador de 128 GB RAM + Cola FIFO por Sesión.
  - Buzón Universal Peer-to-Peer y Pub/Sub + Blob Store Zero-Copy.
  - Vigilante Event-Driven (`ReadDirectoryChangesW`) + Despertar Forense 5/5.
  - Escudo Kernel de Host Windows + Re-adopción de PIDs vivos al arrancar + Hot GC.

Implementa las 30 mejoras manteniendo 100 % de compatibilidad con las herramientas de `multiagent_bridge`.
"""
from __future__ import annotations

import contextlib
import datetime
import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from . import __version__
from .config import CFG, GUARDIAN_ROOT, LOGS_DIR, PIPE_NAME, STATE_DIR, redact_secrets
from .db import ACUSES_ASTRA, DB, utc_now_iso
from .grok_worker import GROK_WORKER
from .router import (
    GOVERNOR,
    codex_turn_in_progress,
    consultar_antigravity,
    consultar_claude,
    consultar_cuotas,
    consultar_cursor,
    consultar_gpt,
    consultar_grok,
    detectar_plataforma_chat,
    dispatch_astra_managed,
    dispatch_async_ticket,
    es_astra,
    hablar_con_chat,
    leer_hilo_chat,
    leer_hilo_grok,
    listar_chats,
    load_relevo_module,
    mapear_todos_los_agentes,
    pick_best_platform_by_quota,
    resolve_cli_exe,
    resolve_cursor_argv,
    resolver_origen_rapido,
    sesion_astra,
    swarm_dispatch,
)
from .security import dispatch_powershell
from .shield import SHIELD
from .watchdog import WATCHDOG
from .win32_kernel import (
    CREATE_NO_WINDOW,
    KernelSingletonMutex,
    NamedPipeRPCServer,
    is_pid_alive_verified,
)

logger = logging.getLogger("guardian.daemon")


def _chronos_paths() -> tuple[str, str]:
    c = CFG.get().get("chronos") or {}
    py_p = str(c.get("python") or (Path.home() / ".chronos-custody" / "host" / "python" / "python.exe"))
    app_p = str(c.get("app") or (Path.home() / ".chronos-custody" / "host" / "app"))
    return py_p, app_p


def _invoke_chronos(args: list[str], timeout_s: float = 600.0) -> str:
    chronos_py, chronos_app = _chronos_paths()
    if not Path(chronos_py).is_file():
        return json.dumps({"ok": False, "error": f"Chronos Python no encontrado en {chronos_py}"}, ensure_ascii=False)
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [chronos_py, "-B", "-m", "chronos_control.cli", *args],
        cwd=chronos_app,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        creationflags=CREATE_NO_WINDOW,
    )
    out = (proc.stdout or "").strip()
    if out:
        return out
    return json.dumps({"ok": proc.returncode == 0, "exit_code": proc.returncode, "stderr": redact_secrets(proc.stderr, 800)}, ensure_ascii=False)


def _resolve_origin(origin_ref: str | None) -> tuple[dict[str, Any] | None, str | None]:
    if origin_ref is None or not str(origin_ref).strip():
        return None, None
    reg = DB.resolve_registered_agent(str(origin_ref).strip())
    if reg:
        if reg["tipo"] == "web":
            DB.touch_agent_seen(reg["uuid"])
        return reg, None
    det = resolver_origen_rapido(str(origin_ref).strip())
    if det:
        return det, None
    return None, json.dumps(
        {"estado": "ERROR", "error": "ORIGEN_NO_REGISTRADO", "como_arreglar": "register_claude_chat(name=...) o usa un ID/nombre real"},
        ensure_ascii=False,
    )


def _origin_prefix(origin_row: dict[str, Any] | None) -> str:
    if not origin_row:
        return ""
    plat = origin_row.get("plataforma") or origin_row.get("tipo")
    uid = origin_row["uuid"]
    name = origin_row["nombre"]
    if plat and plat != "web":
        return f'[GUARDIÁN · origen {name} ({plat}) · {uid} · responder: talk_to_chat(target="{uid}", platform="{plat}", prompt="<texto>")]\n'
    return f'[GUARDIÁN · origen {name} · {uid} · responder: reply_to_claude("{uid}", "<texto>")]\n'


def _prepend_origin_preserving_directive(origin_row: dict[str, Any] | None, prompt: str) -> str:
    if not origin_row:
        return prompt
    pref = _origin_prefix(origin_row)
    if (prompt or "").startswith("[["):
        nl = prompt.find("\n")
        if nl != -1:
            return prompt[: nl + 1] + pref + prompt[nl + 1 :]
    return pref + prompt


def _with_inbox_notice(resp: str, origin_row: dict[str, Any] | None) -> str:
    if origin_row and origin_row.get("tipo") == "web":
        return DB.attach_inbox_notice(resp, origin_row["uuid"])
    return resp


def _deliver_to_registered(row: dict[str, Any], text: str, sender_label: str, ticket8: str | None = None, message_id: str | None = None) -> str:
    if not isinstance(text, str) or not text.strip():
        return json.dumps({"estado": "ERROR", "error": "TEXTO_VACIO"}, ensure_ascii=False)
    header = f"[GUARDIÁN · respuesta · de {sender_label} · ticket {ticket8 or 'sin ticket'} · para {row['nombre']} · {row['uuid']}]\n{text}"
    if row["tipo"] == "web":
        return json.dumps(DB.publish_message(header, row["uuid"], sender=sender_label, message_id=message_id, require_registered_web=True), ensure_ascii=False)
    cwd = row.get("cwd")
    if not cwd or not os.path.isdir(cwd):
        return json.dumps({"estado": "ERROR", "error": "SIN_CWD"}, ensure_ascii=False)
    return consultar_claude("[[GUARDIAN desacoplado]]\n" + header, resume=row["uuid"], cwd=cwd)


class GuardianDaemon:
    """Núcleo orquestador del proceso demonio `guardiand`."""

    def __init__(self, pipe_name: str = PIPE_NAME):
        self.pipe_name = pipe_name
        self.started_at = utc_now_iso()
        self.started_mono = time.monotonic()
        self._mutex = KernelSingletonMutex()
        self._stop_ev = threading.Event()
        self._gc_thread: threading.Thread | None = None
        self._rpc_server: NamedPipeRPCServer | None = None
        self._rpc_calls = 0

    def adopt_surviving_processes(self) -> dict[str, int]:
        """Al arrancar, reconcilia la tabla `managed_processes`: conserva agentes reales vivos y cierra muertos."""
        running = DB.list_running_managed_processes()
        adopted = 0
        cleaned = 0
        for row in running:
            pid = int(row["pid"])
            ct = int(row["create_time_100ns"])
            if is_pid_alive_verified(pid, ct):
                adopted += 1
            else:
                DB.mark_process_exited(pid, ct, None, status="EXITED_WHILE_DOWN")
                cleaned += 1
        return {"adopted_alive": adopted, "cleaned_exited": cleaned}

    def start(self, require_singleton: bool = True) -> bool:
        CFG.ensure_initialized()
        DB.ensure_schema()
        if require_singleton and not self._mutex.acquire():
            return False

        adoption = self.adopt_surviving_processes()
        DB.append_audit("daemon", "boot", f"pid={os.getpid()}", json.dumps(adoption))

        self._rpc_server = NamedPipeRPCServer(handler=self.handle_rpc, pipe_name=self.pipe_name)
        self._rpc_server.start(accept_workers=6)
        SHIELD.start()
        WATCHDOG.start()

        self._stop_ev.clear()
        self._gc_thread = threading.Thread(target=self._gc_loop, name="guardian-gc", daemon=True)
        self._gc_thread.start()

        STATE_DIR.mkdir(parents=True, exist_ok=True)
        ident = os.getpid()
        (STATE_DIR / "daemon.json").write_text(
            json.dumps({"pid": ident, "pipe": self.pipe_name, "started_at": self.started_at, "version": __version__}, indent=2),
            encoding="utf-8",
        )
        return True

    def stop(self) -> None:
        self._stop_ev.set()
        if self._rpc_server is not None:
            self._rpc_server.stop()
            self._rpc_server = None
        WATCHDOG.stop()
        SHIELD.stop()
        GROK_WORKER.close()
        self._mutex.release()

    def run_forever(self) -> int:
        if not self.start(require_singleton=True):
            logger.info("Otra instancia de Guardián ya posee el mutex del kernel.")
            return 0

        def _sig_handler(_signum: int, _frame: Any) -> None:
            self._stop_ev.set()

        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(ValueError):
                signal.signal(sig, _sig_handler)

        try:
            while not self._stop_ev.is_set():
                self._stop_ev.wait(timeout=1.0)
        finally:
            self.stop()
        return 0

    def _gc_loop(self) -> None:
        while not self._stop_ev.is_set():
            interval = float(CFG.get().get("gc", {}).get("interval_s", 1800))
            self._stop_ev.wait(timeout=max(60.0, interval))
            if self._stop_ev.is_set():
                break
            with contextlib.suppress(Exception):
                DB.run_gc()

    def build_health_report(self) -> dict[str, Any]:
        def _try_exe(n: str) -> str | None:
            with contextlib.suppress(Exception):
                return resolve_cli_exe(n)
            return None

        cursor_bin = None
        with contextlib.suppress(Exception):
            cursor_bin = resolve_cursor_argv()[0]

        gov = GOVERNOR.snapshot()
        grok_h = GROK_WORKER.credential_health()
        audit_ok, audit_n = DB.verify_audit_chain(limit=200)
        chronos_py, chronos_app = _chronos_paths()
        rieles = {
            "codex": {"exe": _try_exe("codex"), "relevo_py": load_relevo_module() is not None},
            "claude_code": {"exe": _try_exe("claude")},
            "cursor": {"exe": cursor_bin, "modes": ["ask", "agent"], "stdin_unlimited": True},
            "antigravity": {"exe": _try_exe("agy")},
            "grok_bot": grok_h,
            "chronos": {"python": Path(chronos_py).is_file(), "app": Path(chronos_app).is_dir()},
        }
        presentes = {
            "codex": bool(rieles["codex"]["exe"]),
            "claude_code": bool(rieles["claude_code"]["exe"]),
            "cursor": bool(rieles["cursor"]["exe"]),
            "antigravity": bool(rieles["antigravity"]["exe"]),
            "grok_bot": bool(grok_h["credentials_available"]),
            "chronos": bool(rieles["chronos"]["python"] and rieles["chronos"]["app"]),
        }
        return {
            "guardian": {
                "version": __version__,
                "pid": os.getpid(),
                "started_at": self.started_at,
                "uptime_s": round(time.monotonic() - self.started_mono, 1),
                "pipe": self.pipe_name,
                "rpc_calls_served": self._rpc_calls,
                "db_path": str(DB.db_path),
                "audit_chain_valid": audit_ok,
                "audit_entries_checked": audit_n,
                "config": CFG.health_meta(),
            },
            "puente": {
                "motor": "guardian_unified_daemon",
                "cargado": self.started_at,
                "recargas_en_caliente": CFG.health_meta()["reloads"],
                "error_de_recarga": CFG.health_meta()["last_error"],
            },
            "presentes": presentes,
            "host_memory": gov["host_memory"],
            "carriles": gov["carriles"],
            "shield": SHIELD.status(),
            "watchdog": WATCHDOG.status(),
            "alerts_open": len(DB.list_alerts(status="ABIERTA")),
            "managed_processes_running": len(DB.list_running_managed_processes()),
            "rieles": rieles,
        }

    # =========================================================================
    # DESPACHADOR RPC UNIFICADO (30 TOOLS LEGACY + 10 TOOLS GUARDIAN_*)
    # =========================================================================
    def handle_rpc(self, method: str, p: dict[str, Any], client_id: str) -> Any:
        self._rpc_calls += 1
        CFG.get()  # Hot-reload check en O(1) stat

        if method in ("ping", "salud_puente", "guardian_status"):
            rep = self.build_health_report()
            return rep if method == "ping" else json.dumps(rep, ensure_ascii=False, indent=2)

        # --- Registro y Buzón Retrocompatible + Universal ---
        if method == "register_claude_chat":
            try:
                row = DB.register_agent(
                    name=p["name"],
                    agent_uuid=p.get("chat_uuid"),
                    project=p.get("project"),
                    aliases=p.get("aliases"),
                    kind=p.get("kind", "web"),
                    platform=p.get("platform", "claude"),
                    cwd=p.get("cwd"),
                )
                return json.dumps(
                    {
                        "uuid": row["uuid"],
                        "nombre": row["nombre"],
                        "alias": row["alias"],
                        "tipo": row["tipo"],
                        "como_firmar": f"pasa origin='{row['uuid']}' en cada llamada",
                        "como_leer": f"read_claude_inbox('{row['uuid']}') o guardian_recv('{row['uuid']}')",
                    },
                    ensure_ascii=False,
                )
            except Exception as exc:
                return json.dumps({"estado": "ERROR", "error": str(exc)}, ensure_ascii=False)

        if method == "read_claude_inbox":
            try:
                return json.dumps(DB.read_inbox(p["recipient"], int(p.get("limit", 20)), require_registered_web=True), ensure_ascii=False)
            except Exception as exc:
                return json.dumps({"estado": "ERROR", "error": str(exc)}, ensure_ascii=False)

        if method == "ack_claude_message":
            try:
                return json.dumps(DB.ack_message(p["recipient"], p["message_id"], p["ack_token"], p["confirmation"]), ensure_ascii=False)
            except Exception as exc:
                return json.dumps({"estado": "ERROR", "error": str(exc)}, ensure_ascii=False)

        if method == "reply_to_claude":
            try:
                canon = str(uuid.UUID(str(p["chat_uuid"]).strip()))
            except Exception:
                return json.dumps({"estado": "ERROR", "error": "SOLO_UUID"}, ensure_ascii=False)
            row = DB.resolve_registered_agent(canon)
            if not row or row["uuid"] != canon:
                return json.dumps({"estado": "ERROR", "error": "UUID_NO_REGISTRADO"}, ensure_ascii=False)
            return _deliver_to_registered(row, p["text"], client_id, message_id=p.get("message_id"))

        if method == "reply_to_origin":
            entry = DB.find_astra_by_ticket_prefix(str(p.get("ticket") or ""))
            orig = (entry or {}).get("origen")
            if not orig:
                return json.dumps({"estado": "ERROR", "error": "TICKET_SIN_ORIGEN"}, ensure_ascii=False)
            row = DB.resolve_registered_agent(orig.get("uuid"))
            t8 = str((entry or {}).get("ticket") or "")[:8]
            who = str((entry or {}).get("chat") or "Agente")
            if row:
                return _deliver_to_registered(row, p["text"], who, ticket8=t8, message_id=p.get("message_id"))
            # Si el origen es un chat no-Claude (ej. Antigravity, Codex, Grok), publicar en su buzón universal y hablarle
            DB.publish_message(p["text"], str(orig.get("uuid")), sender=who)
            return hablar_con_chat(str(orig.get("uuid")), f"[GUARDIÁN · respuesta a ticket {t8} de {who}]\n{p['text']}", platform=str(orig.get("plataforma") or "auto"))

        if method == "get_reply":
            raw_t = str(p.get("ticket") or "").strip().lower()
            try:
                if uuid.UUID(raw_t).hex != raw_t:
                    raise ValueError()
            except Exception:
                return json.dumps({"estado": "ERROR", "error": "Ticket inválido"}, ensure_ascii=False)
            row_t = DB.get_ticket(raw_t)
            if row_t:
                if row_t["status"] == "EN_CURSO":
                    resp = json.dumps({"estado": "EN_CURSO", "ticket": raw_t, "progreso": row_t["progress_text"]}, ensure_ascii=False)
                elif row_t["status"] == "ERROR":
                    resp = json.dumps({"estado": "ERROR", "ticket": raw_t, "error": row_t["error_text"]}, ensure_ascii=False)
                else:
                    resp = row_t["result_text"] or ""
            else:
                leg_resp = CFG.legacy_path("respuestas_dir")
                f_md = (leg_resp / f"{raw_t}.md") if leg_resp else None
                f_pend = (leg_resp / f"{raw_t}.pendiente") if leg_resp else None
                if f_md and f_pend and f_md.is_file() and f_pend.is_file() and f_pend.read_text(encoding="utf-8") == "TERMINADO":
                    resp = f_md.read_text(encoding="utf-8")
                else:
                    resp = json.dumps({"estado": "INTERRUMPIDO" if (f_pend and f_pend.exists()) else "NO_ENCONTRADO", "ticket": raw_t}, ensure_ascii=False)
            rec = p.get("inbox_recipient")
            return DB.attach_inbox_notice(resp, rec) if DB.is_web_coordinator(rec) else resp

        # --- Descubrimiento y Mapeo ---
        if method == "list_chats":
            return listar_chats(plataforma=p.get("platform", "all"), filtro=p.get("filter_query"), limit=int(p.get("limit", 200)))

        if method == "map_all_agents":
            return mapear_todos_los_agentes(
                filtro=p.get("filter_query"),
                refresh_grok=bool(p.get("refresh_grok", True)),
                include_quotas=bool(p.get("include_quotas", True)),
            )

        if method == "get_ai_quotas":
            return consultar_cuotas(refresh=bool(p.get("refresh", False)), formato=p.get("format", "markdown"))

        # --- Los 5 Rieles de Conversación ---
        if method == "ask_claude":
            orig, err = _resolve_origin(p.get("origin"))
            if err:
                return err
            pr = _prepend_origin_preserving_directive(orig, p["prompt"])
            res_sid = p.get("resume_session_id")
            if DB.is_web_coordinator(res_sid):
                out = consultar_claude(pr, resume=res_sid, message_id=p.get("message_id"))
            else:
                out = dispatch_async_ticket(
                    consultar_claude,
                    pr,
                    resume=res_sid,
                    cwd=p.get("cwd"),
                    message_id=p.get("message_id"),
                    timeout_s=float(p.get("timeout_s", 3600)),
                    espera_s=float(p.get("espera_s", 50)),
                    ticket_platform="claude",
                    target_id=str(res_sid or "new"),
                    origin=orig,
                )
            return _with_inbox_notice(out, orig)

        if method == "ask_chatgpt":
            orig, err = _resolve_origin(p.get("origin"))
            if err:
                return err
            pr = _prepend_origin_preserving_directive(orig, p["prompt"])
            res_sid = p.get("resume_session_id")
            out = dispatch_async_ticket(
                consultar_gpt,
                pr,
                resume=res_sid,
                cwd=p.get("cwd"),
                timeout_s=float(p.get("timeout_s", 3600)),
                espera_s=float(p.get("espera_s", 50)),
                ticket_platform="codex",
                target_id=str(res_sid or "new"),
                origin=orig,
            )
            return _with_inbox_notice(out, orig)

        if method == "ask_astra":
            orig, err = _resolve_origin(p.get("origin"))
            if err:
                return err
            def_astra = str((CFG.get().get("default_astra") or {}).get("name") or "Astra")
            out = dispatch_astra_managed(
                p["prompt"],
                chat=p.get("chat") or def_astra,
                espera_s=float(p.get("espera_s", 50)),
                reemplazar=bool(p.get("reemplazar", False)),
                enqueue=bool(p.get("enqueue", False)),
                origin=orig,
            )
            rec = p.get("inbox_recipient") or (orig["uuid"] if (orig and orig.get("tipo") == "web") else None)
            return DB.attach_inbox_notice(out, rec) if (rec and DB.is_web_coordinator(rec)) else out

        if method == "estado_astra":
            def_astra = str((CFG.get().get("default_astra") or {}).get("name") or "Astra")
            chat = p.get("chat") or def_astra
            sid, log_p = sesion_astra(chat)
            if not sid:
                return json.dumps({"estado": "ERROR", "error": f"chat no resuelto: {chat}"}, ensure_ascii=False)
            turn_open = codex_turn_in_progress(log_p) if log_p else None
            st = DB.reconcile_astra(sid, turn_open=turn_open)
            return json.dumps(
                {
                    "chat": chat,
                    "sid": sid,
                    "turno_abierto": turn_open,
                    "cola_fifo_pendiente": DB.session_queue_depth("codex", sid),
                    "vigente": st,
                    "libre": not (st and st.get("estado") in ("ENVIADO", "TOMADO", "RECIBIDO", "EN_CURSO", "BLOQUEO")),
                },
                ensure_ascii=False,
            )

        if method == "anular_pendientes":
            chat = p["chat"]
            sid, _ = sesion_astra(chat)
            if not sid:
                return json.dumps({"estado": "ERROR", "error": f"chat no resuelto: {chat}"}, ensure_ascii=False)
            v = DB.cancel_astra_in_flight(sid, p.get("motivo", "anulado por coordinador"))
            return json.dumps({"estado": "ANULADO" if v else "NADA_EN_VUELO", "chat": chat, "vigente": v}, ensure_ascii=False)

        if method == "astra_acuse":
            chat = p["chat"]
            est = str(p["estado"]).strip().upper()
            if est not in ACUSES_ASTRA:
                return json.dumps({"estado": "ERROR", "error": f"estado debe ser uno de {ACUSES_ASTRA}"}, ensure_ascii=False)
            sid, _ = sesion_astra(chat)
            if not sid:
                return json.dumps({"estado": "ERROR", "error": f"chat no resuelto: {chat}"}, ensure_ascii=False)
            curr = DB.get_astra_state(sid) or {}
            t_in = str(p["ticket"]).strip().lower()
            full_t = curr.get("ticket") if str(curr.get("ticket") or "").startswith(t_in) else t_in
            ok_m = DB.mark_astra_state(sid, str(full_t), est, str(p.get("detalle") or ""))
            coord_inbox = str((CFG.get().get("default_astra") or {}).get("coordinator_inbox") or "coordinator")
            DB.publish_message(f"{est} · {chat} · ticket {str(full_t)[:8]} · {p.get('detalle', '')}".strip(), coord_inbox, sender=chat)
            return json.dumps({"estado": "OK", "ticket": str(full_t)[:8], "vigente": ok_m, "publicado_al_coordinador": True}, ensure_ascii=False)

        if method == "ask_cursor":
            orig, err = _resolve_origin(p.get("origin"))
            if err:
                return err
            pr = _prepend_origin_preserving_directive(orig, p["prompt"])
            out = dispatch_async_ticket(
                consultar_cursor,
                pr,
                model=p.get("model"),
                resume=p.get("resume_chat_id"),
                workspace=p.get("workspace"),
                mode=p.get("mode"),
                espera_s=float(p.get("espera_s", 50)),
                ticket_platform="cursor",
                target_id=str(p.get("resume_chat_id") or "new"),
                origin=orig,
            )
            return _with_inbox_notice(out, orig)

        if method == "ask_antigravity":
            orig, err = _resolve_origin(p.get("origin"))
            if err:
                return err
            pr = _prepend_origin_preserving_directive(orig, p["prompt"])
            out = dispatch_async_ticket(
                consultar_antigravity,
                pr,
                conversation=p.get("conversation_id"),
                cwd=p.get("cwd"),
                timeout_s=float(p.get("timeout_s", 3600)),
                espera_s=float(p.get("espera_s", 50)),
                ticket_platform="antigravity",
                target_id=str(p.get("conversation_id") or "new"),
                origin=orig,
            )
            return _with_inbox_notice(out, orig)

        if method == "ask_grok":
            orig, err = _resolve_origin(p.get("origin"))
            if err:
                return err
            pr = _prepend_origin_preserving_directive(orig, p["prompt"])
            out = dispatch_async_ticket(
                consultar_grok,
                pr,
                target=p.get("target", "Capataz"),
                espera_s=float(p.get("espera_s", 50)),
                ticket_platform="grok",
                target_id=str(p.get("target", "Capataz")),
                origin=orig,
            )
            return _with_inbox_notice(out, orig)

        if method == "read_grok_thread":
            return leer_hilo_grok(target=p.get("target", "Capataz"), limit=int(p.get("limit", 10)))

        if method == "talk_to_chat":
            orig, err = _resolve_origin(p.get("origin"))
            if err:
                return err
            orig_id = orig["uuid"] if orig else None
            info = detectar_plataforma_chat(p["target"], p.get("platform", "auto"))
            if info and es_astra(info):
                if orig_id and orig_id.casefold() == str(info["id"]).casefold():
                    return json.dumps({"estado": "ERROR", "error": "AUTO_DESTINO"}, ensure_ascii=False)
                return dispatch_astra_managed(
                    p["prompt"],
                    chat=info["id"],
                    espera_s=float(p.get("espera_s", 50)),
                    enqueue=bool(p.get("enqueue", False)),
                    origin=orig,
                )
            out = dispatch_async_ticket(
                hablar_con_chat,
                p["target"],
                _prepend_origin_preserving_directive(orig, p["prompt"]),
                platform=p.get("platform", "auto"),
                cwd=p.get("cwd"),
                timeout_s=float(p.get("timeout_s", 3600)),
                origen_id=orig_id,
                forzar=bool(p.get("force", False)),
                espera_s=float(p.get("espera_s", 50)),
                ticket_platform=(info or {}).get("platform", "auto"),
                target_id=str((info or {}).get("id") or p["target"]),
                origin=orig,
            )
            return _with_inbox_notice(out, orig)

        if method == "read_chat_thread":
            return leer_hilo_chat(target=p["target"], platform=p.get("platform", "auto"), limit=int(p.get("limit", 10)))

        # --- PowerShell y Chronos ---
        if method == "run_powershell":
            return dispatch_powershell(
                p["command"],
                cwd=p.get("cwd"),
                timeout_s=float(p.get("timeout_s", 300)),
                espera_s=float(p.get("espera_s", 50)),
                confirmado=bool(p.get("confirmado", False)),
                role=p.get("role", "FULLSTACK_RELEASE"),
                assigned_worktree=p.get("assigned_worktree"),
                actor=client_id,
            )

        if method == "chronos_doctor":
            return _invoke_chronos(["doctor"] + (["--fix"] if p.get("fix", True) else []), 180.0)
        if method == "chronos_run":
            args = ["run", p["instruction"], "--project", p.get("project", "default"), "--provider", p.get("provider", "auto"), "--mode", p.get("mode", "workspace"), "--max-attempts", str(p.get("max_attempts", 3))]
            if p.get("verify"):
                args += ["--verify", p["verify"]]
            if p.get("simulate_exec"):
                args.append("--simulate-exec")
            if not p.get("isolate_worktree", True):
                args.append("--no-isolate-worktree")
            return _invoke_chronos(args, 600.0)
        if method == "chronos_dag":
            args = ["dag", p["mission"], "--project", p.get("project", "default"), "--provider", p.get("provider", "auto"), "--mode", p.get("mode", "workspace"), "--max-attempts", str(p.get("max_attempts", 3))]
            if p.get("verify"):
                args += ["--verify", p["verify"]]
            if p.get("simulate_exec"):
                args.append("--simulate-exec")
            if not p.get("isolate_worktree", True):
                args.append("--no-isolate-worktree")
            return _invoke_chronos(args, 900.0)
        if method == "chronos_status":
            return _invoke_chronos(["logs", p["task_id"]] if p.get("task_id") else ["status"], 300.0)
        if method == "chronos_cancel":
            return _invoke_chronos(["cancel", p["task_id"], "--reason", p.get("reason", "operator_cancel")], 300.0)
        if method == "chronos_lessons":
            args = ["lessons"] + (["--project", p["project"]] if p.get("project") else []) + (["--category", p["category"]] if p.get("category") else [])
            return _invoke_chronos(args, 300.0)
        if method == "chronos_recipes":
            args = ["recipes"] + (["--query", p["query"]] if p.get("query") else []) + (["--project", p["project"]] if p.get("project") else [])
            return _invoke_chronos(args, 300.0)

        # =====================================================================
        # NUEVAS HERRAMIENTAS POTENCIADAS `guardian_*`
        # =====================================================================
        if method == "guardian_dispatch":
            plat = str(p.get("platform") or "auto").lower()
            role_hint = str(p.get("role_hint") or "constructor")
            if plat == "auto":
                plat = pick_best_platform_by_quota(role_hint)
            orig, err = _resolve_origin(p.get("origin"))
            if err:
                return err
            pr = _prepend_origin_preserving_directive(orig, p["prompt"])
            tgt = p.get("target")
            wait_s = float(p.get("espera_s", 50))
            t_out = float(p.get("timeout_s", 3600))
            if plat in ("astra", "codex-astra") or (plat == "codex" and tgt and es_astra(detectar_plataforma_chat(tgt, "codex"))):
                def_astra = str((CFG.get().get("default_astra") or {}).get("name") or "Astra")
                return dispatch_astra_managed(pr, chat=str(tgt or def_astra), espera_s=wait_s, enqueue=bool(p.get("enqueue", True)), reemplazar=bool(p.get("reemplazar", False)), origin=orig)
            if plat == "claude":
                return dispatch_async_ticket(consultar_claude, pr, resume=tgt, cwd=p.get("cwd"), timeout_s=t_out, espera_s=wait_s, ticket_platform="claude", target_id=str(tgt or "new"), origin=orig)
            if plat in ("codex", "gpt"):
                return dispatch_async_ticket(consultar_gpt, pr, resume=tgt, cwd=p.get("cwd"), timeout_s=t_out, espera_s=wait_s, ticket_platform="codex", target_id=str(tgt or "new"), origin=orig)
            if plat == "antigravity":
                return dispatch_async_ticket(consultar_antigravity, pr, conversation=tgt, cwd=p.get("cwd"), timeout_s=t_out, espera_s=wait_s, ticket_platform="antigravity", target_id=str(tgt or "new"), origin=orig)
            if plat == "cursor":
                return dispatch_async_ticket(consultar_cursor, pr, resume=tgt, workspace=p.get("cwd"), mode=p.get("mode", "ask"), timeout_s=t_out, espera_s=wait_s, ticket_platform="cursor", target_id=str(tgt or "new"), origin=orig)
            if plat == "grok":
                return dispatch_async_ticket(consultar_grok, pr, target=str(tgt or "Capataz"), espera_s=wait_s, ticket_platform="grok", target_id=str(tgt or "Capataz"), origin=orig)
            return json.dumps({"estado": "ERROR", "error": f"plataforma desconocida: {plat}"}, ensure_ascii=False)

        if method == "guardian_await":
            tickets = p.get("tickets") or []
            states = DB.wait_tickets(tickets, mode=str(p.get("mode", "all")), timeout_s=float(p.get("timeout_s", 50)))
            return json.dumps({"ok": True, "tickets": states}, indent=2, ensure_ascii=False)

        if method == "guardian_swarm":
            return swarm_dispatch(
                p.get("tasks") or [],
                max_concurrency=int(p.get("max_concurrency", 8)),
                timeout_s=float(p.get("timeout_s", 1800)),
                repo_root=p.get("repo_root"),
            )

        if method == "guardian_send":
            res = DB.publish_message(
                body=p["text"],
                recipient=p["recipient"],
                sender=str(p.get("sender") or client_id),
                topic=p.get("topic"),
                priority=int(p.get("priority", 10)),
                message_id=p.get("message_id"),
                payload=p.get("payload"),
                require_registered_web=False,
            )
            return json.dumps(res, ensure_ascii=False)

        if method == "guardian_recv":
            if p.get("ack_message_id") and p.get("ack_token"):
                return json.dumps(
                    DB.ack_message(p["recipient"], p["ack_message_id"], p["ack_token"], p.get("confirmation", "OK")),
                    ensure_ascii=False,
                )
            res = DB.read_inbox(
                recipient=p["recipient"],
                limit=int(p.get("limit", 20)),
                topic=p.get("topic"),
                wait_s=float(p.get("wait_s", 0.0)),
                require_registered_web=False,
            )
            return json.dumps(res, indent=2, ensure_ascii=False)

        if method == "guardian_blob_put":
            return json.dumps(DB.put_blob(p["content"], label=str(p.get("label") or ""), ttl_hours=p.get("ttl_hours")), ensure_ascii=False)

        if method == "guardian_blob_get":
            sha = str(p.get("sha256") or "").strip()
            txt = DB.get_blob_text(sha)
            if txt is None:
                return json.dumps({"ok": False, "error": "BLOB_NO_ENCONTRADO_O_EXPIRADO"}, ensure_ascii=False)
            return json.dumps({"ok": True, "sha256": sha, "content": txt}, ensure_ascii=False)

        if method == "guardian_watch_ctl":
            act = str(p.get("action") or "status").lower()
            if act == "register":
                return json.dumps(WATCHDOG.register_task(p.get("task") or {}), ensure_ascii=False)
            if act == "remove":
                return json.dumps({"ok": WATCHDOG.remove_task(str(p.get("task_id") or ""))}, ensure_ascii=False)
            if act == "run_now":
                return json.dumps(WATCHDOG.run_cycle(trigger="manual_rpc"), indent=2, ensure_ascii=False)
            if act == "alerts":
                return json.dumps({"alerts": DB.list_alerts(status=p.get("status", "ABIERTA"))}, indent=2, ensure_ascii=False)
            return json.dumps(WATCHDOG.status(), indent=2, ensure_ascii=False)

        if method == "guardian_shield_ctl":
            act = str(p.get("action") or "status").lower()
            if act == "diagnose":
                return json.dumps(SHIELD.run_cycle(dry_run=True), indent=2, ensure_ascii=False)
            if act == "run_now":
                return json.dumps(SHIELD.run_cycle(dry_run=False), indent=2, ensure_ascii=False)
            if act == "audit_verify":
                ok_a, cnt = DB.verify_audit_chain(limit=int(p.get("limit", 500)))
                return json.dumps({"ok": ok_a, "checked_entries": cnt}, ensure_ascii=False)
            if act == "gc":
                return json.dumps(DB.run_gc(), indent=2, ensure_ascii=False)
            return json.dumps(SHIELD.status(), indent=2, ensure_ascii=False)

        raise ValueError(f"Método RPC desconocido en Guardián: {method!r}")


def main() -> int:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[logging.FileHandler(LOGS_DIR / "daemon.log", encoding="utf-8")],
    )
    daemon = GuardianDaemon()
    return daemon.run_forever()


if __name__ == "__main__":
    sys.exit(main())
