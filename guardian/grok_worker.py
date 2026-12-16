"""Worker Persistente en Caliente para Grok Bot (`GrokBotService` Connect RPC + DPAPI nativo en C).

Elimina el arranque frío por mensaje de `node.exe gbot-cli.mjs` + `powershell.exe` DPAPI:
  - Desencripta `Grok Bot/sand-secrets.json` + `Local State` con `CryptUnprotectData` (ctypes) y `AESGCM` (< 0.5 ms).
  - Mantiene un pool persistente HTTP Keep-Alive (`httpx.Client`) hacia `https://api2.cursor.sh/aiserver.v1.GrokBotService`.
  - Unifica la flota viva (`ListGrokBotAgents`) con el catálogo histórico de 52 agentes y permite observar hilos para el Vigilante.

Implementa Mejoras #10 y #20.
"""
from __future__ import annotations

import base64
import datetime
import json
import os
import re
import threading
import time
import unicodedata
import uuid
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import CFG, redact_secrets
from .win32_kernel import dpapi_unprotect

CURSOR_API_BASE = "https://api2.cursor.sh/aiserver.v1.GrokBotService"
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


def _configured_grok_catalog() -> list[dict[str, Any]]:
    cat = CFG.get().get("grok_bots_catalog")
    return [b for b in cat if isinstance(b, dict) and b.get("id") and b.get("name")] if isinstance(cat, list) else []


def _norm(text: str | None) -> str:
    if not text:
        return ""
    s = unicodedata.normalize("NFD", str(text).strip().lower())
    return "".join(c for c in s if unicodedata.category(c) != "Mn")


def _extract_token_from_json_obj(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        return None
    for k, v in obj.items():
        if k == "CURSOR_ACCESS_TOKEN" and isinstance(v, str) and v.strip():
            return v.strip()
        if isinstance(v, dict):
            nested = _extract_token_from_json_obj(v)
            if nested:
                return nested
    return None


def _decrypt_sand_secrets_native() -> str | None:
    """Desencripta `Grok Bot/sand-secrets.json` en < 0.5 ms con CryptUnprotectData + AES-256-GCM en Python puro."""
    appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
    sand_dir = appdata / "Grok Bot"
    secrets_file = sand_dir / "sand-secrets.json"
    local_state_file = sand_dir / "Local State"
    if not secrets_file.is_file() or not local_state_file.is_file():
        return None
    try:
        ls = json.loads(local_state_file.read_text(encoding="utf-8-sig"))
        enc_key_b64 = ((ls.get("os_crypt") or {}).get("encrypted_key")) or ""
        if not enc_key_b64:
            return None
        enc_buf = base64.b64decode(enc_key_b64)
        dpapi_blob = enc_buf[5:] if enc_buf.startswith(b"DPAPI") else enc_buf
        master_key = dpapi_unprotect(dpapi_blob)
        aes = AESGCM(master_key)

        secrets_map = json.loads(secrets_file.read_text(encoding="utf-8-sig"))
        if not isinstance(secrets_map, dict):
            return None

        def _dec_entry(val: Any) -> str | None:
            if not isinstance(val, str) or not val:
                return None
            raw = base64.b64decode(val)
            if not raw.startswith(b"v10") or len(raw) < 32:
                return None
            nonce = raw[3:15]
            ciphertext_and_tag = raw[15:]
            return aes.decrypt(nonce, ciphertext_and_tag, None).decode("utf-8")

        direct = _dec_entry(secrets_map.get("cursor-access-token"))
        if direct and direct.strip():
            return direct.strip()

        accounts_raw = _dec_entry(secrets_map.get("cursor-accounts"))
        if accounts_raw:
            parsed = json.loads(accounts_raw)
            active_id = parsed.get("activeAccountId")
            acc_raw = parsed.get("accounts")
            acc_list = acc_raw if isinstance(acc_raw, list) else list((acc_raw or {}).values())
            chosen = next((a for a in acc_list if isinstance(a, dict) and a.get("id") in (active_id, a.get("accountId"))), None)
            if not chosen and acc_list and isinstance(acc_list[0], dict):
                chosen = acc_list[0]
            if chosen:
                tok = chosen.get("accessToken") or chosen.get("cursorAccessToken")
                if isinstance(tok, str) and tok.strip():
                    return tok.strip()
            if active_id:
                tok2 = _dec_entry(secrets_map.get(f"cursor-account:{active_id}:access-token"))
                if tok2 and tok2.strip():
                    return tok2.strip()
        for k, v in secrets_map.items():
            if "access-token" in str(k):
                dec = _dec_entry(v)
                if dec and dec.strip():
                    return dec.strip()
    except Exception:
        return None
    return None


def _detect_client_version() -> str:
    appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
    st_file = appdata / "Grok Bot" / "desktop-status.json"
    if st_file.is_file():
        try:
            obj = json.loads(st_file.read_text(encoding="utf-8-sig"))
            ver = obj.get("appVersion")
            if isinstance(ver, str) and ver.strip():
                return ver.strip()
        except Exception:
            pass
    return "1.0.3"


class WarmGrokWorker:
    """Cliente persistente Keep-Alive para Grok Bot con rotación de tokens y catálogo unificado en RAM."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._client: httpx.Client | None = None
        self._token_cache: tuple[float, list[tuple[str, str]]] = (0.0, [])
        self._agents_cache: dict[str, Any] = {"ts": 0.0, "items": [], "live_info": {"ok": None, "error": None, "vivos": 0, "utc": None}}
        self._client_version = _detect_client_version()

    def _http(self) -> httpx.Client:
        with self._lock:
            if self._client is None:
                self._client = httpx.Client(
                    base_url=CURSOR_API_BASE,
                    timeout=httpx.Timeout(35.0, connect=8.0),
                    limits=httpx.Limits(max_keepalive_connections=8, max_connections=24, keepalive_expiry=120.0),
                )
            return self._client

    def close(self) -> None:
        with self._lock:
            if self._client is not None:
                self._client.close()
                self._client = None

    def candidate_tokens(self, force_refresh: bool = False) -> list[tuple[str, str]]:
        """Devuelve lista ordenada `[(source_label, bearer_token)]` sin exponer jamás valores."""
        now = time.time()
        with self._lock:
            if not force_refresh and self._token_cache[1] and (now - self._token_cache[0]) < 45.0:
                return list(self._token_cache[1])

        found: list[tuple[str, str]] = []
        seen: set[str] = set()

        def _add(label: str, tok: str | None) -> None:
            if tok and tok.strip() and tok.strip() not in seen:
                seen.add(tok.strip())
                found.append((label, tok.strip()))

        # 1. .env en caliente (Guardián / Puente)
        _add("guardian.env", CFG.env_val("CURSOR_ACCESS_TOKEN"))

        # 2. Configs locales MCP y Cursor/auth.json
        appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
        home = Path.home()
        json_sources = [
            ("Cursor/auth.json", appdata / "Cursor" / "auth.json"),
            (".cursor/mcp.json", home / ".cursor" / "mcp.json"),
            ("Claude/claude_desktop_config.json", appdata / "Claude" / "claude_desktop_config.json"),
        ]
        for label, fp in json_sources:
            if not fp.is_file():
                continue
            try:
                obj = json.loads(fp.read_text(encoding="utf-8-sig"))
                if label == "Cursor/auth.json" and isinstance(obj, dict) and isinstance(obj.get("accessToken"), str):
                    _add(label, obj["accessToken"])
                else:
                    _add(label, _extract_token_from_json_obj(obj))
            except Exception:
                continue

        codex_toml = home / ".codex" / "config.toml"
        if codex_toml.is_file():
            try:
                raw_t = codex_toml.read_text(encoding="utf-8-sig")
                m = re.search(r'CURSOR_ACCESS_TOKEN\s*=\s*["\']([^"\'\r\n]+)["\']', raw_t)
                if m:
                    _add(".codex/config.toml", m.group(1))
            except Exception:
                pass

        # 3. Sesión DPAPI de Grok Bot Desktop
        _add("Grok Bot/sand-secrets.json", _decrypt_sand_secrets_native())

        with self._lock:
            self._token_cache = (now, found)
        return found

    def credential_health(self) -> dict[str, Any]:
        cands = self.candidate_tokens(force_refresh=False)
        return {
            "credentials_available": len(cands) > 0,
            "sources_detected": [label for label, _ in cands],
            "transport": "warm_keepalive_connect_rpc",
        }

    def _rpc(self, method: str, body: dict[str, Any]) -> tuple[bool, int, Any, str]:
        tokens = self.candidate_tokens(force_refresh=False)
        if not tokens:
            tokens = self.candidate_tokens(force_refresh=True)
        if not tokens:
            return False, 401, {}, "gbot_auth_missing: no se encontró CURSOR_ACCESS_TOKEN en ninguna fuente local"

        client = self._http()
        last_status = 0
        last_err = ""
        for idx, (src_label, tok) in enumerate(tokens):
            headers = {
                "content-type": "application/json",
                "connect-protocol-version": "1",
                "authorization": f"Bearer {tok}",
                "x-cursor-client-type": "sand",
                "x-cursor-client-version": self._client_version,
                "x-ghost-mode": "false",
                "x-request-id": str(uuid.uuid4()),
            }
            try:
                resp = client.post(f"/{method}", json=body, headers=headers)
                last_status = resp.status_code
                try:
                    data = resp.json() if resp.text else {}
                except ValueError:
                    data = {"raw": redact_secrets(resp.text, 300)}
                if resp.is_success:
                    return True, resp.status_code, data, src_label
                last_err = f"HTTP_{resp.status_code}"
                if resp.status_code not in (401, 403) or idx == len(tokens) - 1:
                    if resp.status_code in (401, 403):
                        self.candidate_tokens(force_refresh=True)
                    return False, resp.status_code, data, last_err
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {redact_secrets(str(exc), 160)}"
        return False, last_status, {}, last_err

    def unified_catalog(self, refresh: bool = False) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            if not refresh and self._agents_cache["items"] and (now - float(self._agents_cache["ts"])) < 60.0:
                return list(self._agents_cache["items"])

        static_cat = _configured_grok_catalog()
        by_id = {_norm(b["id"]): b for b in static_cat}
        by_name: dict[str, dict[str, Any]] = {}
        for b in static_cat:
            by_name[_norm(b["name"])] = b
            for al in b.get("aliases", []):
                by_name[_norm(al)] = b

        ok, status, data, err = self._rpc("ListGrokBotAgents", {})
        live_agents = data.get("agents") if (ok and isinstance(data, dict) and isinstance(data.get("agents"), list)) else []

        live_info = {
            "ok": bool(ok and live_agents),
            "error": None if (ok and live_agents) else (err or f"HTTP_{status}"),
            "vivos": len(live_agents),
            "utc": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat(),
        }

        unified: list[dict[str, Any]] = []
        seen_cat_ids: set[str] = set()
        seen_keys: set[str] = set()

        for ag in live_agents:
            if not isinstance(ag, dict):
                continue
            num_id = str(ag.get("id") or "").strip()
            ag_uuid = str(ag.get("agentId") or "").strip() or None
            leg_uuid = str(ag.get("legacyAgentId") or "").strip() or None
            raw_id = ag_uuid or leg_uuid or num_id
            name = str(ag.get("name") or raw_id).strip()

            cat = by_id.get(_norm(ag_uuid)) or by_id.get(_norm(leg_uuid)) or by_id.get(_norm(raw_id)) or by_name.get(_norm(name))
            aliases: list[str] = []
            if cat:
                seen_cat_ids.add(_norm(cat["id"]))
                for al in cat.get("aliases", []) + [cat["id"]]:
                    if al and _norm(al) not in {_norm(x) for x in aliases}:
                        aliases.append(al)
            for extra in (name, num_id, ag_uuid, leg_uuid):
                if extra and _norm(extra) not in {_norm(x) for x in aliases}:
                    aliases.append(str(extra))

            canon_id = cat["id"] if cat else raw_id
            dedup = f"{_norm(canon_id)}|{_norm(num_id)}|{_norm(name)}"
            if dedup in seen_keys:
                continue
            seen_keys.add(dedup)
            unified.append({
                "id": canon_id,
                "numeric_id": num_id or None,
                "agent_uuid": ag_uuid,
                "legacy_uuid": leg_uuid,
                "name": name,
                "aliases": aliases,
                "harness": ag.get("harness") or "temporal",
                "status": ag.get("status") or "active",
                "model": ag.get("model"),
                "source": "live_rpc+catalog" if cat else "live_rpc",
            })

        for b in static_cat:
            if _norm(b["id"]) in seen_cat_ids:
                continue
            unified.append({
                "id": b["id"],
                "numeric_id": None,
                "agent_uuid": None,
                "legacy_uuid": b["id"],
                "name": b["name"],
                "aliases": list(b.get("aliases", [])),
                "harness": "catalog",
                "status": "catalog",
                "model": None,
                "source": "static_catalog",
            })

        with self._lock:
            self._agents_cache = {"ts": time.time(), "items": unified, "live_info": live_info}
        return list(unified)

    def live_status_info(self) -> dict[str, Any]:
        with self._lock:
            info = dict(self._agents_cache["live_info"])
        if info.get("ok") is False:
            info["como"] = (
                f"la flota en vivo no respondió ({info.get('error')}); se muestra catálogo local. "
                "Si es HTTP_401, verifica sesión en Cursor."
            )
        return info

    def resolve_agent(self, target_ref: str | None) -> dict[str, Any]:
        ref = (target_ref or "Capataz").strip() or "Capataz"
        needle = _norm(ref)
        catalog = self.unified_catalog(refresh=False)
        for item in catalog:
            exact = {
                _norm(item.get("id")),
                _norm(item.get("numeric_id")),
                _norm(item.get("agent_uuid")),
                _norm(item.get("legacy_uuid")),
                _norm(item.get("name")),
            } | {_norm(a) for a in item.get("aliases", []) if a}
            exact.discard("")
            if needle in exact:
                return item
        for item in catalog:
            if needle in _norm(item.get("name")) or any(needle in _norm(a) for a in item.get("aliases", [])):
                return item
        # Si no estaba en caché, refrescar una vez contra la flota viva
        catalog = self.unified_catalog(refresh=True)
        for item in catalog:
            if needle in {_norm(item.get("id")), _norm(item.get("numeric_id")), _norm(item.get("agent_uuid")), _norm(item.get("name"))}:
                return item
        return {"id": ref, "numeric_id": ref if ref.isdigit() else None, "agent_uuid": ref if UUID_RE.match(ref) else None, "name": ref}

    def send_message(self, prompt: str, target: str = "Capataz") -> str:
        item = self.resolve_agent(target)
        candidates = [x for x in (item.get("agent_uuid"), item.get("numeric_id"), item.get("id")) if x]
        # Deduplicar preservando orden
        id_candidates = list(dict.fromkeys(str(c) for c in candidates))
        if not id_candidates:
            return f"[Error Grok] No se pudo resolver el bot '{target}'."

        msg_id = str(uuid.uuid4())
        sent_ms = str(int(time.time() * 1000))
        ok = False
        status = 0
        data: Any = {}
        err = ""
        chosen_id = id_candidates[0]

        for cid in id_candidates:
            chosen_id = cid
            ok, status, data, err = self._rpc(
                "SendGrokBotUserMessage",
                {"agentId": cid, "messageId": msg_id, "text": str(prompt or ""), "sentAtMs": sent_ms},
            )
            if ok or status != 404:
                break

        if not ok:
            detail = ""
            if isinstance(data, dict):
                detail = str(data.get("message") or data.get("error") or json.dumps(data, ensure_ascii=False)[:350])
            return f"[Error Grok] SendGrokBotUserMessage HTTP {status} ({err}): {redact_secrets(detail, 400)}"

        if isinstance(data, dict) and data.get("refusal"):
            ref_obj = data["refusal"]
            if isinstance(ref_obj, dict) and (ref_obj.get("failureCode") or ref_obj.get("message")):
                return f"[Error Grok] Rechazado: {redact_secrets(json.dumps(ref_obj, ensure_ascii=False), 400)}"

        delivery_raw = str((data or {}).get("delivery") or "")
        accepted = bool((data or {}).get("dispatched") or "ACCEPTED" in delivery_raw or "DUPLICATE" in delivery_raw)
        if not accepted:
            return f"[Error Grok] Envío no aceptado: {redact_secrets(json.dumps(data, ensure_ascii=False), 400)}"

        structured = {
            "delivery": "accepted",
            "transport": "guardian_warm_rpc",
            "target": {
                "id": chosen_id,
                "numericId": item.get("numeric_id"),
                "agentUuid": item.get("agent_uuid"),
                "name": item.get("name"),
            },
            "messageId": msg_id,
            "workflowId": (data or {}).get("workflowId"),
            "mode": (data or {}).get("mode"),
            "serverDelivery": delivery_raw or "ACCEPTED",
        }
        return json.dumps(
            {
                "content": [{"type": "text", "text": json.dumps(structured, indent=2, ensure_ascii=False)}],
                "structuredContent": structured,
            },
            indent=2,
            ensure_ascii=False,
        )

    def read_thread(self, target: str = "Capataz", limit: int = 10) -> str:
        item = self.resolve_agent(target)
        agent_id = item.get("numeric_id") or item.get("agent_uuid") or item.get("id")
        if not agent_id:
            return f"[Error Grok] No se pudo resolver el agente '{target}'."

        bounded = max(1, min(int(limit or 10), 100))
        ok, status, data, err = self._rpc(
            "ListGrokBotTranscriptEntries",
            {"agentId": str(agent_id), "limit": bounded},
        )
        if not ok or not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            return f"[Error Grok] ListGrokBotTranscriptEntries HTTP {status} ({err})"

        raw_entries = list(reversed(data["entries"]))
        decoded: list[dict[str, Any]] = []
        max_seq: str | None = None
        for entry in raw_entries:
            if not isinstance(entry, dict):
                continue
            body_obj: dict[str, Any] = {}
            b64_body = entry.get("body")
            if isinstance(b64_body, str) and b64_body:
                try:
                    body_obj = json.loads(base64.b64decode(b64_body).decode("utf-8", errors="replace"))
                except Exception:
                    body_obj = {}
            if entry.get("seq") is not None:
                max_seq = str(entry["seq"])
            txt = (
                body_obj.get("text")
                if isinstance(body_obj.get("text"), str)
                else body_obj.get("content")
                if isinstance(body_obj.get("content"), str)
                else body_obj.get("message")
                if isinstance(body_obj.get("message"), str)
                else ((body_obj.get("message") or {}).get("text") if isinstance(body_obj.get("message"), dict) else None)
            )
            decoded.append({
                "seq": entry.get("seq"),
                "entryId": entry.get("entryId") or body_obj.get("id"),
                "entryKind": entry.get("entryKind") or body_obj.get("kind"),
                "text": txt,
                **{k: v for k, v in body_obj.items() if k not in ("text",)},
            })

        structured = {
            "transport": "guardian_warm_rpc",
            "agentId": str(agent_id),
            "name": item.get("name"),
            "cursor": f"s{max_seq}" if max_seq else None,
            "entryCount": len(decoded),
            "entries": decoded,
        }
        return json.dumps(
            {
                "content": [{"type": "text", "text": f"{len(decoded)} entries (temporal seq={max_seq or '0'})"}],
                "structuredContent": structured,
            },
            indent=2,
            ensure_ascii=False,
        )


GROK_WORKER = WarmGrokWorker()
