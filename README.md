# GUARDIÁN (`v1.0.0`)

**Single-Daemon Multi-AI IPC Bus, Elastic 5-Rail Router, Event-Driven Kernel Watchdog & Zero-Trust Host Shield for Windows Workstations.**

`Guardián` fuses inter-agent communication (MCP Multi-Agent Bridge) and deterministic process/deliverable supervision (Watchdog + Host Shield) into a **single resident daemon (`guardiand`)**, eliminating multi-process split-brain locks, blind 60-second polling loops, temp-file thrashing, and spoofable process protections.

---

## Architecture

```mermaid
flowchart TB
    subgraph Clients["MCP Clients & CLI (Thin Proxies < 1.5 ms RTT)"]
        C1["Claude Desktop / Claude Code"]
        C2["OpenAI Codex / Agents"]
        C3["Antigravity (agy)"]
        C4["Cursor IDE / cursor-agent"]
        C5["Grok Bot Fleet"]
        CLI["guardianctl CLI"]
    end

    subgraph Daemon["GUARDIÁN · Resident Async Daemon (guardiand)"]
        IPC["Win32 Named Pipe Bus (\\.\pipe\guardian-bus)\nOwner-SID DACL + HMAC Auth"]
        Sec["Ring-0 & Role Capability Firewall\nCanonical Realpath (Junction-Aware)"]
        Router["Elastic 5-Rail Router + Quota Failover\nPer-Session FIFO Queues + Swarm Fan-Out"]
        PubSub["Universal P2P & Pub/Sub Mailbox\n0 ms Condition Wakeup + SHA-256 Blob Refs"]
        Watch["Event-Driven Watchdog\nReadDirectoryChangesW + 10s Forensic Wakeup"]
        Shield["Kernel Host Shield\nPer-Task Win32 Job Objects + Delta CPU/IO Probe"]
        DB[("SQLite WAL + mmap SSOT\nstate/guardian.db + SHA-256 Audit Chain")]
    end

    Clients <-->|"Framed JSON-RPC"| IPC
    IPC --> Sec
    Sec --> Router
    Sec --> PubSub
    Router <--> Watch
    Router <--> Shield
    Router <--> DB
    PubSub <--> DB
    Watch <--> DB
    Shield <--> DB
```

---

## Key Capabilities

1. **Zero Split-Brain Named-Pipe Architecture (`\\.\pipe\guardian-bus`):**
   - Every IDE loads an ultra-lightweight stdio proxy (`mcp_shim.py`) that authenticates via Win32 Owner-SID DACL + 256-bit HMAC against a single resident `guardiand` daemon.
   - Auto-starts `guardiand` transparently in `< 350 ms` if not already running.
2. **Transactional SQLite `WAL` + `mmap` SSOT (`state/guardian.db`):**
   - Replaces scattered JSON lockfiles and `.pendiente` markers with concurrent non-blocking WAL storage, SHA-256 hash-chained tamper-evident audit logging (`audit_chain`), and automatic Zstandard log rotation (`Hot GC`).
3. **Sub-Millisecond Inter-AI Pub/Sub & Zero-Copy Context Blobs:**
   - Universal peer-to-peer and `topic://` mailboxes across all AI families with `0 ms` event wakeup (`guardian_send` / `guardian_recv`).
   - Content-addressed Blob Store (`[[REF blob://<sha256>]]` and `[[REF file://...#L10-L80]]`) so orchestrators pass large diffs or logs to 10+ workers without re-serializing tens of kilobytes of tokens.
4. **Elastic Resource-Governed Concurrency & Per-Session FIFO Pipelines:**
   - Dynamically scales per-platform concurrency lanes according to live Windows `GetPerformanceInfo` Commit/RAM headroom and live 5h/7d AI quota rankings (`guardian_dispatch(platform="auto")`).
   - Queues sequential tasks per active session (`enqueue=True`) instead of rejecting callers when an agent is mid-turn, and supports parallel multi-agent map-reduce (`guardian_swarm`) with automated ephemeral Git Worktrees + `node_modules` NTFS Junctions.
5. **Event-Driven 5/5 Watchdog (`ReadDirectoryChangesW`) & 10-Second Forensic Wakeups:**
   - Observes session transcripts and daemon states across **Claude, Codex, Antigravity, Cursor (with unlimited `STDIN` prompts & `agent` mode), and Grok Bot (over warm Keep-Alive HTTP + native C `CryptUnprotectData` DPAPI)**.
   - Verifies deliverables via exact sentinel criteria (`criterio_entrega.py`) and wakes stopped agents within seconds, injecting exact missing-file or test-failure diagnostics.
6. **Kernel-Verified Process Lifecycle & Zero-Trust Role Sandboxing:**
   - Isolates every spawned task inside its own **Windows Job Object (`Local\GuardianJob_<id>`)** (surviving daemon restarts without `KILL_ON_JOB_CLOSE`, while guaranteeing 1-syscall cleanup of all grandchild processes on timeout or cancellation).
   - Verifies `(PID, CreationTime_100ns)` via `GetProcessTimes` before every termination (preventing PID-recycling kills) and grants Host Shield immunity strictly via kernel process tables and `QueryFullProcessImageNameW` (never spoofable `cmdline` substrings).
   - Separates technical AI prose (zero false positives when discussing `.env` or `auth.json`) from execution gating (`READONLY_AUDITOR`, `WORKTREE_CONSTRUCTOR`, `FULLSTACK_RELEASE`, `HOST_ADMIN`) over canonical realpaths.

---

## Quick Start (Windows 10/11 · Python 3.12+)

```powershell
# 1. Create virtual environment and install dependencies
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .

# 2. Copy and customize local configuration (gitignored)
Copy-Item guardian.example.json guardian.json

# 3. Install auto-start scheduled task & start daemon
powershell -ExecutionPolicy Bypass -File .\instalar-guardian.ps1

# 4. Check live health & run canonical Windows kernel/IPC test suite
.\guardianctl.cmd status
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p "test_*.py" -v
```

### MCP Client Configuration (`mcp_config.json` / `claude_desktop_config.json` / `.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "guardian": {
      "command": "C:\\path\\to\\Guardian\\.venv\\Scripts\\python.exe",
      "args": ["-B", "C:\\path\\to\\Guardian\\mcp_shim.py"]
    }
  }
}
```

---

## License

MIT © Giorgio Sacco
