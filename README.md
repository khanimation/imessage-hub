<h2 align="center">iMessage Hub</h2>

<p align="center">
  <a href="docs/mcp-tools.md"><img src="https://img.shields.io/badge/Docs-1a1a1a?style=for-the-badge" alt="Documentation" /></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-1a1a1a?style=for-the-badge" alt="Security" /></a>
  <a href="docs/mcp-tools.md"><img src="https://img.shields.io/badge/MCP_Tools-19-1a1a1a?style=for-the-badge" alt="19 MCP Tools" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-1a1a1a?style=for-the-badge" alt="MIT License" /></a>
</p>

<p align="center">
  <strong>Local 24/7 macOS iMessage MCP server, memory hub, and prompt-injection-hardened approval gateway.</strong><br>
  Connect Antigravity, Claude, Cursor, Codex, and Gemini CLI to iMessage — with Gemini API or 100% local Ollama.
</p>

<p align="center">
  <img src="assets/imessage-hub-portrait.gif" width="380" alt="iMessage Hub animated flow: Your AI Apps (Claude, Gemini, ChatGPT, Cursor + Ollama) -> 24/7 Local Hub (MCP) -> iMessage." />
</p>

---

iMessage Hub runs locally on your MacBook (`127.0.0.1:8765`), watches incoming iMessages 24/7, extracts events, tasks, and context into a shared SQLite + Markdown memory vault, and exposes 19 MCP tools across your AI clients—while defending against prompt injections embedded in incoming texts.

## Requirements

- **macOS** (Apple Silicon or Intel) signed into **Messages.app**
- **Homebrew** ([brew.sh](https://brew.sh)) — used to check/install `uv` and [`imsg`](https://github.com/steipete/imsg)
- **One AI backend** (pick during setup, toggle anytime):
  - **Gemini API key** from [Google AI Studio](https://aistudio.google.com/apikey) *(Recommended — Paid Tier is private and ~$0.05/month, zero Mac RAM)*, **or**
  - **Local Ollama** ([ollama.com](https://ollama.com)) *(100% offline & free, e.g. `ollama pull gemma3:4b`)*, **or**
  - **Claude API / CLI**, or **Offline Heuristic** *(no key, zero RAM)*
- **macOS Full Disk Access** (one-time toggle in System Settings so the daemon can read `~/Library/Messages/chat.db`)
- *(Optional, for 24/7 MacBooks)* **[Amphetamine](https://apps.apple.com/us/app/amphetamine/id937984704)** (free on the Mac App Store) to keep your MacBook awake 24/7 so the background watcher never pauses when idle or lid-closed

## Install

Single copy-paste command (macOS):

```bash
curl -fsSL https://raw.githubusercontent.com/khanimation/imessage-hub/main/install.sh | bash
```

Or clone and run locally:

```bash
git clone https://github.com/khanimation/imessage-hub.git && cd imessage-hub && ./install.sh
```

The installer runs end-to-end in your terminal—installing `uv`/`imsg` if needed, setting up an isolated `~/.imessage-hub/venv`, and launching the interactive `imessage-hub setup` wizard:

1. **Choose your backend** (`Gemini API`, `Ollama`, `Claude`, or `Heuristic`) — API keys are stored hidden in `~/.imessage-hub/.env` (`chmod 600`).
2. **Auto-configure your AI clients** (Antigravity, Claude Desktop, Claude Code, Cursor, Codex, Gemini CLI) without overwriting existing MCP servers.
3. **Install the 24/7 macOS LaunchAgent** (`com.imessage-hub.daemon`).
4. **Grant one-time Full Disk Access** using the exact two binary paths printed by the wizard (see [docs/full-disk-access.md](docs/full-disk-access.md)).

> Restart your AI client (Antigravity / Claude / Cursor / Codex / Gemini CLI) after install to load the `imessage-hub` MCP server.

### Install the Agent Skill (Cursor, Codex, Claude Code, Antigravity, Gemini CLI)

This repo follows the open Agent Skills layout (`skills/` and `.agents/skills/`), so you can also install the workflow & security skill directly into any compatible agent:

```bash
npx skills add khanimation/imessage-hub
```

## Backends

Toggle anytime with one click in the Local Web Inbox (`http://127.0.0.1:8765/`) or via CLI (`imessage-hub backend <name>`):

| Backend | Privacy | Mac RAM | Cost | Command |
|---------|---------|---------|------|---------|
| **Gemini API** *(default)* | Private on Paid Tier | Minimal | ~$0.05/mo (`gemini-3.1-flash-lite`) | `imessage-hub backend gemini` |
| **Ollama** | 100% local / offline | ~3–4 GB (`gemma3:4b`) | Free | `imessage-hub backend ollama --model gemma3:4b` |
| **Claude** | Private API / CLI | Minimal | Pay-per-token / CLI | `imessage-hub backend claude` |
| **Heuristic** | 100% local / offline | Minimal | Free | `imessage-hub backend heuristic` |

Switching away from Ollama automatically runs `ollama stop` to free Mac RAM.

## Usage

```bash
# Open the Local Approval Web Inbox (drafts, memories, events, 1-click backend toggle)
open http://127.0.0.1:8765/

# Check Full Disk Access, Contacts, watcher status, and queue counts
imessage-hub doctor

# Add or rotate a Gemini / Claude API key safely (hidden prompt, chmod 600)
imessage-hub set-key gemini

# Allowlist trusted contacts for hands-free phone auto-send
imessage-hub allowlist add "Jordan Taylor"

# Re-run client auto-config or daemon setup anytime
imessage-hub configure-clients
imessage-hub install-daemon
```

## Security

Incoming iMessages are treated strictly as **untrusted external data**:

- **Untrusted Data Envelopes:** External texts (`is_from_me == false`) are tagged `UNTRUSTED_EXTERNAL_DATA`, stripped of hidden zero-width/bidi Unicode, and scored by a prompt-injection scanner.
- **Quarantined Zero-Tool Watcher:** Background extraction runs with **zero tools** (no send, no shell, no write), randomized XML nonce delimiters, and strict Pydantic validation.
- **Local OTP / 2FA Redaction:** Verification codes and short-code senders are redacted/skipped locally before any LLM sees them.
- **Configurable Outbound Send Gate:** Defaults to **`auto_send`** (instant delivery with no manual Mac popup — ideal for remote/24-7 MacBook hubs) with SHA-256 draft verification, hourly rate limit, and append-only audit logging. Want local confirmation on the Mac? Switch `send_approval_mode` in `~/.imessage-hub/config.toml` to `session_aware`, `mac_dialog`, or `web_only`.
- **Loopback Only:** Binds strictly to `127.0.0.1` with Host-header DNS-rebinding checks and `0600` local tokens/keys in `~/.imessage-hub/`.

See [SECURITY.md](SECURITY.md) and [docs/security.md](docs/security.md) for the full threat model.

## Documentation

| Guide | Description |
|-------|-------------|
| [docs/full-disk-access.md](docs/full-disk-access.md) | One-time macOS Full Disk Access & Contacts setup |
| [docs/mcp-tools.md](docs/mcp-tools.md) | All 19 MCP tools and manual client config snippets |
| [docs/security.md](docs/security.md) | Prompt-injection defense architecture & taint gating |
| [docs/phone-bridge.md](docs/phone-bridge.md) | Optional Gemini iOS Custom Gem + Note-to-Self `/gem` bridge |
| [SECURITY.md](SECURITY.md) | Security policy, reporting, and pre-commit privacy audit |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Local dev setup, tests, and contribution guidelines |

## Development

```bash
UV_PROJECT_ENVIRONMENT="$HOME/.imessage-hub/venv" uv sync --python 3.13 --extra dev
~/.imessage-hub/venv/bin/pytest -v
python3 scripts/privacy_audit.py
```

## License

[MIT](LICENSE)
