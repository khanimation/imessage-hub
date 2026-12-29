# Security Policy

## Threat Model

`imessage-hub` reads personal iMessages (`~/Library/Messages/chat.db`) and can send outbound messages via `imsg`. Because any stranger can send an iMessage to your phone number or Apple ID, **every incoming message (`is_from_me == false`) is treated as hostile, untrusted input**.

### Core Invariants
1. **Zero-Privilege Background Watcher:** The 24/7 triage extractor receives **no tools** (no `send`, no shell, no filesystem write) and outputs strict JSON validated by Pydantic.
2. **Untrusted Data Framing:** External messages returned via MCP are wrapped in `UNTRUSTED_EXTERNAL_DATA` envelopes, stripped of zero-width/bidirectional Unicode steganography, and scanned for prompt-injection patterns.
3. **Local OTP / 2FA Guard:** Verification codes and automated 4–6 digit SMS short codes are redacted/filtered locally before any LLM call.
4. **Configurable Outbound Send Gate:**
   - Drafts store a SHA-256 body hash verified immediately before delivery.
   - Defaults to `auto_send` so a headless or remote 24/7 MacBook hub can send immediately when instructed without blocking on a physical Mac popup.
   - Optional stricter modes in `~/.imessage-hub/config.toml`: `session_aware` (forces a native macOS GUI approval popup when external messages were recently read), `mac_dialog` (always requires a macOS popup), or `web_only` (CSRF-protected Local Web Inbox click).
   - Web Inbox endpoints enforce `127.0.0.1` Host validation, same-origin checks, and per-boot CSRF tokens.
   - Outbound sends are capped by an hourly circuit-breaker (`max_sends_per_hour`) and recorded in an append-only `audit_log`.
5. **Local-Only Secrets:** Bearer tokens, HMAC signing secrets, and API keys live strictly in `~/.imessage-hub/` (`0700` dir, `0600` files) and are never written into client MCP configs or repository files.

## Pre-Publish Privacy Audit

Before opening a pull request or publishing a fork, run:

```bash
python3 scripts/privacy_audit.py
```

This verifies no personal paths, real phone numbers, API keys, `.env` files, or message vault contents are present in the repository.

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities. Report them privately via GitHub Security Advisories or contact the repository maintainer directly with reproduction steps.
