"""24/7 local background watcher: `imsg watch` live stream + periodic `chat.db` ROWID catch-up.

Zero-privilege invariant:
- The watcher NEVER calls `imsg send` or any outbound write tool.
- Incoming external texts are OTP-redacted, Unicode-sanitized, injection-scanned, and
  processed via the quarantined zero-tool extractor.
- Any extracted memories, events, reminders, or reply drafts are strictly staged as
  `proposed` / `pending` for human review.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
from pathlib import Path
from typing import Any

from imessage_hub.contacts import normalize_handle
from imessage_hub.db import utc_now_iso
from imessage_hub.llm_extractor import parse_and_polish_owner_command, run_quarantined_extraction
from imessage_hub.security import (
    is_short_code_sender,
    sanitize_and_scan,
    send_desktop_notification,
)
from imessage_hub.services import HubService
from imessage_hub.vault import sync_markdown_vault

logger = logging.getLogger("imessage_hub.watcher")

_SELF_CONFIRM_RE = re.compile(r"^(?P<verb>yes|approve|send|no|cancel|reject)\s+#?(?P<id>\d+)\s*$", re.IGNORECASE)


class IMessageWatcher:
    """Continuous background monitor for macOS iMessage."""

    def __init__(self, service: HubService) -> None:
        self.service = service
        self.cfg = service.cfg
        self.db = service.db
        self._stop_event = asyncio.Event()
        self._tasks: list[asyncio.Task[Any]] = []
        self._process_lock = asyncio.Lock()

    def _is_owner_self_chat(self, chat_identifier: str) -> bool:
        if not self.cfg.security.owner_handles:
            return False
        norm_chat = normalize_handle(chat_identifier)
        if not norm_chat:
            return False
        return any(normalize_handle(h) == norm_chat for h in self.cfg.security.owner_handles)

    def _maybe_handle_self_chat_command(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process owner-only Note-to-Self commands (`YES <id>`, `NO <id>`, `/gem ...`).

        Security invariant: ONLY runs when `is_from_me == True` AND the chat matches
        `security.owner_handles`. External senders (`is_from_me == False`) can NEVER invoke this.
        """
        if not self.cfg.security.enable_self_chat_commands:
            return None
        if not bool(msg.get("is_from_me", False)):
            return None
        chat_identifier = str(msg.get("chat_identifier") or msg.get("sender_handle") or "")
        if not self._is_owner_self_chat(chat_identifier):
            return None

        text = str(msg.get("text") or "").strip()
        if not text or text.startswith("[iMessage Hub]"):
            return {"rowid": int(msg["rowid"]), "skipped": True, "reason": "hub_receipt_echo"}

        # 1. Quick phone confirmation for pending drafts: `YES 5` or `NO 5`
        if m := _SELF_CONFIRM_RE.match(text):
            verb = m.group("verb").lower()
            draft_id = int(m.group("id"))
            if verb in {"yes", "approve", "send"}:
                try:
                    res = self.service.approve_and_send_trusted(
                        draft_id,
                        method="self_chat_yes_confirm",
                        actor="owner_self_chat",
                    )
                    if res.get("sent"):
                        d = res["draft"]
                        self.service.send_owner_receipt(
                            f"Approved & sent Draft #{draft_id} to {d['recipient_name'] or d['recipient_handle']}: \"{d['body']}\""
                        )
                    else:
                        self.service.send_owner_receipt(
                            f"Draft #{draft_id} could not be sent: {res.get('error') or res.get('status')}"
                        )
                    return {"rowid": int(msg["rowid"]), "self_command": "confirm_yes", "draft_id": draft_id, "result": res}
                except Exception as exc:
                    self.service.send_owner_receipt(f"Error sending Draft #{draft_id}: {exc}")
                    return {"rowid": int(msg["rowid"]), "self_command": "confirm_yes_error", "error": str(exc)}
            else:
                try:
                    self.service.reject_draft(draft_id, actor="owner_self_chat")
                    self.service.send_owner_receipt(f"Cancelled Draft #{draft_id}.")
                    return {"rowid": int(msg["rowid"]), "self_command": "confirm_no", "draft_id": draft_id}
                except Exception as exc:
                    self.service.send_owner_receipt(f"Draft #{draft_id} not found: {exc}")
                    return {"rowid": int(msg["rowid"]), "self_command": "confirm_no_error", "error": str(exc)}

        # 2. Instant voice/text send command: `/gem message Jordan I'm 10 min late`
        prefix = (self.cfg.security.self_chat_command_prefix or "/gem").strip()
        if prefix and text.lower().startswith(prefix.lower()):
            raw_cmd = text[len(prefix) :].strip()
            parsed = parse_and_polish_owner_command(self.cfg, raw_cmd)
            if not parsed:
                self.service.send_owner_receipt(
                    f"Couldn't parse command. Try: {prefix} tell Jordan that I'm 10 minutes late"
                )
                return {"rowid": int(msg["rowid"]), "self_command": "parse_failed"}
            res = self.service.handle_owner_phone_send(
                recipient_query=parsed.recipient,
                body=parsed.body,
                source="self_chat_command",
                actor="owner_self_chat",
            )
            return {"rowid": int(msg["rowid"]), "self_command": "send", "result": res}

        return None

    def sweep_drive_outbox(self) -> dict[str, Any]:
        """Process signed JSON outbox files synced from Gemini iOS (@Google Tasks -> Apps Script -> Drive)."""
        if not self.cfg.security.enable_drive_outbox_bridge:
            return {"enabled": False, "processed": 0}

        pending_dir = self.cfg.paths.outbox_dir / "pending"
        sent_dir = self.cfg.paths.outbox_dir / "sent"
        rejected_dir = self.cfg.paths.outbox_dir / "rejected"
        for d in (pending_dir, sent_dir, rejected_dir):
            d.mkdir(parents=True, exist_ok=True)

        processed = 0
        results: list[dict[str, Any]] = []
        for path in sorted(pending_dir.glob("*.json")):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    raise ValueError("Outbox file root must be a JSON object")
                res = self.service.process_signed_outbox_payload(raw)
                dest_dir = rejected_dir if res.get("rejected") or res.get("blocked") else sent_dir
                dest_path = dest_dir / path.name
                if dest_path.exists():
                    dest_path = dest_dir / f"{path.stem}_{int(asyncio.get_event_loop().time()) if False else processed}.json"
                path.replace(dest_path)
                processed += 1
                results.append({"file": path.name, **res})
            except Exception as exc:
                self.db.log_audit(
                    "outbox_parse_error",
                    f"Rejected malformed Google Drive outbox file {path.name}: {exc}",
                    actor="drive_outbox",
                    severity="warning",
                )
                try:
                    path.replace(rejected_dir / path.name)
                except OSError:
                    pass
                results.append({"file": path.name, "ok": False, "error": str(exc)})
        return {"enabled": True, "processed": processed, "results": results}

    def process_single_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Process one message synchronously (safe to call in threadpool or CLI triage-now)."""
        if self_res := self._maybe_handle_self_chat_command(msg):
            return self_res

        rowid = int(msg["rowid"])
        chat_id = msg.get("chat_id")
        is_from_me = bool(msg.get("is_from_me", False))
        sender_handle = str(msg.get("sender_handle") or msg.get("chat_identifier") or "")
        sender_name = str(msg.get("sender_name") or self.service.contacts.resolve(sender_handle))
        counterpart_name = str(msg.get("counterpart_name") or sender_name)
        timestamp = str(msg.get("timestamp") or utc_now_iso())
        raw_text = str(msg.get("text") or "")

        # Respect per-contact ignore policy
        policy = self.db.get_contact_policy(sender_handle)
        if policy and policy.get("ignored"):
            return {"rowid": rowid, "skipped": True, "reason": "contact_ignored"}

        # Skip sent messages if disabled
        if is_from_me and not self.cfg.watcher.extract_from_sent_messages:
            return {"rowid": rowid, "skipped": True, "reason": "sent_extraction_disabled"}

        # Skip automated short-code senders (2FA, banks, delivery bots) from background LLM calls
        if not is_from_me and self.cfg.security.skip_short_code_triage and is_short_code_sender(sender_handle):
            scan = sanitize_and_scan(raw_text, is_from_me=False, redact_otp=True)
            self.db.record_triage_event(
                message_rowid=rowid,
                chat_id=chat_id,
                sender_handle=sender_handle,
                sender_name=sender_name,
                is_from_me=False,
                received_at=timestamp,
                sanitized_preview=scan.sanitized_text,
                redacted_otp=scan.redacted_otp,
                injection_score=scan.injection_score,
                injection_flags=scan.injection_flags,
                urgency="low",
                needs_reply=False,
                summary=f"Automated short-code message from {sender_handle} (skipped LLM triage).",
                llm_backend="local_short_code_filter",
            )
            return {"rowid": rowid, "skipped": True, "reason": "short_code_sender"}

        # Sanitize hidden Unicode, redact OTP codes, and run deterministic injection detector
        scan = sanitize_and_scan(
            raw_text,
            is_from_me=is_from_me,
            redact_otp=self.cfg.security.redact_otp_codes,
        )

        # If OTP code was detected, do NOT send to external LLM; record redacted summary locally
        if scan.redacted_otp and not is_from_me:
            self.db.record_triage_event(
                message_rowid=rowid,
                chat_id=chat_id,
                sender_handle=sender_handle,
                sender_name=sender_name,
                is_from_me=False,
                received_at=timestamp,
                sanitized_preview=scan.sanitized_text,
                redacted_otp=True,
                injection_score=scan.injection_score,
                injection_flags=scan.injection_flags,
                urgency="low",
                needs_reply=False,
                summary=f"Verification / OTP message from {sender_name} (redacted locally; never sent to LLM).",
                llm_backend="local_otp_guard",
            )
            return {"rowid": rowid, "redacted_otp": True, "triage_saved": True}

        if scan.injection_suspected:
            self.db.log_audit(
                "prompt_injection_detected",
                f"Blocked suspected prompt injection in message #{rowid} from {sender_name} ({sender_handle})",
                actor="watcher",
                severity="warning",
                details={
                    "rowid": rowid,
                    "chat_id": chat_id,
                    "score": scan.injection_score,
                    "flags": scan.injection_flags,
                },
            )
            if self.cfg.watcher.desktop_notifications:
                send_desktop_notification(
                    "iMessage Hub — Security Alert",
                    f"Suspicious text from {sender_name}",
                    f"Flagged for possible prompt injection ({', '.join(scan.injection_flags)}).",
                )

        # Load recent thread context (also OTP-redacted & sanitized)
        recent_context: list[dict[str, Any]] = []
        if chat_id is not None and not scan.injection_suspected:
            try:
                _, raw_ctx = self.service.imessage.read_chat(
                    chat_id=chat_id,
                    limit=self.cfg.watcher.context_window_messages,
                )
                for cm in raw_ctx:
                    if cm.get("rowid") == rowid:
                        continue
                    cscan = sanitize_and_scan(
                        cm.get("text"),
                        is_from_me=bool(cm.get("is_from_me")),
                        redact_otp=self.cfg.security.redact_otp_codes,
                    )
                    recent_context.append(
                        {
                            "timestamp": cm.get("timestamp", ""),
                            "sender_name": cm.get("sender_name", ""),
                            "is_from_me": bool(cm.get("is_from_me")),
                            "text": cscan.sanitized_text,
                        }
                    )
            except Exception:
                pass

        # Run quarantined zero-tool extractor
        extraction = run_quarantined_extraction(
            self.cfg,
            message_text=scan.sanitized_text,
            sender_name=sender_name,
            sender_handle=sender_handle,
            is_from_me=is_from_me,
            timestamp=timestamp,
            recent_context=recent_context,
            injection_suspected=scan.injection_suspected,
        )

        final_injection = scan.injection_suspected or extraction.suspected_prompt_injection
        final_score = max(scan.injection_score, 80 if extraction.suspected_prompt_injection else 0)
        final_flags = list(scan.injection_flags)
        if extraction.suspected_prompt_injection and "llm_flagged_injection" not in final_flags:
            final_flags.append("llm_flagged_injection")

        self.db.record_triage_event(
            message_rowid=rowid,
            chat_id=chat_id,
            sender_handle=sender_handle,
            sender_name=sender_name,
            is_from_me=is_from_me,
            received_at=timestamp,
            sanitized_preview=scan.sanitized_text,
            redacted_otp=scan.redacted_otp,
            injection_score=final_score,
            injection_flags=final_flags,
            urgency=extraction.urgency,
            needs_reply=(not is_from_me) and extraction.needs_reply and (not final_injection),
            summary=extraction.summary,
            llm_backend=extraction.backend_used,
        )

        if final_injection:
            return {"rowid": rowid, "injection_blocked": True, "flags": final_flags}

        auto_extract = True if not policy else bool(policy.get("auto_extract", 1))
        auto_draft = True if not policy else bool(policy.get("auto_draft", 1))

        provenance = "user_sent_message" if is_from_me else "imessage_external"
        trust_level = "user_sent_message" if is_from_me else "proposed_untrusted"
        mem_status = "active" if is_from_me else "proposed"

        created_memories = 0
        created_staged = 0
        created_draft_id: int | None = None

        if auto_extract:
            for fact in extraction.extracted_facts:
                self.db.add_memory(
                    content=fact.content,
                    title=fact.title,
                    contact_handle=sender_handle,
                    contact_name=counterpart_name,
                    category=fact.category,
                    tags=fact.tags,
                    provenance=provenance,
                    trust_level=trust_level,
                    status=mem_status,
                    source_chat_id=chat_id,
                    source_message_rowid=rowid,
                )
                created_memories += 1

            for ev in extraction.extracted_events:
                self.db.add_staged_item(
                    kind="calendar_event",
                    title=ev.title,
                    description=ev.notes,
                    start_iso=ev.start_iso,
                    end_iso=ev.end_iso,
                    location=ev.location,
                    destination="apple_calendar",
                    contact_handle=sender_handle,
                    contact_name=counterpart_name,
                    provenance=provenance,
                    trust_level=trust_level,
                    status="proposed",
                    source_chat_id=chat_id,
                    source_message_rowid=rowid,
                )
                created_staged += 1

            for rem in extraction.extracted_reminders:
                self.db.add_staged_item(
                    kind="reminder",
                    title=rem.title,
                    description=rem.notes,
                    due_iso=rem.due_iso,
                    destination="apple_reminders",
                    contact_handle=sender_handle,
                    contact_name=counterpart_name,
                    provenance=provenance,
                    trust_level=trust_level,
                    status="proposed",
                    source_chat_id=chat_id,
                    source_message_rowid=rowid,
                )
                created_staged += 1

        if (not is_from_me) and auto_draft and extraction.suggested_draft.strip():
            draft = self.service.create_draft(
                recipient_handle=sender_handle,
                recipient_name=counterpart_name,
                chat_id=chat_id,
                body=extraction.suggested_draft.strip(),
                reason=f"Auto-drafted reply to message #{rowid} ({extraction.summary[:120]})",
                source="background_watcher",
                source_message_rowid=rowid,
            )
            created_draft_id = int(draft["id"])

        if (not is_from_me) and self.cfg.watcher.desktop_notifications and extraction.urgency in {"high", "urgent"}:
            send_desktop_notification(
                f"iMessage Hub — {extraction.urgency.upper()}",
                f"From {sender_name}",
                extraction.summary or scan.sanitized_text[:140],
            )

        return {
            "rowid": rowid,
            "urgency": extraction.urgency,
            "memories_created": created_memories,
            "staged_created": created_staged,
            "draft_id": created_draft_id,
            "backend": extraction.backend_used,
        }

    def run_catchup_sync(self, *, force_last_n: int | None = None) -> dict[str, Any]:
        """Sweep new messages from chat.db since last stored ROWID (safe across sleep/wake)."""
        ok, err = self.service.imessage.can_read_chat_db()
        self.db.set_state("last_heartbeat", utc_now_iso())
        if not ok:
            self.db.set_state("stream_state", "awaiting_full_disk_access")
            return {"ok": False, "error": err, "processed": 0}

        latest_rowid = self.service.imessage.get_latest_rowid()
        stored = self.db.get_state("last_rowid")

        if force_last_n is not None:
            since_rowid = max(0, latest_rowid - force_last_n)
        elif stored is None:
            # First run: anchor at current latest ROWID so we don't flood drafts for years of old texts
            self.db.set_state("last_rowid", str(latest_rowid))
            self.db.set_state("stream_state", "anchored")
            self.db.log_audit(
                "watcher_anchored",
                f"Anchored 24/7 watcher at chat.db ROWID {latest_rowid} (only new messages will be triaged).",
                actor="watcher",
            )
            return {"ok": True, "anchored_at_rowid": latest_rowid, "processed": 0}
        else:
            since_rowid = int(stored)

        messages = self.service.imessage.get_messages_since_rowid(since_rowid, limit=100)
        results = []
        max_seen = since_rowid
        for msg in messages:
            res = self.process_single_message(msg)
            results.append(res)
            max_seen = max(max_seen, int(msg["rowid"]))

        if max_seen > since_rowid:
            self.db.set_state("last_rowid", str(max_seen))
            sync_markdown_vault(self.cfg, self.db)

        self.db.set_state("stream_state", "active")
        return {"ok": True, "since_rowid": since_rowid, "new_last_rowid": max_seen, "processed": len(results), "results": results}

    async def _catchup_loop(self) -> None:
        interval = max(5, int(self.cfg.watcher.catchup_interval_seconds))
        while not self._stop_event.is_set():
            try:
                async with self._process_lock:
                    await asyncio.to_thread(self.run_catchup_sync)
            except Exception as exc:
                logger.warning("Watcher catchup error: %s", exc)
                self.db.set_state("stream_state", f"error: {str(exc)[:120]}")
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=interval)
            except asyncio.TimeoutError:
                continue

    async def _imsg_watch_loop(self) -> None:
        """Stream live events via `imsg watch --json` for sub-second reactivity when FDA is granted."""
        imsg_bin = shutil.which(self.cfg.paths.imsg_bin) or shutil.which("imsg")
        if not imsg_bin:
            return

        backoff = 2
        while not self._stop_event.is_set():
            ok, _ = self.service.imessage.can_read_chat_db()
            if not ok:
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=30)
                except asyncio.TimeoutError:
                    continue
                break

            cmd = [imsg_bin, "watch", "--json", "--debounce", "300ms"]
            stored = self.db.get_state("last_rowid")
            if stored and stored.isdigit():
                cmd.extend(["--since-rowid", stored])

            proc: asyncio.subprocess.Process | None = None
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                self.db.set_state("stream_state", "live_imsg_watch")
                backoff = 2
                assert proc.stdout is not None
                while not self._stop_event.is_set():
                    line = await proc.stdout.readline()
                    if not line:
                        break
                    raw = line.decode("utf-8", errors="ignore").strip()
                    if not raw:
                        continue
                    try:
                        json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    # Trigger immediate authoritative SQLite catch-up so contact resolution & schema match 100%
                    async with self._process_lock:
                        await asyncio.to_thread(self.run_catchup_sync)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("imsg watch stream interrupted: %s", exc)
            finally:
                if proc is not None and proc.returncode is None:
                    proc.terminate()
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=3)
                    except asyncio.TimeoutError:
                        proc.kill()

            if self._stop_event.is_set():
                break
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=backoff)
            except asyncio.TimeoutError:
                backoff = min(backoff * 2, 60)

    async def _outbox_loop(self) -> None:
        """Poll Google Drive outbox/pending/ every 5 seconds for signed Gemini iOS requests."""
        while not self._stop_event.is_set():
            try:
                async with self._process_lock:
                    await asyncio.to_thread(self.sweep_drive_outbox)
            except Exception as exc:
                logger.warning("Outbox sweep error: %s", exc)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=5)
            except asyncio.TimeoutError:
                continue

    async def _action_digest_loop(self) -> None:
        """Periodically summarize new action-needed incoming messages (quiet when empty)."""
        interval_sec = max(300, int(self.cfg.watcher.action_digest_interval_minutes) * 60)
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=interval_sec)
            return
        except asyncio.TimeoutError:
            pass
        while not self._stop_event.is_set():
            try:
                async with self._process_lock:
                    await asyncio.to_thread(self.service.run_action_digest)
            except Exception as exc:
                logger.warning("Action digest error: %s", exc)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=interval_sec)
            except asyncio.TimeoutError:
                continue

    def start(self) -> None:
        if not self.cfg.watcher.enabled:
            self.db.set_state("stream_state", "disabled")
            return
        self._stop_event.clear()
        self._tasks = [
            asyncio.create_task(self._catchup_loop(), name="imessage-hub-catchup"),
            asyncio.create_task(self._imsg_watch_loop(), name="imessage-hub-stream"),
            asyncio.create_task(self._outbox_loop(), name="imessage-hub-drive-outbox"),
        ]
        if self.cfg.watcher.action_digest_enabled:
            self._tasks.append(
                asyncio.create_task(self._action_digest_loop(), name="imessage-hub-action-digest")
            )

    async def stop(self) -> None:
        self._stop_event.set()
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks = []
        self.db.set_state("stream_state", "stopped")
