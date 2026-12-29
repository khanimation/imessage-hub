"""Unified business-logic facade enforcing security gates across MCP, Web UI, Watcher, and CLI."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

from imessage_hub.config import HubConfig, ensure_runtime_dirs, read_outbox_secret
from imessage_hub.contacts import ContactsResolver, normalize_handle
from imessage_hub.db import HubDB, utc_now_iso
from imessage_hub.gif_search import download_gif, search_gifs as _search_gifs
from imessage_hub.imessage_client import IMessageClient
from imessage_hub.integrations import build_google_calendar_url, sync_staged_item
from imessage_hub.security import (
    build_quarantined_envelope,
    confirm_external_sync_via_mac_dialog,
    confirm_send_via_mac_dialog,
    sanitize_and_scan,
    send_desktop_notification,
    sha256_text,
    validate_attachment_path,
    verify_outbox_hmac,
)
from imessage_hub.vault import sync_markdown_vault


class HubService:
    """Single source of truth for all iMessage Hub actions and security policies."""

    def __init__(self, cfg: HubConfig) -> None:
        self.cfg = cfg
        ensure_runtime_dirs(cfg)
        self.db = HubDB(cfg.paths.hub_db_path)
        self.contacts = ContactsResolver(self.db)
        self.imessage = IMessageClient(cfg, self.contacts)

    # ------------------------------------------------------------------
    # Session Taint Tracking (Prompt-Injection Defense for Session-Aware Gate)
    # ------------------------------------------------------------------
    def mark_session_tainted(self, reason: str) -> None:
        self.db.set_state("last_untrusted_read_at", utc_now_iso())
        self.db.set_state("last_untrusted_read_reason", reason[:200])

    def get_session_taint_info(self) -> dict[str, Any]:
        ts = self.db.get_state("last_untrusted_read_at")
        window = max(30, int(self.cfg.security.taint_window_seconds))
        if not ts:
            return {"tainted": False, "remaining_seconds": 0, "reason": ""}
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            elapsed = (datetime.now(timezone.utc) - dt).total_seconds()
        except ValueError:
            return {"tainted": False, "remaining_seconds": 0, "reason": ""}
        remaining = int(max(0, window - elapsed))
        return {
            "tainted": remaining > 0,
            "remaining_seconds": remaining,
            "last_untrusted_read_at": ts,
            "reason": self.db.get_state("last_untrusted_read_reason", "") or "",
        }

    # ------------------------------------------------------------------
    # Status & Diagnostics
    # ------------------------------------------------------------------
    def get_status(self) -> dict[str, Any]:
        taint = self.get_session_taint_info()
        allowlisted = [
            {"handle": p["handle"], "name": p.get("alias") or p.get("display_name") or p["handle"]}
            for p in self.db.list_contact_policies()
            if p.get("auto_send_allowed")
        ]
        return {
            "version": "0.2.0",
            "server_url": self.cfg.server.base_url,
            "mcp_url": self.cfg.server.mcp_url,
            "data_dir": str(self.cfg.paths.data_dir),
            "vault_dir": str(self.cfg.paths.vault_dir),
            "outbox_dir": str(self.cfg.paths.outbox_dir),
            "security": {
                "send_approval_mode": self.cfg.security.send_approval_mode,
                "taint_window_seconds": self.cfg.security.taint_window_seconds,
                "session_taint": taint,
                "owner_handles": self.cfg.security.owner_handles,
                "self_chat_command_prefix": self.cfg.security.self_chat_command_prefix,
                "enable_drive_outbox_bridge": self.cfg.security.enable_drive_outbox_bridge,
                "enable_self_chat_commands": self.cfg.security.enable_self_chat_commands,
                "allowlisted_contacts": allowlisted,
                "confirm_external_sync_via_dialog": self.cfg.security.confirm_external_sync_via_dialog,
                "redact_otp_codes": self.cfg.security.redact_otp_codes,
                "max_sends_per_hour": self.cfg.security.max_sends_per_hour,
                "sends_last_hour": self.db.count_sent_last_hour(),
            },
            "extractor": {
                "backend": self.cfg.extractor.backend,
                "model": self.cfg.extractor.model,
            },
            "watcher": {
                "enabled": self.cfg.watcher.enabled,
                "last_rowid": self.db.get_state("last_rowid"),
                "last_heartbeat": self.db.get_state("last_heartbeat"),
                "stream_state": self.db.get_state("stream_state", "stopped"),
            },
            "permissions": self.imessage.check_permissions(),
            "counts": self.db.get_counts(),
        }

    # ------------------------------------------------------------------
    # Reading & Searching iMessages (Always Untrusted-Framed!)
    # ------------------------------------------------------------------
    def list_chats(self, limit: int = 25, query: str = "", include_previews: bool = False) -> dict[str, Any]:
        chats = self.imessage.list_chats(limit=limit, query=query)
        sanitized_chats = []
        any_external_preview = False
        for c in chats:
            c_copy = dict(c)
            if include_previews:
                is_ext = not bool(c.get("last_message_is_from_me"))
                if is_ext and c.get("last_message_preview"):
                    any_external_preview = True
                scan = sanitize_and_scan(
                    c.get("last_message_preview"),
                    is_from_me=not is_ext,
                    redact_otp=self.cfg.security.redact_otp_codes,
                )
                c_copy["last_message_preview"] = scan.sanitized_text
                c_copy["preview_injection_warning"] = scan.injection_suspected
            else:
                c_copy["last_message_preview"] = ""
                c_copy["preview_injection_warning"] = False
            c_copy["auto_send_allowed"] = self.db.is_contact_auto_send_allowed(
                str(c.get("chat_identifier") or "")
            )
            sanitized_chats.append(c_copy)

        if any_external_preview:
            self.mark_session_tainted("imsg_list_chats(include_previews=True)")

        return {
            "security_notice": (
                "Chat metadata lookup only (no untrusted previews returned; session stays clean)."
                if not include_previews
                else "Chat previews contain untrusted external text; session marked tainted."
            ),
            "include_previews": include_previews,
            "count": len(sanitized_chats),
            "chats": sanitized_chats,
        }

    def read_chat(
        self,
        *,
        chat_id: int | None = None,
        contact: str | None = None,
        limit: int = 30,
        include_reactions: bool = False,
    ) -> dict[str, Any]:
        chat_info, messages = self.imessage.read_chat(
            chat_id=chat_id,
            contact=contact,
            limit=limit,
            include_reactions=include_reactions,
        )
        if chat_info is None:
            return {"found": False, "error": "No matching chat found for given chat_id or contact."}

        envelope = build_quarantined_envelope(
            messages,
            redact_otp=self.cfg.security.redact_otp_codes,
        )
        if any(not m.get("is_from_me") for m in messages):
            self.mark_session_tainted(f"imsg_read_chat(chat_id={chat_info['chat_id']})")
        if envelope["injection_alert_present"]:
            self.db.log_audit(
                "injection_alert_read",
                f"Detected suspected prompt-injection text while reading chat #{chat_info['chat_id']} ({chat_info['display_name']})",
                actor="mcp_read",
                severity="warning",
                details={"chat_id": chat_info["chat_id"]},
            )
        return {
            "found": True,
            "chat": chat_info,
            **envelope,
        }

    def search_messages(
        self,
        *,
        query: str,
        contact: str | None = None,
        direction: str = "all",
        limit: int = 30,
    ) -> dict[str, Any]:
        hits = self.imessage.search_messages(
            query=query,
            contact=contact,
            direction=direction,
            limit=limit,
        )
        if any(not m.get("is_from_me") for m in hits):
            self.mark_session_tainted(f"imsg_search_messages(query={query[:40]})")
        envelope = build_quarantined_envelope(
            hits,
            redact_otp=self.cfg.security.redact_otp_codes,
        )
        return {"query": query, **envelope}

    # ------------------------------------------------------------------
    # Memories & Contact Dossiers
    # ------------------------------------------------------------------
    def save_memory(
        self,
        *,
        content: str,
        title: str = "",
        contact_handle: str = "",
        contact_name: str = "",
        category: str = "fact",
        tags: list[str] | None = None,
        provenance: str = "user_direct",
        source_chat_id: int | None = None,
        source_message_rowid: int | None = None,
    ) -> dict[str, Any]:
        resolved_name = contact_name or (self.contacts.resolve(contact_handle) if contact_handle else "")
        is_external = provenance == "imessage_external"
        trust_level = "proposed_untrusted" if is_external else "verified_user"
        status = "proposed" if is_external else "active"

        mem = self.db.add_memory(
            content=content,
            title=title,
            contact_handle=contact_handle,
            contact_name=resolved_name,
            category=category,
            tags=tags,
            provenance=provenance,
            trust_level=trust_level,
            status=status,
            source_chat_id=source_chat_id,
            source_message_rowid=source_message_rowid,
        )
        self.db.log_audit(
            "memory_saved",
            f"Saved memory #{mem['id']} ({category}, provenance={provenance}, status={status})",
            actor="service",
        )
        sync_markdown_vault(self.cfg, self.db)
        return mem

    def review_memory(
        self,
        memory_id: int,
        *,
        action: str,
        edited_content: str | None = None,
        actor: str = "user",
    ) -> dict[str, Any]:
        if action == "approve":
            mem = self.db.update_memory_status(
                memory_id,
                status="active",
                trust_level="approved_from_message",
                content=edited_content,
            )
        elif action == "archive":
            mem = self.db.update_memory_status(memory_id, status="archived")
        else:
            raise ValueError("action must be 'approve' or 'archive'")
        if not mem:
            raise KeyError(f"Memory #{memory_id} not found")
        self.db.log_audit("memory_reviewed", f"Memory #{memory_id} -> {action}", actor=actor)
        sync_markdown_vault(self.cfg, self.db)
        return mem

    def get_contact_dossier(self, contact: str) -> dict[str, Any]:
        policy = self.db.get_contact_policy(contact)
        resolved = self.contacts.resolve(contact)
        memories = self.db.search_memories(contact_handle=contact, limit=50)
        if not memories and resolved != contact:
            memories = self.db.search_memories(contact_handle=resolved, limit=50)
        staged = [
            s
            for s in self.db.list_staged_items(limit=100)
            if contact.lower() in (s.get("contact_handle", "").lower() + " " + s.get("contact_name", "").lower())
            or (resolved != contact and resolved.lower() in s.get("contact_name", "").lower())
        ]
        return {
            "handle_or_query": contact,
            "resolved_name": resolved,
            "policy": policy,
            "memories": memories,
            "staged_items": staged,
        }

    # ------------------------------------------------------------------
    # Staged Calendar Events, Reminders & Notes
    # ------------------------------------------------------------------
    def create_staged_item(
        self,
        *,
        kind: str,
        title: str,
        description: str = "",
        start_iso: str | None = None,
        end_iso: str | None = None,
        due_iso: str | None = None,
        location: str = "",
        destination: str | None = None,
        contact_handle: str = "",
        contact_name: str = "",
        provenance: str = "user_direct",
        source_chat_id: int | None = None,
        source_message_rowid: int | None = None,
    ) -> dict[str, Any]:
        default_dest = {
            "calendar_event": "apple_calendar",
            "reminder": "apple_reminders",
            "note": "apple_notes",
        }.get(kind, "apple_notes")
        resolved_name = contact_name or (self.contacts.resolve(contact_handle) if contact_handle else "")
        trust = "proposed_untrusted" if provenance == "imessage_external" else "verified_user"
        item = self.db.add_staged_item(
            kind=kind,
            title=title,
            description=description,
            start_iso=start_iso,
            end_iso=end_iso,
            due_iso=due_iso,
            location=location,
            destination=destination or default_dest,
            contact_handle=contact_handle,
            contact_name=resolved_name,
            provenance=provenance,
            trust_level=trust,
            status="proposed",
            source_chat_id=source_chat_id,
            source_message_rowid=source_message_rowid,
        )
        item["google_calendar_url"] = build_google_calendar_url(item) if kind == "calendar_event" else ""
        sync_markdown_vault(self.cfg, self.db)
        return item

    def execute_staged_sync(
        self,
        item_id: int,
        *,
        destination_override: str | None = None,
        via_trusted_ui: bool = False,
        actor: str = "mcp",
    ) -> dict[str, Any]:
        item = self.db.get_staged_item(item_id)
        if not item:
            raise KeyError(f"Staged item #{item_id} not found")

        dest = destination_override or item.get("destination") or "apple_calendar"

        # Safeguard: if an MCP client requests syncing an untrusted iMessage-sourced item,
        # require physical macOS dialog confirmation unless triggered directly from the trusted Web UI/CLI!
        if (
            not via_trusted_ui
            and dest != "google_calendar"
            and item.get("trust_level") == "proposed_untrusted"
            and self.cfg.security.confirm_external_sync_via_dialog
        ):
            decision = confirm_external_sync_via_mac_dialog(
                item_id=item_id,
                kind=item["kind"],
                destination=dest,
                title=item["title"],
                summary=item.get("description", ""),
                timeout_seconds=self.cfg.security.approval_dialog_timeout_seconds,
            )
            if not decision.approved:
                self.db.log_audit(
                    "staged_sync_blocked",
                    f"Blocked sync of staged item #{item_id} to {dest}: {decision.reason}",
                    actor=actor,
                    severity="warning",
                )
                return {
                    "synced": False,
                    "blocked": True,
                    "reason": decision.reason,
                    "web_inbox_url": f"{self.cfg.server.base_url}/#staged-{item_id}",
                }

        result = sync_staged_item(self.cfg, item, destination_override=destination_override)
        if result.get("synced"):
            self.db.update_staged_item(
                item_id,
                status="synced",
                destination=dest,
                external_id=str(result.get("external_id", "")),
                trust_level="approved_from_message",
            )
            self.db.log_audit(
                "staged_item_synced",
                f"Synced staged item #{item_id} ({item['title']}) -> {dest}",
                actor=actor,
            )
            sync_markdown_vault(self.cfg, self.db)
        return result

    # ------------------------------------------------------------------
    # Draft Queue & Hard Outbound Send Gate
    # ------------------------------------------------------------------
    def create_draft(
        self,
        *,
        recipient_handle: str,
        body: str = "",
        recipient_name: str = "",
        chat_id: int | None = None,
        service: str = "auto",
        attachment_path: str | None = None,
        reason: str = "",
        source: str = "agent_interactive",
        source_message_rowid: int | None = None,
    ) -> dict[str, Any]:
        body_clean = (body or "").strip()
        att_path = ""
        att_sha = ""
        att_mime = ""
        att_bytes = 0
        att_filename = ""
        if attachment_path and attachment_path.strip():
            validated = validate_attachment_path(attachment_path)
            att_path = str(validated.path)
            att_sha = validated.sha256
            att_mime = validated.mime_type
            att_bytes = validated.size_bytes
            att_filename = validated.filename

        if not body_clean and not att_path:
            raise ValueError("Draft must include a non-empty body or an attachment_path.")

        resolved_name = recipient_name or self.contacts.resolve(recipient_handle)
        draft = self.db.create_draft(
            recipient_handle=recipient_handle,
            recipient_name=resolved_name,
            body=body_clean,
            chat_id=chat_id,
            service=service,
            attachment_path=att_path,
            attachment_sha256=att_sha,
            attachment_mime=att_mime,
            attachment_bytes=att_bytes,
            reason=reason,
            source=source,
            source_message_rowid=source_message_rowid,
        )
        att_note = f" [attachment: {att_filename}]" if att_filename else ""
        self.db.log_audit(
            "draft_created",
            f"Draft #{draft['id']} queued for {resolved_name} ({recipient_handle}) via {source}{att_note}",
            actor=source,
            details={
                "draft_id": draft["id"],
                "recipient_handle": recipient_handle,
                "attachment_path": att_path,
                "attachment_mime": att_mime,
            },
        )
        draft["approval_url"] = f"{self.cfg.server.base_url}/#draft-{draft['id']}"
        return draft

    def update_draft(
        self,
        draft_id: int,
        *,
        body: str | None = None,
        attachment_path: str | None = None,
    ) -> dict[str, Any]:
        """Update text and/or attachment on a pending draft with full re-validation."""
        existing = self.db.get_draft(draft_id)
        if not existing or existing["status"] != "pending":
            raise KeyError(f"Pending draft #{draft_id} not found.")

        new_body = existing["body"] if body is None else body.strip()
        att_path: str | None = None
        att_sha: str | None = None
        att_mime: str | None = None
        att_bytes: int | None = None

        if attachment_path is not None:
            if attachment_path.strip() == "":
                att_path, att_sha, att_mime, att_bytes = "", "", "", 0
            else:
                validated = validate_attachment_path(attachment_path)
                att_path = str(validated.path)
                att_sha = validated.sha256
                att_mime = validated.mime_type
                att_bytes = validated.size_bytes

        final_att_path = existing["attachment_path"] if att_path is None else att_path
        if not new_body and not final_att_path:
            raise ValueError("Draft must include a non-empty body or an attachment_path.")

        updated = self.db.update_draft_body(
            draft_id,
            new_body,
            attachment_path=att_path,
            attachment_sha256=att_sha,
            attachment_mime=att_mime,
            attachment_bytes=att_bytes,
        )
        if not updated:
            raise KeyError(f"Pending draft #{draft_id} not found.")
        return updated

    def _deliver_approved_draft(self, draft: dict[str, Any], *, approval_method: str, actor: str) -> dict[str, Any]:
        # Verify body integrity against stored SHA-256
        if sha256_text(draft["body"]) != draft["body_sha256"]:
            self.db.log_audit(
                "draft_integrity_failure",
                f"Draft #{draft['id']} SHA-256 mismatch; send aborted!",
                actor=actor,
                severity="critical",
            )
            raise RuntimeError("Draft integrity check failed (body hash mismatch).")

        # Verify attachment existence, safety policy, and SHA-256 integrity if attached
        att_path = (draft.get("attachment_path") or "").strip()
        if att_path:
            try:
                validated_att = validate_attachment_path(att_path)
            except ValueError as exc:
                self.db.log_audit(
                    "draft_integrity_failure",
                    f"Draft #{draft['id']} attachment validation failed before send: {exc}",
                    actor=actor,
                    severity="critical",
                )
                raise RuntimeError(f"Draft attachment integrity check failed: {exc}") from exc
            if validated_att.sha256 != (draft.get("attachment_sha256") or ""):
                self.db.log_audit(
                    "draft_integrity_failure",
                    f"Draft #{draft['id']} attachment SHA-256 mismatch; send aborted!",
                    actor=actor,
                    severity="critical",
                )
                raise RuntimeError("Draft attachment integrity check failed (file changed after approval).")

        # Enforce hourly send circuit-breaker
        sent_last_hour = self.db.count_sent_last_hour()
        if sent_last_hour >= self.cfg.security.max_sends_per_hour:
            self.db.log_audit(
                "send_rate_limited",
                f"Draft #{draft['id']} blocked by hourly rate limit ({sent_last_hour}/{self.cfg.security.max_sends_per_hour})",
                actor=actor,
                severity="warning",
            )
            raise RuntimeError(
                f"Hourly send rate limit reached ({sent_last_hour}/{self.cfg.security.max_sends_per_hour})."
            )

        try:
            send_result = self.imessage.send_message_now(
                recipient_handle=draft["recipient_handle"],
                body=draft["body"],
                attachment_path=att_path or None,
                chat_id=draft.get("chat_id"),
                service=draft.get("service") or "auto",
            )
        except Exception as exc:
            self.db.mark_draft_status(draft["id"], status="failed", approval_method=approval_method, error=str(exc))
            self.db.log_audit(
                "send_failed",
                f"Approved draft #{draft['id']} failed to send: {exc}",
                actor=actor,
                severity="error",
            )
            raise

        updated = self.db.mark_draft_status(
            draft["id"],
            status="approved_sent",
            approval_method=approval_method,
        )
        att_suffix = f" (with attachment {att_path})" if att_path else ""
        self.db.log_audit(
            "message_sent",
            f"Sent draft #{draft['id']} to {draft['recipient_name'] or draft['recipient_handle']} via {approval_method}{att_suffix}",
            actor=actor,
            details={"draft_id": draft["id"], "approval_method": approval_method, "attachment_path": att_path},
        )
        return {
            "sent": True,
            "draft": updated,
            "imsg_result": send_result,
        }

    def request_send_via_mcp(self, draft_id: int, *, actor: str = "mcp_agent") -> dict[str, Any]:
        """MCP-facing send gateway.

        - `auto_send` (default): Sends immediately when requested without a macOS popup or
          Web Inbox click (still enforces SHA-256 verification, hourly rate limit, and audit log).
        - `web_only`: Always requires Web Inbox click or CLI approval.
        - `mac_dialog`: Always pops native macOS approval dialog.
        - `session_aware`: Fast-sends direct owner-authored desktop commands ONLY when no
          untrusted external messages were read within `taint_window_seconds`; forces native
          macOS approval popup when external texts were recently read.
        """
        draft = self.db.get_draft(draft_id)
        if not draft:
            raise KeyError(f"Draft #{draft_id} not found")
        if draft["status"] != "pending":
            return {
                "sent": False,
                "status": draft["status"],
                "message": f"Draft #{draft_id} is not pending (current status: {draft['status']}).",
            }

        approval_url = f"{self.cfg.server.base_url}/#draft-{draft_id}"
        mode = self.cfg.security.send_approval_mode

        if mode == "auto_send":
            return self._deliver_approved_draft(
                draft,
                approval_method="auto_send",
                actor=actor,
            )

        if mode == "web_only":
            self.db.log_audit(
                "send_awaiting_web_approval",
                f"Draft #{draft_id} awaiting human click in Web Inbox ({approval_url})",
                actor=actor,
            )
            return {
                "sent": False,
                "awaiting_human_approval": True,
                "approval_mode": "web_only",
                "approval_url": approval_url,
                "cli_command": f"imessage-hub approve {draft_id}",
                "message": (
                    f"Draft #{draft_id} requires your direct approval. "
                    f"Click 'Approve & Send' at {approval_url} or run `imessage-hub approve {draft_id}`."
                ),
            }

        if mode == "session_aware":
            taint = self.get_session_taint_info()
            body_scan = sanitize_and_scan(draft["body"], is_from_me=False, redact_otp=True)
            can_fast_send = (
                (not taint["tainted"])
                and draft.get("source") == "agent_interactive"
                and (not body_scan.injection_suspected)
                and (not body_scan.redacted_otp)
            )
            if can_fast_send:
                return self._deliver_approved_draft(
                    draft,
                    approval_method="session_aware_clean_fast_send",
                    actor=actor,
                )
            # Otherwise fall through to mandatory native macOS GUI approval popup!
            self.db.log_audit(
                "session_tainted_forcing_dialog",
                f"Forcing macOS approval dialog for draft #{draft_id} (tainted={taint['tainted']}, source={draft.get('source')})",
                actor=actor,
                severity="info",
            )

        # Native macOS GUI approval dialog (cannot be clicked by an injected agent)
        decision = confirm_send_via_mac_dialog(
            draft_id=draft_id,
            recipient_name=draft["recipient_name"] or draft["recipient_handle"],
            recipient_handle=draft["recipient_handle"],
            service=draft["service"],
            body=draft["body"],
            source=draft["source"],
            attachment_path=draft.get("attachment_path") or "",
            attachment_mime=draft.get("attachment_mime") or "",
            attachment_bytes=int(draft.get("attachment_bytes") or 0),
            timeout_seconds=self.cfg.security.approval_dialog_timeout_seconds,
        )
        if not decision.approved:
            self.db.log_audit(
                "send_denied_dialog",
                f"Draft #{draft_id} NOT sent: {decision.reason}",
                actor=actor,
                severity="warning",
                details={"draft_id": draft_id, "reason": decision.reason},
            )
            return {
                "sent": False,
                "approved": False,
                "reason": decision.reason,
                "approval_url": approval_url,
                "message": (
                    f"Send was NOT approved ({decision.reason}). "
                    f"Draft #{draft_id} remains pending in the Web Inbox ({approval_url})."
                ),
            }

        return self._deliver_approved_draft(draft, approval_method="mac_dialog", actor=actor)

    # ------------------------------------------------------------------
    # Authenticated Phone Channels (Gemini iOS Signed Outbox + Self-Chat)
    # ------------------------------------------------------------------
    def resolve_single_recipient(self, recipient_query: str) -> dict[str, Any] | None:
        """Resolve a contact name or phone/email strictly to a 1-on-1 chat or handle."""
        q = recipient_query.strip()
        if not q:
            return None

        # Direct phone or email handle
        if "@" in q or (sum(ch.isdigit() for ch in q) >= 7):
            chats = self.imessage.list_chats(limit=5, query=q)
            one_on_one = [c for c in chats if not c.get("is_group")]
            if one_on_one:
                c = one_on_one[0]
                return {
                    "chat_id": c["chat_id"],
                    "handle": c["chat_identifier"],
                    "name": c["display_name"],
                    "service": (c.get("service") or "auto").lower(),
                }
            return {
                "chat_id": None,
                "handle": q,
                "name": self.contacts.resolve(q),
                "service": "auto",
            }

        # Search existing 1-on-1 chats first (most reliable for iMessage handles)
        chats = self.imessage.list_chats(limit=25, query=q)
        one_on_one = [c for c in chats if not c.get("is_group")]
        if one_on_one:
            ql = q.lower()
            word_re = re.compile(rf"\b{re.escape(ql)}\b", re.IGNORECASE)

            def _rank(chat: dict[str, Any]) -> tuple[int, int]:
                name = (chat.get("display_name") or "").strip()
                nl = name.lower()
                if nl == ql:
                    return (0, 0)  # Exact full-name match
                if nl.startswith(ql + " ") or word_re.search(name):
                    return (1, len(name))  # Whole-word / first-name match
                return (2, len(name))  # Substring fallback

            one_on_one.sort(key=_rank)
            chosen = one_on_one[0]
            return {
                "chat_id": chosen["chat_id"],
                "handle": chosen["chat_identifier"],
                "name": chosen["display_name"],
                "service": (chosen.get("service") or "auto").lower(),
            }

        # Fallback: Apple Contacts lookup
        matches = self.contacts.find_handles_by_name(q)
        if matches:
            norm_handle, name = matches[0]
            handle = f"+1{norm_handle}" if norm_handle.isdigit() and len(norm_handle) == 10 else norm_handle
            return {"chat_id": None, "handle": handle, "name": name, "service": "auto"}
        return None

    def send_owner_receipt(self, text: str) -> None:
        """Send a concise status receipt back to the owner's Self-Chat if configured."""
        if not self.cfg.security.owner_handles:
            return
        owner_handle = self.cfg.security.owner_handles[0]
        try:
            self.imessage.send_message_now(
                recipient_handle=owner_handle,
                body=f"[iMessage Hub] {text}",
                service="imessage",
            )
        except Exception:
            pass

    def handle_owner_phone_send(
        self,
        *,
        recipient_query: str,
        body: str,
        source: str,
        actor: str,
    ) -> dict[str, Any]:
        """Process a cryptographically verified send request originating from the owner's phone.

        Policy (matches A2):
        - Allowlisted contact (`auto_send_allowed == True`): sends immediately & sends a receipt.
        - Non-allowlisted contact: creates pending draft & texts owner's Self-Chat so they can
          reply `YES <draft_id>` (or `NO <draft_id>`) from their phone in 2 seconds.
        """
        scan = sanitize_and_scan(body, is_from_me=False, redact_otp=True)
        if scan.injection_suspected or scan.redacted_otp:
            self.db.log_audit(
                "phone_send_blocked_safety",
                f"Blocked phone send via {source}: safety flags={scan.injection_flags}, otp={scan.redacted_otp}",
                actor=actor,
                severity="warning",
            )
            self.send_owner_receipt(
                f"Blocked send to '{recipient_query}' by safety scanner (OTP or suspicious text)."
            )
            return {"ok": False, "sent": False, "blocked": True, "reason": "safety_scanner"}

        resolved = self.resolve_single_recipient(recipient_query)
        if not resolved:
            self.db.log_audit(
                "phone_send_recipient_not_found",
                f"Could not resolve recipient '{recipient_query}' from {source}",
                actor=actor,
                severity="warning",
            )
            self.send_owner_receipt(f"Could not find a 1-on-1 contact matching '{recipient_query}'.")
            return {"ok": False, "sent": False, "error": f"Recipient not found: {recipient_query}"}

        draft = self.create_draft(
            recipient_handle=resolved["handle"],
            recipient_name=resolved["name"],
            chat_id=resolved["chat_id"],
            body=scan.sanitized_text,
            service=resolved["service"] if resolved["service"] in {"imessage", "sms"} else "auto",
            reason=f"Owner phone command via {source}",
            source=source,
        )

        if self.cfg.security.send_approval_mode == "auto_send" or self.db.is_contact_auto_send_allowed(resolved["handle"]):
            sent_res = self._deliver_approved_draft(
                draft,
                approval_method=f"{source}_autosend",
                actor=actor,
            )
            self.send_owner_receipt(f"Sent to {resolved['name']}: \"{draft['body']}\"")
            return {"ok": True, "auto_sent": True, **sent_res}

        # Non-allowlisted contact: queue draft & prompt quick phone reply confirmation!
        self.send_owner_receipt(
            f"Draft #{draft['id']} to {resolved['name']} ({resolved['handle']}):\n"
            f"\"{draft['body']}\"\n"
            f"Reply YES {draft['id']} to send, or NO {draft['id']} to cancel."
        )
        return {
            "ok": True,
            "sent": False,
            "awaiting_phone_confirm": True,
            "draft": draft,
        }

    def process_signed_outbox_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Verify HMAC-SHA256 signature on a Google Drive outbox file and dispatch safely."""
        req_id = str(payload.get("id") or "")
        recipient = str(payload.get("recipient") or "")
        body = str(payload.get("body") or "")
        created_at = str(payload.get("created_at") or "")
        sig = str(payload.get("hmac_sha256") or "")

        secret = read_outbox_secret(self.cfg)
        if not verify_outbox_hmac(
            secret,
            request_id=req_id,
            recipient=recipient,
            body=body,
            created_at=created_at,
            provided_sig=sig,
        ):
            self.db.log_audit(
                "outbox_invalid_signature",
                f"Rejected unsigned or tampered Google Drive outbox file (id={req_id!r})",
                actor="drive_outbox",
                severity="critical",
            )
            return {"ok": False, "rejected": True, "reason": "invalid_hmac_signature"}

        return self.handle_owner_phone_send(
            recipient_query=recipient,
            body=body,
            source="gemini_ios_outbox",
            actor="owner_gemini_ios",
        )

    def approve_and_send_trusted(self, draft_id: int, *, method: str, actor: str) -> dict[str, Any]:
        """Trusted human-only entrypoint used ONLY by the Web Inbox button click or local CLI."""
        draft = self.db.get_draft(draft_id)
        if not draft:
            raise KeyError(f"Draft #{draft_id} not found")
        if draft["status"] != "pending":
            return {"sent": False, "status": draft["status"], "error": f"Draft is {draft['status']}"}
        return self._deliver_approved_draft(draft, approval_method=method, actor=actor)

    def reject_draft(self, draft_id: int, *, actor: str = "user") -> dict[str, Any]:
        updated = self.db.mark_draft_status(draft_id, status="rejected", approval_method="rejected")
        if not updated:
            raise KeyError(f"Draft #{draft_id} not found")
        self.db.log_audit("draft_rejected", f"Rejected draft #{draft_id}", actor=actor)
        return updated

    # ------------------------------------------------------------------
    # Low-Lift GIF Search & Send
    # ------------------------------------------------------------------
    def search_gifs(self, query: str, *, limit: int = 6) -> dict[str, Any]:
        return _search_gifs(query, limit=limit)

    def send_gif(
        self,
        *,
        contact: str = "",
        query: str = "",
        gif_url: str = "",
        fallback_url: str = "",
        caption: str = "",
        chat_id: int | None = None,
        service: str = "auto",
        actor: str = "mcp_agent",
    ) -> dict[str, Any]:
        """Find (or use a chosen) animated GIF, download & verify it, and deliver via iMessage."""
        chosen_url = gif_url.strip()
        chosen_fallback = fallback_url.strip()
        chosen_title = query.strip() or "gif"
        provider = "direct_url"

        if not chosen_url:
            if not query.strip():
                raise ValueError("Provide either `query` (GIF description) or `gif_url`.")
            search_res = self.search_gifs(query, limit=6)
            if not search_res.get("ok") or not search_res.get("results"):
                return {
                    "ok": False,
                    "sent": False,
                    "error": search_res.get("error") or f"No GIFs found for '{query}'",
                }
            first = search_res["results"][0]
            chosen_url = str(first.get("url") or "")
            chosen_fallback = str(first.get("preview_url") or "")
            chosen_title = str(first.get("title") or query)
            provider = str(first.get("provider") or "tenor_public")

        cache_dir = self.cfg.paths.data_dir / "cache" / "gifs"
        dl = download_gif(
            chosen_url,
            cache_dir,
            fallback_url=chosen_fallback,
            slug_hint=chosen_title,
        )

        # Resolve recipient handle / chat_id
        recipient_handle = ""
        recipient_name = ""
        resolved_chat_id = chat_id
        resolved_service = service
        if resolved_chat_id is not None:
            chats = self.imessage.list_chats(limit=200)
            match = next((c for c in chats if int(c["chat_id"]) == int(resolved_chat_id)), None)
            if match:
                recipient_handle = match["chat_identifier"]
                recipient_name = match["display_name"]
                if resolved_service == "auto" and (match.get("service") or "").lower() in {"imessage", "sms"}:
                    resolved_service = str(match["service"]).lower()
            elif contact.strip():
                recipient_handle = contact.strip()
            else:
                raise ValueError(f"Chat #{resolved_chat_id} not found")
        else:
            if not contact.strip():
                raise ValueError("Provide `contact` (name/phone/email) or `chat_id`.")
            resolved = self.resolve_single_recipient(contact)
            if not resolved:
                return {"ok": False, "sent": False, "error": f"Could not find a contact matching '{contact}'"}
            recipient_handle = resolved["handle"]
            recipient_name = resolved["name"]
            resolved_chat_id = resolved["chat_id"]
            if resolved_service == "auto" and resolved.get("service") in {"imessage", "sms"}:
                resolved_service = str(resolved["service"])

        draft = self.create_draft(
            recipient_handle=recipient_handle,
            recipient_name=recipient_name,
            chat_id=resolved_chat_id,
            body=caption.strip(),
            attachment_path=dl["path"],
            service=resolved_service,
            reason=f"GIF send ({chosen_title})",
            source="agent_interactive",
        )
        send_res = self.request_send_via_mcp(int(draft["id"]), actor=actor)
        return {
            "ok": bool(send_res.get("sent", False)),
            "gif": {
                "title": chosen_title,
                "provider": provider,
                "source_url": dl["source_url"],
                "local_path": dl["path"],
                "bytes": dl["bytes"],
            },
            **send_res,
        }

    # ------------------------------------------------------------------
    # Action-Needed Triage Summary & Hourly Digest
    # ------------------------------------------------------------------
    def get_action_summary(
        self,
        *,
        hours: int = 24,
        only_unnotified: bool = False,
        mark_handled_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        """Return a prioritized list of incoming messages & staged items that need action."""
        if mark_handled_ids:
            for tid in mark_handled_ids:
                self.db.update_triage_status(int(tid), "handled")
            self.db.mark_triage_digest_notified([int(tid) for tid in mark_handled_ids])

        window_hours = max(1, min(int(hours), 168))
        since_iso = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).isoformat()
        events = self.db.list_actionable_triage_events(
            since_iso=since_iso,
            only_unnotified=only_unnotified,
            limit=30,
        )
        staged = self.db.list_staged_items(status="proposed", limit=20)
        pending_drafts = self.db.list_drafts(status="pending", limit=20)

        # Sort urgent -> high -> normal -> low, newest first within same urgency
        rank = {"urgent": 0, "high": 1, "normal": 2, "low": 3}
        events.sort(key=lambda e: (rank.get(str(e.get("urgency") or "normal"), 2), -int(e.get("message_rowid") or 0)))

        items: list[dict[str, Any]] = []
        for ev in events:
            items.append(
                {
                    "triage_id": ev["id"],
                    "message_rowid": ev["message_rowid"],
                    "chat_id": ev.get("chat_id"),
                    "sender_name": ev.get("sender_name") or ev.get("sender_handle"),
                    "sender_handle": ev.get("sender_handle"),
                    "urgency": ev.get("urgency") or "normal",
                    "needs_reply": bool(ev.get("needs_reply")),
                    "summary": ev.get("summary") or ev.get("sanitized_preview", "")[:160],
                    "received_at": ev.get("received_at"),
                    "digest_notified": bool(ev.get("digest_notified")),
                    "injection_warning": int(ev.get("injection_score") or 0) >= 35,
                }
            )

        return {
            "window_hours": window_hours,
            "action_needed_count": len(items),
            "action_items": items,
            "proposed_staged_count": len(staged),
            "proposed_staged_items": [
                {
                    "id": s["id"],
                    "kind": s["kind"],
                    "title": s["title"],
                    "contact_name": s.get("contact_name") or s.get("contact_handle"),
                    "start_iso": s.get("start_iso"),
                    "due_iso": s.get("due_iso"),
                }
                for s in staged
            ],
            "pending_drafts_count": len(pending_drafts),
        }

    def run_action_digest(self, *, hours: int = 24, force: bool = False) -> dict[str, Any]:
        """Hourly quiet-when-empty digest of incoming messages that need action."""
        if not force and not self.cfg.watcher.action_digest_enabled:
            return {"ok": True, "skipped": True, "reason": "disabled"}

        if not force:
            now_hour = datetime.now().hour
            q_start = int(self.cfg.watcher.action_digest_quiet_start_hour)
            q_end = int(self.cfg.watcher.action_digest_quiet_end_hour)
            in_quiet = (now_hour >= q_start or now_hour < q_end) if q_start > q_end else (q_start <= now_hour < q_end)
            if in_quiet:
                return {"ok": True, "skipped": True, "reason": "quiet_hours", "hour": now_hour}

        summary = self.get_action_summary(hours=hours, only_unnotified=True)
        items = summary["action_items"]
        if not items:
            return {"ok": True, "notified": False, "count": 0, "reason": "no_new_action_items"}

        lines = [f"{len(items)} message{'s' if len(items) != 1 else ''} need action:"]
        for idx, item in enumerate(items[:8], start=1):
            urg = str(item["urgency"]).upper()
            tag = f" ({urg})" if urg in {"HIGH", "URGENT"} else ""
            lines.append(f"{idx}. {item['sender_name']}{tag} — {item['summary']}")
        if len(items) > 8:
            lines.append(f"...and {len(items) - 8} more.")
        digest_text = "\n".join(lines)

        sent_self_chat = False
        if self.cfg.watcher.action_digest_send_to_self_chat and self.cfg.security.owner_handles:
            self.send_owner_receipt(digest_text)
            sent_self_chat = True

        if self.cfg.watcher.desktop_notifications:
            send_desktop_notification(
                "iMessage Hub — Action Needed",
                f"{len(items)} message{'s' if len(items) != 1 else ''} need action",
                items[0]["sender_name"] + ": " + str(items[0]["summary"])[:110],
            )

        triage_ids = [int(i["triage_id"]) for i in items]
        self.db.mark_triage_digest_notified(triage_ids)
        self.db.log_audit(
            "action_digest_sent",
            f"Delivered action-needed digest for {len(items)} message(s) (self_chat={sent_self_chat})",
            actor="watcher",
            details={"triage_ids": triage_ids, "sent_self_chat": sent_self_chat},
        )
        return {
            "ok": True,
            "notified": True,
            "count": len(items),
            "sent_self_chat": sent_self_chat,
            "digest_text": digest_text,
        }
