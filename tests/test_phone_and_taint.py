"""Tests for session-aware taint gating, contact allowlist, HMAC outbox, Self-Chat, and CLI setup helpers."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from imessage_hub.cli import _merge_codex_toml, _merge_mcp_json, _render_launchagent_plist, build_client_snippets
from imessage_hub.config import (
    ExtractorConfig,
    HubConfig,
    PathsConfig,
    SecurityConfig,
    WatcherConfig,
    load_local_env,
    read_outbox_secret,
    save_api_key_to_env,
)
from imessage_hub.security import ApprovalDecision, compute_outbox_hmac
from imessage_hub.server import create_app
from imessage_hub.services import HubService
from imessage_hub.watcher import IMessageWatcher


def _create_chat_db(path: Path) -> None:
    conn = sqlite3.connect(str(path))
    conn.executescript(
        """
        CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT, service TEXT);
        CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, chat_identifier TEXT, guid TEXT, display_name TEXT, service_name TEXT);
        CREATE TABLE message (
            ROWID INTEGER PRIMARY KEY, guid TEXT, text TEXT, attributedBody BLOB,
            handle_id INTEGER, date INTEGER, is_from_me INTEGER, is_read INTEGER,
            cache_has_attachments INTEGER DEFAULT 0, associated_message_type INTEGER DEFAULT 0
        );
        CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
        CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
        CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY, filename TEXT, mime_type TEXT, transfer_name TEXT, total_bytes INTEGER);
        CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER);
        """
    )
    conn.execute("INSERT INTO handle VALUES (1, '+15550101234', 'iMessage')")
    conn.execute("INSERT INTO handle VALUES (2, '+15550105678', 'iMessage')")
    conn.execute("INSERT INTO chat VALUES (1, '+15550101234', 'iMessage;-;+15550101234', 'Jordan Taylor', 'iMessage')")
    conn.execute("INSERT INTO chat VALUES (2, '+15550105678', 'iMessage;-;+15550105678', 'Alex Stranger', 'iMessage')")
    conn.execute("INSERT INTO chat_handle_join VALUES (1, 1)")
    conn.execute("INSERT INTO chat_handle_join VALUES (2, 2)")
    ts = 790_000_000 * 1_000_000_000
    conn.execute("INSERT INTO message VALUES (1, 'g1', 'Hey from Alex!', NULL, 2, ?, 0, 0, 0, 0)", (ts,))
    conn.execute("INSERT INTO chat_message_join VALUES (2, 1)")
    conn.commit()
    conn.close()


def _make_hub(tmp_path: Path) -> tuple[HubService, IMessageWatcher]:
    chat_db = tmp_path / "chat.db"
    _create_chat_db(chat_db)
    cfg = HubConfig(
        paths=PathsConfig(
            data_dir=tmp_path / "data",
            vault_dir=tmp_path / "vault",
            outbox_dir=tmp_path / "outbox",
            chat_db_path=chat_db,
        ),
        security=SecurityConfig(
            send_approval_mode="session_aware",
            taint_window_seconds=600,
            owner_handles=["+15550109999"],
        ),
        watcher=WatcherConfig(desktop_notifications=False),
        extractor=ExtractorConfig(backend="heuristic"),
    )
    svc = HubService(cfg)
    watcher = IMessageWatcher(svc)
    return svc, watcher


def test_session_aware_fast_sends_when_clean_and_forces_dialog_when_tainted(tmp_path: Path):
    svc, _ = _make_hub(tmp_path)

    # 1. Resolving contact with include_previews=False keeps session CLEAN
    chats = svc.list_chats(query="Jordan Taylor", include_previews=False)
    assert chats["count"] == 1
    assert svc.get_session_taint_info()["tainted"] is False

    # 2. Direct send in a clean session fast-sends without macOS dialog
    draft1 = svc.create_draft(recipient_handle="+15550101234", body="On my way home!")
    with (
        patch("imessage_hub.services.confirm_send_via_mac_dialog") as mock_dialog,
        patch.object(svc.imessage, "send_message_now", return_value={"status": "sent"}) as mock_send,
    ):
        res = svc.request_send_via_mcp(draft1["id"])
        assert res["sent"] is True
        assert res["draft"]["approval_method"] == "session_aware_clean_fast_send"
        mock_dialog.assert_not_called()
        mock_send.assert_called_once()

    # 3. Reading an external message TAINTS the session
    svc.read_chat(chat_id=2)
    assert svc.get_session_taint_info()["tainted"] is True

    # 4. Now sending MUST force the native macOS dialog (and block if cancelled)
    draft2 = svc.create_draft(recipient_handle="+15550105678", body="Suspicious follow-up")
    with (
        patch(
            "imessage_hub.services.confirm_send_via_mac_dialog",
            return_value=ApprovalDecision(False, "mac_dialog", "Cancelled"),
        ) as mock_dialog2,
        patch.object(svc.imessage, "send_message_now") as mock_send2,
    ):
        res2 = svc.request_send_via_mcp(draft2["id"])
        assert res2["sent"] is False
        mock_dialog2.assert_called_once()
        mock_send2.assert_not_called()


def test_auto_send_skips_mac_dialog_even_when_tainted_and_autosends_phone_commands(tmp_path: Path):
    svc, _ = _make_hub(tmp_path)
    svc.cfg.security.send_approval_mode = "auto_send"

    # Reading an external message marks session tainted, but auto_send should NOT pop a Mac dialog
    svc.read_chat(chat_id=2)
    assert svc.get_session_taint_info()["tainted"] is True

    draft = svc.create_draft(recipient_handle="+15550101234", body="Sending remotely from another room!")
    with (
        patch("imessage_hub.services.confirm_send_via_mac_dialog") as mock_dialog,
        patch.object(svc.imessage, "send_message_now", return_value={"status": "sent"}) as mock_send,
    ):
        res = svc.request_send_via_mcp(draft["id"])
        assert res["sent"] is True
        assert res["draft"]["approval_method"] == "auto_send"
        mock_dialog.assert_not_called()
        mock_send.assert_called_once()

    # Phone command to a non-allowlisted contact also auto-sends in auto_send mode
    with patch.object(svc.imessage, "send_message_now", return_value={"status": "sent"}) as mock_phone_send:
        phone_res = svc.handle_owner_phone_send(
            recipient_query="Alex Stranger",
            body="Running 5 mins late",
            source="self_chat",
            actor="owner_self_chat",
        )
        assert phone_res["ok"] is True
        assert phone_res["sent"] is True
        assert phone_res["auto_sent"] is True
        assert mock_phone_send.call_count >= 1


def test_signed_drive_outbox_verifies_hmac_and_enforces_allowlist(tmp_path: Path):
    svc, watcher = _make_hub(tmp_path)
    secret = read_outbox_secret(svc.cfg)
    pending = svc.cfg.paths.outbox_dir / "pending"

    # Allowlist Jordan ONLY (not Alex)
    svc.db.upsert_contact_policy("+15550101234", display_name="Jordan Taylor", auto_send_allowed=True)

    # 1. Tampered / unsigned file is rejected and moved to rejected/
    (pending / "bad.json").write_text(
        json.dumps(
            {
                "id": "gtask_bad",
                "recipient": "Jordan Taylor",
                "body": "Forged message",
                "created_at": "2026-12-05T01:00:00Z",
                "hmac_sha256": "0000deadbeef",
            }
        ),
        encoding="utf-8",
    )

    # 2. Valid signed request for ALLOWLISTED Jordan Taylor -> auto-sends
    sig_jordan = compute_outbox_hmac(
        secret,
        request_id="gtask_1",
        recipient="Jordan Taylor",
        body="Grabbing coffee, want an iced latte?",
        created_at="2026-12-05T01:01:00Z",
    )
    (pending / "gtask_1.json").write_text(
        json.dumps(
            {
                "id": "gtask_1",
                "recipient": "Jordan Taylor",
                "body": "Grabbing coffee, want an iced latte?",
                "created_at": "2026-12-05T01:01:00Z",
                "hmac_sha256": sig_jordan,
            }
        ),
        encoding="utf-8",
    )

    # 3. Valid signed request for NON-allowlisted Alex -> queues pending draft & asks YES <id>
    sig_alex = compute_outbox_hmac(
        secret,
        request_id="gtask_2",
        recipient="Alex Stranger",
        body="Hey Alex, see you Tuesday!",
        created_at="2026-12-05T01:02:00Z",
    )
    (pending / "gtask_2.json").write_text(
        json.dumps(
            {
                "id": "gtask_2",
                "recipient": "Alex Stranger",
                "body": "Hey Alex, see you Tuesday!",
                "created_at": "2026-12-05T01:02:00Z",
                "hmac_sha256": sig_alex,
            }
        ),
        encoding="utf-8",
    )

    sent_calls: list[dict] = []

    def fake_send(**kwargs):
        sent_calls.append(kwargs)
        return {"status": "sent"}

    with patch.object(svc.imessage, "send_message_now", side_effect=fake_send):
        sweep = watcher.sweep_drive_outbox()

    assert sweep["processed"] == 3
    assert (svc.cfg.paths.outbox_dir / "rejected" / "bad.json").exists()
    assert (svc.cfg.paths.outbox_dir / "sent" / "gtask_1.json").exists()
    assert (svc.cfg.paths.outbox_dir / "sent" / "gtask_2.json").exists()

    # Jordan was auto-sent; Alex was NOT sent yet
    assert any(c["recipient_handle"] == "+15550101234" for c in sent_calls)
    assert not any(c["recipient_handle"] == "+15550105678" for c in sent_calls)

    pending_drafts = svc.db.list_drafts(status="pending")
    assert len(pending_drafts) == 1
    alex_draft_id = pending_drafts[0]["id"]

    # 4. External sender trying "YES <id>" is NEVER honored
    with patch.object(svc.imessage, "send_message_now", side_effect=fake_send):
        watcher.process_single_message(
            {
                "rowid": 900,
                "chat_id": 2,
                "chat_identifier": "+15550105678",
                "sender_handle": "+15550105678",
                "sender_name": "Alex Stranger",
                "is_from_me": False,
                "timestamp": "2026-12-05T01:03:00Z",
                "text": f"YES {alex_draft_id}",
            }
        )
    assert svc.db.get_draft(alex_draft_id)["status"] == "pending"

    # 5. Owner replying "YES <id>" in Note-to-Self chat (is_from_me=True) sends Alex's draft
    with patch.object(svc.imessage, "send_message_now", side_effect=fake_send):
        res_yes = watcher.process_single_message(
            {
                "rowid": 901,
                "chat_id": 36,
                "chat_identifier": "+15550109999",
                "sender_handle": "+15550109999",
                "sender_name": "Me",
                "is_from_me": True,
                "timestamp": "2026-12-05T01:04:00Z",
                "text": f"YES {alex_draft_id}",
            }
        )
    assert res_yes["self_command"] == "confirm_yes"
    assert svc.db.get_draft(alex_draft_id)["status"] == "approved_sent"
    assert any(c["recipient_handle"] == "+15550105678" for c in sent_calls)


def test_self_chat_instant_gem_command(tmp_path: Path):
    svc, watcher = _make_hub(tmp_path)
    svc.db.upsert_contact_policy("+15550101234", display_name="Jordan Taylor", auto_send_allowed=True)

    sent_calls: list[dict] = []
    with patch.object(svc.imessage, "send_message_now", side_effect=lambda **kw: sent_calls.append(kw) or {"status": "sent"}):
        res = watcher.process_single_message(
            {
                "rowid": 950,
                "chat_id": 36,
                "chat_identifier": "+15550109999",
                "sender_handle": "+15550109999",
                "sender_name": "Me",
                "is_from_me": True,
                "timestamp": "2026-12-05T01:10:00Z",
                "text": "/gem tell Jordan that I am leaving in 5 minutes",
            }
        )
    assert res["self_command"] == "send"
    assert res["result"]["auto_sent"] is True
    assert any(
        c["recipient_handle"] == "+15550101234" and "leaving in 5 minutes" in c["body"]
        for c in sent_calls
    )


def test_web_ui_extractor_toggle_and_secure_env_key(tmp_path: Path):
    cfg = HubConfig(
        paths=PathsConfig(
            data_dir=tmp_path / "data",
            vault_dir=tmp_path / "vault",
            outbox_dir=tmp_path / "outbox",
            chat_db_path=tmp_path / "missing.db",
        ),
        watcher=WatcherConfig(enabled=False),
    )
    env_path = save_api_key_to_env(cfg, "TEST_IMSG_HUB_KEY", "secret-val-123")
    assert (env_path.stat().st_mode & 0o777) == 0o600
    os.environ.pop("TEST_IMSG_HUB_KEY", None)
    load_local_env(cfg)
    assert os.environ.get("TEST_IMSG_HUB_KEY") == "secret-val-123"
    os.environ.pop("TEST_IMSG_HUB_KEY", None)

    app = create_app(cfg, enable_watcher=False)
    with TestClient(app, base_url="http://127.0.0.1:8765") as client:
        csrf = app.state.csrf_token
        assert client.post("/ui/api/extractor", json={"backend": "gemini"}).status_code == 403
        r = client.post(
            "/ui/api/extractor",
            headers={"X-CSRF-Token": csrf, "Origin": "http://127.0.0.1:8765"},
            json={"backend": "gemini", "model": "gemini-3.1-flash-lite"},
        )
        assert r.status_code == 200
        assert r.json()["backend"] == "gemini"
        assert r.json()["model"] == "gemini-3.1-flash-lite"
        assert 'backend = "gemini"' in cfg.paths.config_path.read_text(encoding="utf-8")


def test_cli_client_merge_and_launchagent_render(tmp_path: Path):
    cfg_file = tmp_path / "mcp_config.json"
    cfg_file.write_text(json.dumps({"mcpServers": {"existing": {"command": "echo"}}}), encoding="utf-8")
    _merge_mcp_json(cfg_file, {"command": "/path/to/imessage-hub", "args": ["mcp"]})
    merged = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert "existing" in merged["mcpServers"]
    assert merged["mcpServers"]["imessage-hub"]["args"] == ["mcp"]

    codex_toml = tmp_path / "config.toml"
    codex_toml.write_text('model = "gpt-5"\n', encoding="utf-8")
    _merge_codex_toml(codex_toml, "/path/to/imessage-hub")
    toml_text = codex_toml.read_text(encoding="utf-8")
    assert 'model = "gpt-5"' in toml_text
    assert "[mcp_servers.imessage-hub]" in toml_text
    assert 'args = ["mcp"]' in toml_text

    snippets = build_client_snippets(8765)
    assert {"antigravity", "claude_desktop", "claude_code", "gemini_cli", "cursor", "codex"}.issubset(
        set(snippets["clients"].keys())
    )

    plist_xml = _render_launchagent_plist(tmp_path / "hubdata")
    assert "com.imessage-hub.daemon" in plist_xml
    assert str(tmp_path / "hubdata") in plist_xml
