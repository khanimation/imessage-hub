"""Tests for low-lift GIF search/send and hourly action-needed digest."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from imessage_hub.config import (
    ExtractorConfig,
    HubConfig,
    PathsConfig,
    SecurityConfig,
    WatcherConfig,
)
from imessage_hub.gif_search import download_gif
from imessage_hub.services import HubService

MINIMAL_GIF = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"


def _make_svc(tmp_path: Path) -> HubService:
    chat_db = tmp_path / "chat.db"
    conn = sqlite3.connect(str(chat_db))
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
    conn.execute("INSERT INTO chat VALUES (1, '+15550101234', 'iMessage;-;+15550101234', 'Jordan Taylor', 'iMessage')")
    conn.execute("INSERT INTO chat_handle_join VALUES (1, 1)")
    conn.commit()
    conn.close()

    cfg = HubConfig(
        paths=PathsConfig(
            data_dir=tmp_path / "data",
            vault_dir=tmp_path / "vault",
            outbox_dir=tmp_path / "outbox",
            chat_db_path=chat_db,
        ),
        security=SecurityConfig(
            send_approval_mode="auto_send",
            owner_handles=["+15550109999"],
        ),
        watcher=WatcherConfig(desktop_notifications=False),
        extractor=ExtractorConfig(backend="heuristic"),
    )
    return HubService(cfg)


def test_download_gif_rejects_disallowed_host_and_bad_magic_bytes(tmp_path: Path):
    with pytest.raises(ValueError, match="Failed to download valid GIF"):
        download_gif("https://evil.example.com/payload.gif", tmp_path)

    fake_resp = MagicMock()
    fake_resp.content = b"<html>not a gif</html>"
    fake_resp.raise_for_status = MagicMock()
    fake_client = MagicMock()
    fake_client.__enter__.return_value.get.return_value = fake_resp
    with patch("imessage_hub.gif_search.httpx.Client", return_value=fake_client):
        with pytest.raises(ValueError, match="Failed to download valid GIF"):
            download_gif("https://media.tenor.com/abc/fake.gif", tmp_path)


def test_send_gif_auto_sends_verified_gif(tmp_path: Path):
    svc = _make_svc(tmp_path)

    fake_search = {
        "ok": True,
        "query": "homer bush",
        "provider": "tenor_public",
        "count": 1,
        "results": [
            {
                "title": "the simpsons bush",
                "url": "https://media.tenor.com/abcAAAAC/the-simpsons-bush.gif",
                "preview_url": "https://media.tenor.com/abcAAAAM/the-simpsons-bush.gif",
                "provider": "tenor_public",
            }
        ],
    }
    fake_resp = MagicMock()
    fake_resp.content = MINIMAL_GIF
    fake_resp.raise_for_status = MagicMock()
    fake_client = MagicMock()
    fake_client.__enter__.return_value.get.return_value = fake_resp

    with (
        patch("imessage_hub.services._search_gifs", return_value=fake_search),
        patch("imessage_hub.gif_search.httpx.Client", return_value=fake_client),
        patch.object(svc.imessage, "send_message_now", return_value={"status": "sent"}) as mock_send,
    ):
        res = svc.send_gif(contact="Jordan Taylor", query="homer bush", caption="Me right now")
        assert res["ok"] is True
        assert res["sent"] is True
        assert res["gif"]["title"] == "the simpsons bush"
        assert res["gif"]["local_path"].endswith(".gif")
        mock_send.assert_called_once()
        assert mock_send.call_args.kwargs["attachment_path"].endswith(".gif")


def test_action_summary_and_hourly_digest_quiet_when_empty(tmp_path: Path):
    svc = _make_svc(tmp_path)

    # 1. Non-actionable FYI + OTP messages should NOT appear in action summary
    svc.db.record_triage_event(
        message_rowid=10,
        chat_id=1,
        sender_handle="+15550101234",
        sender_name="Jordan Taylor",
        is_from_me=False,
        received_at="2026-12-29T15:00:00+00:00",
        sanitized_preview="Sounds good thanks!",
        redacted_otp=False,
        injection_score=0,
        injection_flags=[],
        urgency="low",
        needs_reply=False,
        summary="Simple acknowledgement.",
        llm_backend="gemini",
    )
    svc.db.record_triage_event(
        message_rowid=11,
        chat_id=1,
        sender_handle="22395",
        sender_name="22395",
        is_from_me=False,
        received_at="2026-12-29T15:01:00+00:00",
        sanitized_preview="Your code is [REDACTED_OTP]",
        redacted_otp=True,
        injection_score=0,
        injection_flags=[],
        urgency="low",
        needs_reply=False,
        summary="OTP code",
        llm_backend="local_otp_guard",
    )

    empty = svc.get_action_summary(hours=24)
    assert empty["action_needed_count"] == 0

    with patch.object(svc, "send_owner_receipt") as mock_receipt:
        d0 = svc.run_action_digest(force=True)
        assert d0["notified"] is False
        mock_receipt.assert_not_called()

    # 2. Actionable message triggers digest ONCE, then stays silent on second run
    svc.db.record_triage_event(
        message_rowid=12,
        chat_id=1,
        sender_handle="+15550101234",
        sender_name="Jordan Taylor",
        is_from_me=False,
        received_at="2026-12-29T15:05:00+00:00",
        sanitized_preview="Can you pick up snacks before 5pm?",
        redacted_otp=False,
        injection_score=0,
        injection_flags=[],
        urgency="high",
        needs_reply=True,
        summary="Asked if you can pick up snacks before 5pm.",
        llm_backend="gemini",
    )

    summary = svc.get_action_summary(hours=24)
    assert summary["action_needed_count"] == 1
    assert summary["action_items"][0]["sender_name"] == "Jordan Taylor"

    with patch.object(svc, "send_owner_receipt") as mock_receipt:
        d1 = svc.run_action_digest(force=True)
        assert d1["notified"] is True
        assert d1["count"] == 1
        assert "Jordan Taylor" in d1["digest_text"]
        mock_receipt.assert_called_once()

        # Second run should NOT double-notify for the same message
        d2 = svc.run_action_digest(force=True)
        assert d2["notified"] is False
        assert mock_receipt.call_count == 1
