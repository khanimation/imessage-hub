"""Typed configuration and secure runtime directory initialization."""

from __future__ import annotations

import os
import re
import secrets
import shutil
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

DEFAULT_DATA_DIR = Path.home() / ".imessage-hub"
DEFAULT_WORKSPACE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_VAULT_DIR = DEFAULT_DATA_DIR / "vault"
DEFAULT_OUTBOX_DIR = DEFAULT_DATA_DIR / "outbox"


def _default_imsg_bin() -> str:
    return shutil.which("imsg") or "/opt/homebrew/bin/imsg"


def _expand(path_str: str) -> Path:
    return Path(os.path.expanduser(path_str)).resolve()


class PathsConfig(BaseModel):
    data_dir: Path = Field(default_factory=lambda: DEFAULT_DATA_DIR)
    vault_dir: Path = Field(default_factory=lambda: DEFAULT_VAULT_DIR)
    outbox_dir: Path = Field(default_factory=lambda: DEFAULT_OUTBOX_DIR)
    chat_db_path: Path = Field(default_factory=lambda: Path.home() / "Library" / "Messages" / "chat.db")
    imsg_bin: str = Field(default_factory=_default_imsg_bin)

    @property
    def hub_db_path(self) -> Path:
        return self.data_dir / "hub.db"

    @property
    def token_path(self) -> Path:
        return self.data_dir / "token"

    @property
    def outbox_secret_path(self) -> Path:
        return self.data_dir / "outbox_secret"

    @property
    def env_path(self) -> Path:
        return self.data_dir / ".env"

    @property
    def config_path(self) -> Path:
        return self.data_dir / "config.toml"

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"


class ServerConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8765

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def mcp_url(self) -> str:
        return f"{self.base_url}/mcp"


class SecurityConfig(BaseModel):
    send_approval_mode: Literal["auto_send", "session_aware", "mac_dialog", "web_only"] = "auto_send"
    taint_window_seconds: int = 600
    owner_handles: list[str] = Field(default_factory=list)
    self_chat_command_prefix: str = "/gem"
    enable_drive_outbox_bridge: bool = True
    enable_self_chat_commands: bool = True
    confirm_external_sync_via_dialog: bool = False
    redact_otp_codes: bool = True
    skip_short_code_triage: bool = True
    max_sends_per_hour: int = 20
    approval_dialog_timeout_seconds: int = 120


class WatcherConfig(BaseModel):
    enabled: bool = True
    catchup_interval_seconds: int = 30
    desktop_notifications: bool = True
    extract_from_sent_messages: bool = True
    context_window_messages: int = 6
    action_digest_enabled: bool = False
    action_digest_interval_minutes: int = 60
    action_digest_quiet_start_hour: int = 22
    action_digest_quiet_end_hour: int = 8
    action_digest_send_to_self_chat: bool = True


class ExtractorConfig(BaseModel):
    backend: Literal["heuristic", "ollama", "gemini", "claude"] = "heuristic"
    model: str = "gemini-3.1-flash-lite"
    ollama_url: str = "http://127.0.0.1:11434"
    timeout_seconds: int = 45
    fallback_to_heuristic: bool = True


class IntegrationsConfig(BaseModel):
    apple_calendar_name: str = "Home"
    apple_reminders_list: str = "Reminders"
    apple_notes_folder: str = "iMessage Context"


class HubConfig(BaseModel):
    paths: PathsConfig = Field(default_factory=PathsConfig)
    server: ServerConfig = Field(default_factory=ServerConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    watcher: WatcherConfig = Field(default_factory=WatcherConfig)
    extractor: ExtractorConfig = Field(default_factory=ExtractorConfig)
    integrations: IntegrationsConfig = Field(default_factory=IntegrationsConfig)


def _normalize_paths_dict(raw_paths: dict[str, object]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in raw_paths.items():
        if k in {"data_dir", "vault_dir", "outbox_dir", "chat_db_path"} and isinstance(v, str):
            out[k] = _expand(v)
        else:
            out[k] = v
    return out


def load_config(config_path: Path | None = None) -> HubConfig:
    """Load HubConfig from TOML file if present, with safe defaults and env overrides."""
    env_data_dir = os.environ.get("IMESSAGE_HUB_DATA_DIR")
    data_dir = _expand(env_data_dir) if env_data_dir else DEFAULT_DATA_DIR
    resolved_config_path = config_path or Path(
        os.environ.get("IMESSAGE_HUB_CONFIG", str(data_dir / "config.toml"))
    )

    raw: dict[str, object] = {}
    if resolved_config_path.exists():
        with resolved_config_path.open("rb") as f:
            raw = tomllib.load(f)

    if isinstance(raw.get("paths"), dict):
        raw["paths"] = _normalize_paths_dict(raw["paths"])  # type: ignore[arg-type]

    cfg = HubConfig.model_validate(raw)

    # Enforce loopback binding regardless of misconfiguration
    if cfg.server.host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError(
            f"Refusing non-loopback server.host={cfg.server.host!r}. "
            "imessage-hub must only bind locally (127.0.0.1)."
        )

    if env_data_dir:
        cfg.paths.data_dir = data_dir
    if env_vault := os.environ.get("IMESSAGE_HUB_VAULT_DIR"):
        cfg.paths.vault_dir = _expand(env_vault)
    if env_chat_db := os.environ.get("IMESSAGE_HUB_CHAT_DB"):
        cfg.paths.chat_db_path = _expand(env_chat_db)
    if env_backend := os.environ.get("IMESSAGE_HUB_EXTRACTOR_BACKEND"):
        cfg.extractor.backend = env_backend  # type: ignore[assignment]
    if env_port := os.environ.get("IMESSAGE_HUB_PORT"):
        cfg.server.port = int(env_port)

    load_local_env(cfg)
    return cfg


def load_local_env(cfg: HubConfig, *, override: bool = False) -> None:
    """Load private API keys from ~/.imessage-hub/.env (0600, never synced to Google Drive)."""
    env_file = cfg.paths.env_path
    if not env_file.exists():
        return
    try:
        for raw_line in env_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            key = k.strip()
            val = v.strip().strip('"').strip("'")
            if key and (override or key not in os.environ):
                os.environ[key] = val
    except OSError:
        pass


def save_api_key_to_env(cfg: HubConfig, env_var: str, secret_value: str) -> Path:
    """Safely persist an API key into ~/.imessage-hub/.env with 0600 permissions."""
    ensure_runtime_dirs(cfg)
    env_file = cfg.paths.env_path
    existing: dict[str, str] = {}
    if env_file.exists():
        for raw_line in env_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            existing[k.strip()] = v.strip()

    clean_val = secret_value.strip()
    existing[env_var] = clean_val
    content = "# Local API keys for imessage-hub (mode 0600, never synced to Google Drive)\n" + "".join(
        f"{k}={v}\n" for k, v in existing.items()
    )
    fd = os.open(env_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(env_file, 0o600)
    os.environ[env_var] = clean_val
    return env_file


DEFAULT_MODELS_BY_BACKEND: dict[str, str] = {
    "gemini": "gemini-3.1-flash-lite",
    "ollama": "gemma3:4b",
    "claude": "claude-sonnet-4-20250514",
    "heuristic": "heuristic",
}


def update_extractor_in_config(
    cfg: HubConfig,
    *,
    backend: Literal["heuristic", "ollama", "gemini", "claude"],
    model: str | None = None,
) -> tuple[str, str]:
    """Persist [extractor] backend & model to ~/.imessage-hub/config.toml and update cfg in place."""
    ensure_runtime_dirs(cfg)
    chosen_model = (model or "").strip() or DEFAULT_MODELS_BY_BACKEND[backend]
    cfg.extractor.backend = backend
    cfg.extractor.model = chosen_model

    conf_path = cfg.paths.config_path
    text = conf_path.read_text(encoding="utf-8") if conf_path.exists() else ""

    if "[extractor]" in text:
        # Update only within the [extractor] section
        parts = re.split(r"(?m)(?=^\[)", text)
        updated_parts = []
        for part in parts:
            if part.startswith("[extractor]"):
                if re.search(r'(?m)^backend\s*=\s*".*?"', part):
                    part = re.sub(r'(?m)^backend\s*=\s*".*?"', f'backend = "{backend}"', part, count=1)
                else:
                    part += f'\nbackend = "{backend}"\n'
                if re.search(r'(?m)^model\s*=\s*".*?"', part):
                    part = re.sub(r'(?m)^model\s*=\s*".*?"', f'model = "{chosen_model}"', part, count=1)
                else:
                    part += f'model = "{chosen_model}"\n'
            updated_parts.append(part)
        text = "".join(updated_parts)
    else:
        text += f'\n[extractor]\nbackend = "{backend}"\nmodel = "{chosen_model}"\n'

    conf_path.write_text(text, encoding="utf-8")
    return backend, chosen_model


def ensure_runtime_dirs(cfg: HubConfig) -> str:
    """Create local runtime dirs, vault dirs, default config, and 0600 bearer token."""
    cfg.paths.data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg.paths.data_dir, 0o700)
    cfg.paths.log_dir.mkdir(parents=True, exist_ok=True)

    for sub in ("contacts", "events", "digests"):
        (cfg.paths.vault_dir / sub).mkdir(parents=True, exist_ok=True)
    for sub in ("pending", "sent", "rejected"):
        (cfg.paths.outbox_dir / sub).mkdir(parents=True, exist_ok=True)

    # Generate or load per-install bearer token (never stored in Google Drive)
    token_path = cfg.paths.token_path
    if not token_path.exists():
        token = secrets.token_urlsafe(32)
        fd = os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (token + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    else:
        os.chmod(token_path, 0o600)
        token = token_path.read_text(encoding="utf-8").strip()

    # Generate or load per-install HMAC secret for Google Drive Outbox verification (never in Google Drive)
    outbox_secret_path = cfg.paths.outbox_secret_path
    if not outbox_secret_path.exists():
        secret_hex = secrets.token_hex(32)
        fd = os.open(outbox_secret_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (secret_hex + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    else:
        os.chmod(outbox_secret_path, 0o600)

    # Copy example config on first init if missing
    if not cfg.paths.config_path.exists():
        example = DEFAULT_WORKSPACE_DIR / "config.example.toml"
        if example.exists():
            cfg.paths.config_path.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")

    return token


def read_bearer_token(cfg: HubConfig) -> str:
    """Read local bearer token, initializing if needed."""
    if not cfg.paths.token_path.exists():
        return ensure_runtime_dirs(cfg)
    return cfg.paths.token_path.read_text(encoding="utf-8").strip()


def read_outbox_secret(cfg: HubConfig) -> str:
    """Read local HMAC-SHA256 shared secret for the Gemini iOS Google Drive outbox bridge."""
    if not cfg.paths.outbox_secret_path.exists():
        ensure_runtime_dirs(cfg)
    return cfg.paths.outbox_secret_path.read_text(encoding="utf-8").strip()
