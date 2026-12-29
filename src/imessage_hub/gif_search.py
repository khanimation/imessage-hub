"""Low-lift animated GIF search and verified local download for iMessage attachments.

Supports:
1. Optional KLIPY API (`KLIPY_API_KEY`)
2. Optional GIPHY API (`GIPHY_API_KEY`)
3. Zero-key Tenor public web search fallback (works out of the box with no API key)

All downloaded GIFs are host-allowlisted (SSRF protection), size-capped, and verified
for valid `GIF87a`/`GIF89a` magic bytes before being passed to Messages.app.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx

ALLOWED_GIF_HOSTS = (
    "media.tenor.com",
    "c.tenor.com",
    "media.giphy.com",
    "media0.giphy.com",
    "media1.giphy.com",
    "media2.giphy.com",
    "media3.giphy.com",
    "media4.giphy.com",
    "i.giphy.com",
    "static.klipy.com",
    "media.klipy.com",
)

MAX_GIF_BYTES = 10 * 1024 * 1024  # 10 MB cap for snappy iMessage delivery
_TENOR_GIF_RE = re.compile(r"https://media\.tenor\.com/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+\.gif")


def _slug_to_title(url: str) -> str:
    """Turn `https://media.tenor.com/xyz/the-simpsons-bush.gif` into `the simpsons bush`."""
    filename = urlparse(url).path.rsplit("/", 1)[-1]
    stem = re.sub(r"\.gif$", "", filename, flags=re.IGNORECASE)
    return re.sub(r"[-_]+", " ", stem).strip() or "gif"


def _is_allowed_gif_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    if parsed.scheme != "https":
        return False
    host = (parsed.hostname or "").lower()
    return host in ALLOWED_GIF_HOSTS or host.endswith(".tenor.com") or host.endswith(".giphy.com") or host.endswith(".klipy.com")


def _search_klipy(query: str, limit: int, api_key: str) -> list[dict[str, Any]]:
    url = f"https://api.klipy.com/api/v1/{quote(api_key, safe='')}/gifs/search"
    resp = httpx.get(url, params={"q": query, "per_page": limit}, timeout=10.0)
    resp.raise_for_status()
    data = resp.json()
    items = (data.get("data") or {}).get("data") or []
    results: list[dict[str, Any]] = []
    for item in items[:limit]:
        file_obj = item.get("file") or {}
        md = file_obj.get("md") or file_obj.get("sm") or file_obj.get("hd") or {}
        gif_info = md.get("gif") or {}
        gif_url = gif_info.get("url") or ""
        if not gif_url:
            continue
        results.append(
            {
                "title": str(item.get("title") or _slug_to_title(gif_url)),
                "url": gif_url,
                "preview_url": gif_url,
                "provider": "klipy",
            }
        )
    return results


def _search_giphy(query: str, limit: int, api_key: str) -> list[dict[str, Any]]:
    resp = httpx.get(
        "https://api.giphy.com/v1/gifs/search",
        params={"api_key": api_key, "q": query, "limit": limit, "rating": "pg-13"},
        timeout=10.0,
    )
    resp.raise_for_status()
    items = resp.json().get("data") or []
    results: list[dict[str, Any]] = []
    for item in items[:limit]:
        images = item.get("images") or {}
        chosen = images.get("downsized_medium") or images.get("fixed_height") or images.get("original") or {}
        gif_url = chosen.get("url") or ""
        if not gif_url:
            continue
        results.append(
            {
                "title": str(item.get("title") or _slug_to_title(gif_url)),
                "url": gif_url,
                "preview_url": (images.get("fixed_height_small") or {}).get("url") or gif_url,
                "provider": "giphy",
            }
        )
    return results


def _search_tenor_public(query: str, limit: int) -> list[dict[str, Any]]:
    slug = re.sub(r"[^a-z0-9]+", "-", query.strip().lower()).strip("-")
    if not slug:
        return []
    url = f"https://tenor.com/search/{quote(slug, safe='-')}-gifs"
    resp = httpx.get(
        url,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
            )
        },
        follow_redirects=True,
        timeout=10.0,
    )
    resp.raise_for_status()
    raw_urls = list(dict.fromkeys(_TENOR_GIF_RE.findall(resp.text)))
    results: list[dict[str, Any]] = []
    seen_stems: set[str] = set()
    for gif_url in raw_urls:
        title = _slug_to_title(gif_url)
        stem_key = title.lower()
        if stem_key in seen_stems:
            continue
        seen_stems.add(stem_key)
        # Prefer full animated AAAAC variant when available, fallback to preview URL on download
        hd_url = gif_url.replace("AAAAM/", "AAAAC/") if "AAAAM/" in gif_url else gif_url
        results.append(
            {
                "title": title,
                "url": hd_url,
                "preview_url": gif_url,
                "provider": "tenor_public",
            }
        )
        if len(results) >= limit:
            break
    return results


def search_gifs(query: str, *, limit: int = 6) -> dict[str, Any]:
    """Search animated GIFs matching a natural-language query or vibe."""
    q = query.strip()
    if not q:
        raise ValueError("GIF search query cannot be empty")
    limit = max(1, min(int(limit), 12))

    klipy_key = os.environ.get("KLIPY_API_KEY", "").strip()
    giphy_key = os.environ.get("GIPHY_API_KEY", "").strip()

    errors: list[str] = []
    if klipy_key:
        try:
            items = _search_klipy(q, limit, klipy_key)
            if items:
                return {"ok": True, "query": q, "provider": "klipy", "count": len(items), "results": items}
        except Exception as exc:
            errors.append(f"klipy: {exc}")

    if giphy_key:
        try:
            items = _search_giphy(q, limit, giphy_key)
            if items:
                return {"ok": True, "query": q, "provider": "giphy", "count": len(items), "results": items}
        except Exception as exc:
            errors.append(f"giphy: {exc}")

    try:
        items = _search_tenor_public(q, limit)
        if items:
            return {"ok": True, "query": q, "provider": "tenor_public", "count": len(items), "results": items}
    except Exception as exc:
        errors.append(f"tenor_public: {exc}")

    return {
        "ok": False,
        "query": q,
        "provider": "none",
        "count": 0,
        "results": [],
        "error": "; ".join(errors) if errors else f"No GIFs found for '{q}'",
    }


def download_gif(
    url: str,
    cache_dir: Path,
    *,
    fallback_url: str = "",
    slug_hint: str = "gif",
) -> dict[str, Any]:
    """Download a verified animated GIF to local cache for iMessage attachment sending."""
    candidates = [u.strip() for u in (url, fallback_url) if u and u.strip()]
    if not candidates:
        raise ValueError("No GIF URL provided")

    cache_dir.mkdir(parents=True, exist_ok=True)
    last_err = ""
    for candidate in candidates:
        if not _is_allowed_gif_url(candidate):
            last_err = f"Disallowed GIF host: {candidate}"
            continue
        try:
            with httpx.Client(follow_redirects=True, timeout=15.0) as client:
                resp = client.get(candidate, headers={"User-Agent": "Mozilla/5.0"})
                resp.raise_for_status()
                content = resp.content
        except Exception as exc:
            last_err = str(exc)
            continue

        if len(content) > MAX_GIF_BYTES:
            last_err = f"GIF exceeds {MAX_GIF_BYTES // (1024 * 1024)} MB limit ({len(content)} bytes)"
            continue
        if not (content.startswith(b"GIF89a") or content.startswith(b"GIF87a")):
            last_err = "Downloaded file is not a valid GIF (bad magic bytes)"
            continue

        digest = hashlib.sha256(content).hexdigest()
        safe_slug = re.sub(r"[^a-z0-9]+", "-", slug_hint.lower()).strip("-")[:36] or "gif"
        dest = cache_dir / f"{safe_slug}-{digest[:10]}.gif"
        dest.write_bytes(content)
        return {
            "path": str(dest),
            "bytes": len(content),
            "mime": "image/gif",
            "sha256": digest,
            "source_url": candidate,
        }

    raise ValueError(f"Failed to download valid GIF: {last_err or 'unknown error'}")
