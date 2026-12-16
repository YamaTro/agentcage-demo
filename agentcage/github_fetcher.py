import json
import re
from pathlib import PurePosixPath
from urllib.parse import quote, unquote, urlsplit

import httpx

from agentcage.models import Source
from agentcage.scan import MAX_BYTES, MAX_FILES, SKIP_DIRS, parser_for

API = "https://api.github.com/repos"
RAW = "https://raw.githubusercontent.com"
FALLBACK = "Save the file locally for CLI scanning, or paste/upload its contents to POST /api/scan."
GITHUB_NAME = re.compile(r"[A-Za-z0-9_.-]+")
BLOB_SHA = re.compile(r"[a-f0-9]{40}")
FOCUS_FILES = {"mcp.json", "skill.md", "agents.md", ".cursorrules", "claude.md"}


class GitHubError(ValueError):
    pass


class DownloadLimit(GitHubError):
    pass


def _target(url: str) -> tuple[str, list[str]]:
    parsed = urlsplit(url.strip())
    if (
        parsed.scheme != "https"
        or parsed.netloc.lower() not in {"github.com", "raw.githubusercontent.com"}
        or parsed.query
        or parsed.fragment
    ):
        raise GitHubError("Use a public HTTPS GitHub repository or raw-file URL.")
    parts = [unquote(part) for part in parsed.path.strip("/").split("/")]
    if any(part in {"", ".", ".."} or any(char in part for char in "/\\") for part in parts):
        raise GitHubError("Invalid GitHub URL path.")
    if len(parts) < 2 or not all(GITHUB_NAME.fullmatch(part) for part in parts[:2]):
        raise GitHubError("Invalid GitHub owner or repository.")
    host = parsed.netloc.lower()
    if host == "github.com" and len(parts) != 2 or host != "github.com" and len(parts) < 4:
        raise GitHubError("Use a repository root URL or a raw-file URL.")
    return host, parts


def _read(client: httpx.Client, url: str, budget: int, *, raw: bool = False) -> bytes:
    media_type = "application/vnd.github.raw+json" if raw else "application/vnd.github+json"
    with client.stream("GET", url, headers={"Accept": media_type}) as response:
        response.raise_for_status()
        content_length = response.headers.get("content-length", "")
        if content_length.isascii() and content_length.isdecimal() and int(content_length) > budget:
            raise DownloadLimit("GitHub response exceeded the download limit.")
        data = bytearray()
        for chunk in response.iter_bytes(chunk_size=8192):
            if len(data) + len(chunk) > budget:
                raise DownloadLimit("GitHub response exceeded the download limit.")
            data.extend(chunk)
    return bytes(data)


def _json(client: httpx.Client, url: str) -> dict:
    data = json.loads(_read(client, url, MAX_BYTES))
    if not isinstance(data, dict):
        raise GitHubError("GitHub returned an unexpected response.")
    return data


def _eligible(entry: object) -> bool:
    if not isinstance(entry, dict) or entry.get("type") != "blob" or entry.get("mode") not in {"100644", "100755"}:
        return False
    path, sha, size = entry.get("path"), entry.get("sha"), entry.get("size")
    return (
        isinstance(path, str) and parser_for(path) is not None
        and not SKIP_DIRS.intersection(PurePosixPath(path).parts[:-1])
        and isinstance(sha, str) and BLOB_SHA.fullmatch(sha) is not None
        and type(size) is int and size >= 0
    )


def _repo(client: httpx.Client, parts: list[str]) -> tuple[list[Source], list[str]]:
    owner, repo = parts
    base = f"{API}/{owner}/{repo.removesuffix('.git')}"
    metadata = _json(client, base)
    ref = metadata.get("default_branch")
    if metadata.get("private") is True or not isinstance(ref, str) or not ref:
        raise GitHubError("Could not locate a public default branch.")
    tree = _json(client, f"{base}/git/trees/{quote(ref, safe='')}?recursive=1")
    entries = tree.get("tree")
    if not isinstance(entries, list):
        raise GitHubError("GitHub returned an unexpected file list.")
    files = sorted(
        (entry for entry in entries if _eligible(entry)),
        key=lambda item: (PurePosixPath(item["path"]).name.lower() not in FOCUS_FILES, item["path"]),
    )
    sources, warnings = [], []
    remaining = MAX_BYTES
    downloaded = 0
    limited = bool(tree.get("truncated"))
    for entry in files:
        if downloaded == MAX_FILES:
            limited = True
            break
        if entry["size"] > remaining:
            limited = True
            continue
        try:
            data = _read(client, f"{base}/git/blobs/{entry['sha']}", remaining, raw=True)
        except DownloadLimit:
            limited = True
            break
        remaining -= len(data)
        downloaded += 1
        path = entry["path"]
        try:
            sources.append(Source(path=path, content=data.decode("utf-8-sig")))
        except ValueError:
            warnings.append(f"Skipped GitHub file {path!r}: expected a valid path and UTF-8 text.")
    if limited:
        warnings.append("GitHub scan is partial because of the repository listing or the 20-file / 2 MB download limits.")
    if not sources:
        raise GitHubError("No supported GitHub files fit the download limits.")
    return sources, warnings


def _fetch(client: httpx.Client, host: str, parts: list[str]) -> tuple[list[Source], list[str]]:
    if host == "github.com":
        return _repo(client, parts)
    path = "/".join(parts[3:])
    if parser_for(path) is None:
        raise GitHubError("Unsupported raw file type. Use JSON, Markdown, .cursorrules, or Python.")
    url = f"{RAW}/" + "/".join(quote(part, safe="") for part in parts)
    return [Source(path=path, content=_read(client, url, MAX_BYTES, raw=True).decode("utf-8-sig"))], []


def fetch(url: str, *, transport: httpx.BaseTransport | None = None) -> tuple[list[Source], list[str]]:
    try:
        host, parts = _target(url)
        with httpx.Client(
            timeout=8.0, follow_redirects=False, trust_env=False, transport=transport,
            headers={"User-Agent": "AgentCage/0.1", "X-GitHub-Api-Version": "2022-11-28"},
        ) as client:
            return _fetch(client, host, parts)
    except GitHubError as exc:
        raise GitHubError(f"{exc} {FALLBACK}") from exc
    except httpx.HTTPStatusError as exc:
        raise GitHubError(f"GitHub returned HTTP {exc.response.status_code}. {FALLBACK}") from exc
    except (ValueError, httpx.HTTPError, OSError) as exc:
        raise GitHubError(f"Couldn't fetch readable files from GitHub. {FALLBACK}") from exc
