"""GitHub repository URL validation and short-lived encrypted credential handling."""
from __future__ import annotations

import base64
import hashlib
import re
from urllib.parse import urlsplit

from cryptography.fernet import Fernet, InvalidToken

from app.config import settings

_REPO_PART = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_BRANCH = re.compile(r"^[A-Za-z0-9._/-]{1,255}$")


def normalize_github_url(value: str) -> str:
    """Accept only canonical github.com HTTPS repository URLs (never arbitrary clone URLs)."""
    raw = (value or "").strip()
    if not raw or len(raw) > 255:
        raise ValueError("Enter a GitHub repository URL.")
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid GitHub repository URL.") from exc
    if (
        parsed.scheme != "https"
        or parsed.hostname != "github.com"
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Only HTTPS repositories hosted on github.com are supported.")
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) != 2 or any(not _REPO_PART.fullmatch(p) for p in parts):
        raise ValueError("Use a repository URL in the form https://github.com/owner/repository.")
    owner, repo = parts
    repo = repo[:-4] if repo.lower().endswith(".git") else repo
    if not repo:
        raise ValueError("Repository name is missing.")
    return f"https://github.com/{owner}/{repo}.git"


def validate_branch(value: str) -> str:
    branch = (value or "main").strip()
    if (
        not _BRANCH.fullmatch(branch)
        or branch.startswith(("-", "/"))
        or branch.endswith(("/", "."))
        or ".." in branch
        or "//" in branch
        or "@{" in branch
        or any(part.startswith(".") or part.endswith(".lock") for part in branch.split("/"))
    ):
        raise ValueError("Enter a valid Git branch name.")
    return branch


def _fernet() -> Fernet:
    # Derive a dedicated Fernet key from the already-required, stable SECRET_KEY.
    digest = hashlib.sha256(("secureflow-github-token:" + settings.secret_key).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_github_token(token: str | None) -> str | None:
    value = (token or "").strip()
    if not value:
        return None
    if len(value) > 512 or any(ch in value for ch in "\r\n\x00"):
        raise ValueError("The GitHub token format is invalid.")
    return _fernet().encrypt(value.encode()).decode()


def decrypt_github_token(ciphertext: str | None) -> str | None:
    if not ciphertext:
        return None
    try:
        return _fernet().decrypt(ciphertext.encode()).decode()
    except (InvalidToken, UnicodeDecodeError) as exc:
        raise ValueError("The queued GitHub credential could not be decrypted. Re-submit the scan.") from exc
