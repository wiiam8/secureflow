import pytest

from app.services.github_repos import (
    decrypt_github_token,
    encrypt_github_token,
    normalize_github_url,
    validate_branch,
)


def test_normalize_github_url():
    assert normalize_github_url("https://github.com/acme/demo") == "https://github.com/acme/demo.git"
    assert normalize_github_url("https://github.com/acme/demo.git/") == "https://github.com/acme/demo.git"


@pytest.mark.parametrize("url", [
    "http://github.com/acme/demo",
    "https://evil.example/acme/demo",
    "https://github.com.evil.example/acme/demo",
    "https://user:pass@github.com/acme/demo",
    "https://github.com/acme/demo?redirect=evil",
    "https://github.com/acme/demo/tree/main",
    "file:///etc/passwd",
])
def test_reject_unsafe_repository_urls(url):
    with pytest.raises(ValueError):
        normalize_github_url(url)


def test_branch_validation():
    assert validate_branch("feature/security-audit") == "feature/security-audit"
    for branch in ("../main", "-upload", "main..evil", "feature//x", "bad branch"):
        with pytest.raises(ValueError):
            validate_branch(branch)


def test_token_encryption_roundtrip():
    token = "github_pat_example_sensitive_value"
    encrypted = encrypt_github_token(token)
    assert encrypted and token not in encrypted
    assert decrypt_github_token(encrypted) == token
    assert encrypt_github_token("") is None
