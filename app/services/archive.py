"""Safe handling of uploaded project archives (ZIP): size caps, zip-slip, symlinks, zip bombs.

The archive is treated as hostile data. Nothing inside it is ever executed or imported; it is unpacked into a
private temporary directory, scanned by the same CI scanners, and deleted right after (success or failure).
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import stat
import zipfile
from pathlib import Path

from app.config import settings

ZIP_MAGIC = b"PK\x03\x04"


class ArchiveError(ValueError):
    pass


def upload_root() -> Path:
    root = Path(settings.upload_dir).resolve()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    return root


def clean_name(name: str) -> str:
    base = os.path.basename((name or "").replace("\\", "/"))
    base = re.sub(r"[^A-Za-z0-9._ -]", "_", base)[:120].strip(" .")
    return base or "project.zip"


def new_archive_id() -> str:
    return secrets.token_hex(16) + ".zip"


def archive_path(archive_id: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{32}\.zip", archive_id):
        raise ArchiveError("Invalid archive reference.")
    return upload_root() / archive_id


def save_stream(chunks, archive_id: str) -> tuple[int, str]:
    """Write an upload to disk with a hard size cap. Returns (bytes, sha256). Removes the file on any problem."""
    path = archive_path(archive_id)
    h, size = hashlib.sha256(), 0
    try:
        with open(path, "wb") as fh:
            os.chmod(path, 0o600)
            for chunk in chunks:
                size += len(chunk)
                if size > settings.max_upload_bytes:
                    raise ArchiveError(f"Archive is larger than {settings.max_upload_bytes // 1_000_000} MB.")
                if size == len(chunk) and not chunk.startswith(ZIP_MAGIC):
                    raise ArchiveError("This is not a ZIP archive.")
                h.update(chunk)
                fh.write(chunk)
        if size == 0:
            raise ArchiveError("The file is empty.")
        if not zipfile.is_zipfile(path):
            raise ArchiveError("This is not a valid ZIP archive.")
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return size, h.hexdigest()


def safe_extract(archive_id: str, dest: str) -> int:
    """Unpack into `dest`. Rejects absolute paths, '..', symlinks/devices, too many files and zip bombs."""
    path = archive_path(archive_id)
    root = Path(dest).resolve()
    root.mkdir(parents=True, exist_ok=True)
    total, count = 0, 0
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        raise ArchiveError("The archive is corrupted.") from exc
    with zf:
        infos = zf.infolist()
        if len(infos) > settings.max_unpacked_files:
            raise ArchiveError("The archive contains too many files.")
        if sum(i.file_size for i in infos) > settings.max_unpacked_bytes:
            raise ArchiveError("The archive is too large once unpacked.")
        for info in infos:
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in Path(name).parts:
                raise ArchiveError("The archive contains an unsafe path.")
            mode = info.external_attr >> 16
            if mode and (stat.S_ISLNK(mode) or stat.S_ISBLK(mode) or stat.S_ISCHR(mode) or stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)):
                raise ArchiveError("The archive contains links or special files.")
            target = (root / name).resolve()
            if root != target and root not in target.parents:
                raise ArchiveError("The archive contains an unsafe path.")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with zf.open(info) as src, open(target, "wb") as out:
                while True:
                    buf = src.read(1 << 16)
                    if not buf:
                        break
                    written += len(buf)
                    total += len(buf)
                    if total > settings.max_unpacked_bytes or written > max(info.file_size, 1) * 1 + 1024:
                        raise ArchiveError("The archive expands beyond its declared size.")
                    out.write(buf)
            os.chmod(target, 0o600)
            count += 1
    if count == 0:
        raise ArchiveError("The archive contains no files.")
    return count


def delete_archive(archive_id: str) -> None:
    try:
        archive_path(archive_id).unlink(missing_ok=True)
    except ArchiveError:
        pass
